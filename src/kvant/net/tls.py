"""TLS endpoint probing: targeted probes, run in stages.

The probe definitions are in data/probes.yaml. Each probe is one standard ClientHello on
its own connection (plus a second ClientHello on the same connection after a
HelloRetryRequest). A probe is skipped when an earlier one already answered its
question; the answer is then recorded as derived, with the probe it came from.

Stage 1   modern        browser-class offer, completed handshake, ClientHello in two TCP
                        segments; reads the encrypted certificate chain and, on HTTPS
                        services, the response headers on the same connection.
Stage 2   classical-13  classical-only TLS 1.3 offer          (fallback)
          pq-sweep      post-quantum groups without key shares (supported, completed via
                        HelloRetryRequest, one connection per accepted group)
          tls12, legacy TLS 1.2, and TLS 1.1 or older
          mldsa         ML-DSA-only signature schemes
Stage 3   preference    classical group listed first          (preferred)
          hrr-upgrade   PQ group listed, classical share only
          rsa-kex       static RSA key transport
With --full: every classical group, TLS 1.0 and SSL 3.0 on their own, cipher suite
enumeration, and one observed handshake per distinct client profile.

Timeouts, resets, silent closes and malformed answers are "inconclusive". Only an
explicit TLS alert, or a server choosing something else, is a negative answer.
"""

from __future__ import annotations

import asyncio
import functools
from dataclasses import dataclass, field
from typing import Any

from kvant import datastore, registry
from kvant.classify import is_pq
from kvant.net import starttls
from kvant.net.handshake import Handshaker, Offer, ProbeResult
from kvant.net.tlswire import V_SSL3, V_TLS10, V_TLS11, V_TLS12, V_TLS13
from kvant.ratelimit import Limiter

MAX_SUITE_ROUNDS = 80
VNAME = {V_TLS13: "TLSv1.3", V_TLS12: "TLSv1.2", V_TLS11: "TLSv1.1", V_TLS10: "TLSv1.0", V_SSL3: "SSLv3"}
VCODE = {v: k for k, v in VNAME.items()}


@dataclass
class Endpoint:
    host: str  # name used for SNI and scope
    port: int
    address: str  # IP connected to
    starttls: str | None = None
    service: str = ""
    http: bool = False


@dataclass
class TLSReport:
    endpoint: Endpoint
    reachable: bool = False
    error: str = ""
    preamble: dict[str, Any] = field(default_factory=dict)
    probes: list[ProbeResult] = field(default_factory=list)
    kx: dict[str, Any] = field(default_factory=dict)
    auth: dict[str, Any] = field(default_factory=dict)
    versions: dict[str, str] = field(default_factory=dict)  # version -> accepted|rejected|inconclusive
    suites: dict[str, list[str]] = field(default_factory=dict)  # version -> accepted suites seen
    tls12_kex: dict[str, Any] = field(default_factory=dict)
    certificates: list[bytes] = field(default_factory=list)
    chain_source: str = ""
    ocsp_stapled: bool | None = None
    http: dict[str, str] = field(default_factory=dict)
    large_hello: dict[str, Any] = field(default_factory=dict)
    clients: list[dict[str, Any]] = field(default_factory=list)
    full: bool = False
    tls_refused: str = ""  # the server's own refusal of STARTTLS or SSLRequest

    @property
    def handshakes(self) -> int:
        return sum(p.connections for p in self.probes)

    @property
    def transcript(self) -> list[dict[str, Any]]:
        return [p.public() for p in self.probes]

    def probe(self, pid: str) -> ProbeResult | None:
        return next((p for p in self.probes if p.id == pid), None)


def _accepts(p: ProbeResult | None) -> bool:
    return bool(p and p.result in ("accepted", "retry"))


class Prober:
    def __init__(self, limiter: Limiter, timeout: float = 8.0, retries: int = 1, full: bool = False,
                 enumerate_all: bool | None = None):
        self.limiter = limiter
        self.timeout = timeout
        self.retries = retries
        self.full = bool(full or enumerate_all)
        self.P = datastore.load("probes.yaml")
        self.layouts = {g: e["layout"] for g, e in self.P["groups"].items()}
        self.hs = Handshaker(self._open, timeout, self.layouts)
        self.sigalgs = registry.sigalgs_for_hello()
        legacy = registry.legacy_suites()
        modern12 = [c for c in legacy if registry.cipher_name(c).startswith(("TLS_ECDHE_", "TLS_DHE_"))
                    and ("GCM" in registry.cipher_name(c) or "CHACHA20" in registry.cipher_name(c))]
        modern12.sort(key=lambda c: not registry.cipher_name(c).startswith("TLS_ECDHE_"))
        self.t13 = registry.tls13_suites()
        self.c_modern = self.t13 + modern12
        self.c_legacy = (modern12 + [c for c in legacy if c not in modern12])[:250]
        self.c_rsa = [c for c in legacy if registry.cipher_name(c).startswith("TLS_RSA_WITH_")]
        self.preambles: dict[str, dict] = {}

    # ------------------------------------------------------------ plumbing
    def setting(self, key: str):
        return self.P["settings"][key]["value"]

    async def _open(self, ep: Endpoint):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ep.address, ep.port, limit=65536),
                                                self.timeout)
        pre: dict = {}
        if ep.starttls:
            try:
                pre = await starttls.PREAMBLES[ep.starttls](reader, writer, ep.host, self.timeout)
            except Exception:
                writer.close()
                raise
            self.preambles.setdefault(f"{ep.address}:{ep.port}", pre)
        return reader, writer, pre

    def _offer(self, name: str, ep: Endpoint, **kw) -> Offer:
        o = self.P["offers"][name]
        return Offer(groups=list(o["groups"]), key_shares=list(o["key_shares"]), ciphers=self.c_modern,
                     sigalgs=self.sigalgs, sni=None if _is_ip(ep.host) else ep.host, **kw)

    async def run(self, ep: Endpoint, pid: str, offer: Offer, engine: str, once: bool = False, **kw) -> ProbeResult:
        spec = self.P["probes"].get(pid.split(":")[0], {})
        res = ProbeResult(id=pid, question=spec.get("question", ""))
        tries = 1 if once else self.retries + 1
        for attempt in range(tries):
            res = ProbeResult(id=pid, question=spec.get("question", ""))
            async with self.limiter.slot(ep.address, ep.port):
                if engine == "hello12":
                    res = await self.hs.tls12(ep, res, offer)
                else:
                    res = await self.hs.tls13(ep, res, offer, complete=engine == "complete", **kw)
            res.attempts = attempt + 1
            answered = res.observation.get("type") in ("alert", "server-hello", "hello-retry-request", "ssh-banner")
            refused = "ConnectionRefusedError" in res.note  # a closed port stays closed: no second try
            retry = (res.result == "unreachable" and not refused) or (res.result == "inconclusive" and not answered
                                                    and ("preamble" not in res.note
                                                         or "connection closed" in res.note))
            if not retry or attempt == tries - 1:
                break
            await asyncio.sleep(0.2 * (attempt + 1))
        return res

    def derived(self, pid: str, result: str, src: str, note: str, **kw) -> ProbeResult:
        spec = self.P["probes"].get(pid, {})
        return ProbeResult(id=pid, question=spec.get("question", ""), result=result, derived_from=src, note=note,
                           **kw)

    # ------------------------------------------------------------ the probe set
    async def probe(self, ep: Endpoint) -> TLSReport:
        rep = TLSReport(endpoint=ep, full=self.full)
        split = int(self.setting("split_at"))
        modern = await self.run(ep, "modern", self._offer("modern", ep, alpn=["http/1.1"] if ep.http else []),
                                "complete", split_at=split, http_host=ep.host if ep.http else None)
        rep.probes.append(modern)
        rep.preamble = self.preambles.get(f"{ep.address}:{ep.port}", {})
        if modern.result == "unreachable":
            rep.error = modern.note or "connection failed"
            return rep
        if modern.observation.get("type") == "ssh-banner":
            rep.reachable = True
            rep.error = "ssh-banner"
            return rep
        if "preamble" in modern.note:
            rep.error = modern.note
            if modern.observation.get("type") == "tls-refused":
                rep.reachable = True
                rep.tls_refused = modern.observation.get("detail", "")
            return rep
        rep.reachable = True
        await self._large_hello(ep, rep, modern)
        silent = [p for p in rep.probes if not p.derived_from]
        if all(p.result == "inconclusive" and p.observation.get("type") not in ("alert", "server-hello",
                                                                                  "hello-retry-request")
               for p in silent):
            # Nothing on this port answered a ClientHello of any size. More probes would only wait out
            # more timeouts, so the endpoint is reported inconclusive on what was sent.
            self._summarise(rep)
            self._clients(rep)
            return rep
        tls13 = modern.version == "TLSv1.3" or modern.result == "rejected"  # unknown yet when rejected

        # ---- stage 2
        jobs: dict[str, Any] = {}
        if modern.result == "accepted" and modern.version == "TLSv1.3" and not is_pq(modern.group):
            rep.probes.append(self.derived("classical-13", "accepted", "modern",
                                           f"the browser-class offer already got {modern.group}",
                                           group=modern.group, version="TLSv1.3", strength=modern.strength))
        elif modern.result == "accepted" and modern.version not in ("TLSv1.3", ""):
            rep.probes.append(self.derived("classical-13", "rejected", "modern",
                                           f"the server chose {modern.version} although TLS 1.3 was offered",
                                           strength="server-share"))
            tls13 = False
        else:
            jobs["classical-13"] = self.run(ep, "classical-13", self._offer("classical", ep), "hello")
        if tls13:
            jobs["pq-sweep"] = self._sweep(ep, rep, modern)
        if modern.result == "accepted" and modern.version == "TLSv1.2":
            rep.probes.append(self.derived("tls12", "accepted", "modern", "the browser-class offer got TLS 1.2",
                                           version="TLSv1.2", cipher=modern.cipher, group=modern.group,
                                           strength="server-share"))
        else:
            jobs["tls12"] = self.run(ep, "tls12", self._v12(ep, [V_TLS12], self.c_legacy), "hello12")
        jobs["legacy"] = self.run(ep, "legacy", self._v12(ep, [V_TLS11, V_TLS10], self.c_legacy), "hello12")
        leaf_mldsa = _leaf_key(modern.certificates).lower().startswith("ml-dsa")
        if leaf_mldsa:
            rep.probes.append(self.derived("mldsa", "accepted", "modern", "the default certificate is ML-DSA",
                                           strength=modern.strength))
        elif tls13:
            mo = self._offer("modern", ep)
            mo.sigalgs = [c for c in (_scheme_code(n) for n in self.setting("mldsa_sigalgs")) if c is not None]
            jobs["mldsa"] = self.run(ep, "mldsa", mo, "complete")
        if self.full:
            jobs["tls10"] = self.run(ep, "tls10", self._v12(ep, [V_TLS10], self.c_legacy), "hello12")
            jobs["ssl3"] = self.run(ep, "ssl3", self._v12(ep, [V_SSL3], self.c_legacy), "hello12")
        # Two later questions are already open after the first handshake when it got a PQ group with
        # its key share: they go out with this stage instead of waiting for it.
        first_pq = self.P["offers"]["modern"]["groups"][0]
        pq_first_flight = modern.result == "accepted" and is_pq(modern.group) and not modern.hrr_group
        if pq_first_flight:
            pref = self._offer("classical", ep)
            pref.groups = [g for g in pref.groups if g in self.layouts or g.startswith("ffdhe")] + [modern.group]
            pref.key_shares = [pref.key_shares[0], modern.group]
            jobs["preference"] = self.run(ep, "preference", pref, "hello")
        hrr_early = modern.group == first_pq
        if hrr_early:
            jobs["hrr-upgrade"] = self._hrr_upgrade(ep)
        done = dict(zip(jobs, await asyncio.gather(*jobs.values()), strict=True))
        for v in done.values():
            if isinstance(v, list):
                rep.probes.extend(v)
            else:
                rep.probes.append(v)

        # ---- stage 3
        supported_pq = self._pq_supported(rep)
        stage3: list = []
        if pq_first_flight:
            pass  # asked in stage 2
        elif modern.result == "accepted" and supported_pq and not is_pq(modern.group):
            rep.probes.append(self.derived(
                "preference", "accepted", "modern",
                f"the server chose {modern.group} although {self.P['offers']['modern']['groups'][0]} was listed first "
                "with its key share", group=modern.group, strength=modern.strength))
        if first_pq in supported_pq and not hrr_early:
            stage3.append(self._hrr_upgrade(ep))
        md = rep.probe("mldsa")
        if md is not None and md.result == "accepted" and not leaf_mldsa:
            both = self._offer("modern", ep)
            both.sigalgs = [c for c in (_scheme_code(n) for n in self.setting("mldsa_sigalgs")) if c is not None] \
                + list(self.sigalgs)
            stage3.append(self.run(ep, "auth-preference", both, "complete"))
        stage3.append(self._rsa(ep, rep))
        for r in await asyncio.gather(*stage3):
            if r is not None:
                rep.probes.append(r)
        if self.full:
            rep.probes.extend(await self._full(ep, rep))
        self._chain(rep)
        self._summarise(rep)
        self._clients(rep)
        if self.full:
            rep.probes.extend(await self._observe_clients(ep, rep))
        return rep

    def _hrr_upgrade(self, ep: Endpoint):
        hrr = self._offer("modern", ep)
        hrr.key_shares = [g for g in hrr.key_shares if not is_pq(g)][:1]
        return self.run(ep, "hrr-upgrade", hrr, "hello", follow_hrr=False)

    def _v12(self, ep: Endpoint, versions: list[int], ciphers: list[int]) -> Offer:
        cl = self.P["offers"]["classical"]
        return Offer(groups=list(cl["groups"]), key_shares=[], versions=versions, ciphers=ciphers,
                     sigalgs=self.sigalgs, sni=None if _is_ip(ep.host) else ep.host)

    async def _large_hello(self, ep: Endpoint, rep: TLSReport, modern: ProbeResult) -> None:
        if modern.result in ("accepted", "retry", "rejected"):
            rep.large_hello = {"result": "tolerated" if modern.split else "not tested",
                               "bytes": modern.client_hello_bytes,
                               "segments": 2 if modern.split else 1, "probe": "modern"}
            return
        # The first probe already waited out its retries. The two follow-ups go together and once each:
        # they only need to show whether a smaller or unsplit ClientHello gets any answer.
        unsplit, small = await asyncio.gather(
            self.run(ep, "modern-unsplit", self._offer("modern", ep), "hello", once=True),
            self.run(ep, "small-classical", self._offer("classical", ep), "hello", once=True))
        rep.probes.append(unsplit)
        if unsplit.result in ("accepted", "retry", "rejected"):
            rep.large_hello = {"result": "split not tolerated", "bytes": modern.client_hello_bytes,
                               "probe": "modern-unsplit",
                               "detail": "the ClientHello in two TCP segments got no answer; in one write it did"}
            return
        rep.probes.append(small)
        if small.result in ("accepted", "retry", "rejected"):
            rep.large_hello = {"result": "not tolerated", "bytes": modern.client_hello_bytes,
                               "small_bytes": small.client_hello_bytes, "probe": "small-classical",
                               "detail": f"a {modern.client_hello_bytes}-byte ClientHello got no answer; "
                                         f"a {small.client_hello_bytes}-byte one did"}
        else:
            rep.large_hello = {"result": "inconclusive", "probe": "small-classical",
                               "detail": "no ClientHello of either size was answered"}

    async def _sweep(self, ep: Endpoint, rep: TLSReport, modern: ProbeResult) -> list[ProbeResult]:
        """Offer the remaining PQ groups with no key share. The server names one in a
        HelloRetryRequest and the handshake is completed with it; repeat without it."""
        flag = (True, "full") if self.full else (True,)
        todo = [g for g, e in self.P["groups"].items() if e.get("pq_probe") in flag and g != modern.group]
        out: list[ProbeResult] = []
        n = 0
        while todo and n < len(self.P["groups"]):
            n += 1
            o = self._offer("modern", ep)
            o.groups, o.key_shares = list(todo), []
            r = await self.run(ep, f"pq-sweep:{n}", o, "complete")
            out.append(r)
            got = r.group if r.result == "accepted" else r.hrr_group if r.result == "retry" else ""
            if got and got in todo:
                todo.remove(got)
                continue
            break
        return out

    def _pq_supported(self, rep: TLSReport) -> list[str]:
        out = []
        for p in rep.probes:
            if p.id in ("modern",) or p.id.startswith("pq-sweep"):
                g = p.group if p.result == "accepted" else p.hrr_group if p.result == "retry" else ""
                if g and is_pq(g) and g not in out:
                    out.append(g)
        return out

    async def _rsa(self, ep: Endpoint, rep: TLSReport) -> ProbeResult | None:
        t12, leg = rep.probe("tls12"), rep.probe("legacy")
        for p in (t12, leg):
            if p and p.result == "accepted" and p.cipher.startswith("TLS_RSA_WITH_"):
                return self.derived("rsa-kex", "accepted", p.id, f"{p.id} negotiated {p.cipher}", version=p.version,
                                    cipher=p.cipher, strength="server-share")
        if t12 and t12.result == "rejected" and leg and leg.result == "rejected":
            return self.derived("rsa-kex", "rejected", "tls12", "TLS 1.2 and older were refused",
                                strength="server-share")
        key = _leaf_key(rep.probe("modern").certificates if rep.probe("modern") else []) or \
            _leaf_key(t12.certificates if t12 else [])
        if key and not key.upper().startswith("RSA"):
            return self.derived("rsa-kex", "rejected", "modern",
                                f"RSA key transport needs an RSA certificate; the leaf key is {key}")
        if not (t12 and t12.result == "accepted") and not (leg and leg.result == "accepted"):
            return self.derived("rsa-kex", "inconclusive", "tls12", "TLS 1.2 did not answer")
        versions = [V_TLS12] if t12 and t12.result == "accepted" else [VCODE.get(leg.version, V_TLS10)]
        return await self.run(ep, "rsa-kex", self._v12(ep, versions, self.c_rsa), "hello12")

    async def _full(self, ep: Endpoint, rep: TLSReport) -> list[ProbeResult]:
        out: list[ProbeResult] = []
        jobs = []
        for g in [*self.P["offers"]["classical"]["groups"]]:
            o = self._offer("classical", ep)
            o.groups, o.key_shares = [g], [g] if g in self.layouts else []
            jobs.append(self.run(ep, f"group:{g}", o, "hello", follow_hrr=False))
        out.extend(await asyncio.gather(*jobs))
        if rep.probe("modern") and rep.probe("modern").version == "TLSv1.3":
            out.extend(await self._enum(ep, "suites13", list(self.t13), [V_TLS13]))
        for v in (V_TLS12, V_TLS11, V_TLS10):
            p = rep.probe("tls12" if v == V_TLS12 else "legacy")
            if p and p.result == "accepted" and (v == V_TLS12 or p.version == VNAME[v]):
                out.extend(await self._enum(ep, f"suites:{VNAME[v]}", list(self.c_legacy), [v]))
        return out

    async def _enum(self, ep: Endpoint, pid: str, suites: list[int], versions: list[int]) -> list[ProbeResult]:
        """Offer the suites, note the server's choice, remove it, repeat until refused."""
        out = []
        for i in range(MAX_SUITE_ROUNDS):
            if not suites:
                break
            if versions == [V_TLS13]:
                o = self._offer("modern", ep)
                o.ciphers = suites
                r = await self.run(ep, f"{pid}:{i + 1}", o, "hello")
            else:
                r = await self.run(ep, f"{pid}:{i + 1}", self._v12(ep, versions, suites), "hello12")
            out.append(r)
            code = next((c for c in suites if registry.cipher_name(c) == r.cipher), None)
            if r.result != "accepted" or code is None:
                break
            suites.remove(code)
        return out

    async def _observe_clients(self, ep: Endpoint, rep: TLSReport) -> list[ProbeResult]:
        seen: dict[tuple, str] = {}
        jobs = []
        for cid, c in datastore.load("clients.yaml")["tls"].items():
            key = (tuple(c["groups"]), tuple(c["key_shares"]), tuple(c["versions"]))
            if key in seen:
                continue
            seen[key] = cid
            versions = [VCODE[v] for v in c["versions"] if v in VCODE]
            o = Offer(groups=list(c["groups"]), key_shares=list(c["key_shares"]), versions=versions,
                      ciphers=self.c_modern if V_TLS13 in versions else self.c_legacy, sigalgs=self.sigalgs,
                      sni=None if _is_ip(ep.host) else ep.host)
            engine = "hello" if V_TLS13 in versions else "hello12"
            jobs.append(self.run(ep, f"client:{cid}", o, engine))
        res = await asyncio.gather(*jobs)
        by_key = {k: r for k, r in zip(seen, res, strict=True)}
        for row in rep.clients:
            c = datastore.load("clients.yaml")["tls"][row["client"]]
            r = by_key.get((tuple(c["groups"]), tuple(c["key_shares"]), tuple(c["versions"])))
            if r is None:
                continue
            g = r.group or (f"{r.hrr_group} after HelloRetryRequest" if r.hrr_group else "")
            row.update({"basis": f"observed ({r.id})", "observed": {"result": r.result, "version": r.version,
                                                                     "group": g}})
            if r.result in ("accepted", "retry"):
                row.update({"result": "connects", "version": r.version or "TLSv1.3",
                            "group": r.group or r.hrr_group, "hrr": bool(r.hrr_group),
                            "pq": is_pq(r.group or r.hrr_group)})
            elif r.result == "rejected":
                row.update({"result": "refused", "group": "", "pq": False})
        return list(res)

    # ------------------------------------------------------------ summaries
    def _chain(self, rep: TLSReport) -> None:
        for pid, src in (("modern", "TLS 1.3 handshake (decrypted Certificate message)"),
                         ("tls12", "TLS 1.2 handshake (Certificate message in clear)"),
                         ("legacy", "TLS 1.1 or older handshake (Certificate message in clear)"),
                         ("mldsa", "TLS 1.3 handshake with ML-DSA schemes only")):
            p = rep.probe(pid)
            if p and p.certificates:
                rep.certificates, rep.chain_source = p.certificates, src
                break
        if not rep.certificates:
            for p in rep.probes:
                if p.certificates:
                    rep.certificates, rep.chain_source = p.certificates, f"probe {p.id}"
                    break
        t12 = rep.probe("tls12")
        if t12 and t12.result == "accepted" and not t12.derived_from:
            rep.ocsp_stapled = t12.ocsp_stapled
        if t12 and t12.group:
            rep.tls12_kex = {"group": t12.group, "cipher": t12.cipher}
            if t12.group.startswith("DH-"):
                rep.tls12_kex["dh_bits"] = int(t12.group[3:])

    def _summarise(self, rep: TLSReport) -> None:
        m = rep.probe("modern")
        cl = rep.probe("classical-13") or rep.probe("small-classical")
        t12, leg = rep.probe("tls12"), rep.probe("legacy")
        ev = {"modern": m, "classical-13": cl, "tls12": t12, "legacy": leg}

        def state(p: ProbeResult | None) -> str:
            return "not tested" if p is None else p.result if p.result != "retry" else "accepted"

        # versions
        if m and m.result == "accepted":
            rep.versions[m.version] = "accepted"
        v13 = "accepted" if (m and m.version == "TLSv1.3") or (cl and cl.version == "TLSv1.3") else None
        if v13 is None and m and m.result == "accepted" and m.version != "TLSv1.3":
            v13 = "rejected"
        if v13 is None:
            sw = [p for p in rep.probes if p.id.startswith("pq-sweep")]
            v13 = "accepted" if any(_accepts(p) for p in sw) else \
                "rejected" if m and m.result == "rejected" and cl and cl.result == "rejected" else "inconclusive"
        rep.versions["TLSv1.3"] = v13
        if t12:
            rep.versions["TLSv1.2"] = state(t12)
        if leg:
            if leg.result == "accepted":
                rep.versions[leg.version] = "accepted"
                if leg.version == "TLSv1.0":
                    rep.versions.setdefault("TLSv1.1", "rejected" if leg.result == "accepted" else "inconclusive")
            else:
                rep.versions["TLSv1.1"] = state(leg)
                rep.versions["TLSv1.0"] = state(leg)
        for pid in ("tls10", "ssl3"):
            p = rep.probe(pid)
            if p:
                rep.versions["TLSv1.0" if pid == "tls10" else "SSLv3"] = state(p)
        for p in rep.probes:
            if p.result == "accepted" and p.cipher and p.version:
                lst = rep.suites.setdefault(p.version, [])
                if p.cipher not in lst:
                    lst.append(p.cipher)

        # key exchange: supported
        supported: dict[str, dict[str, Any]] = {}
        for p in rep.probes:
            if p.derived_from:
                continue
            g = p.group if p.result == "accepted" and p.version == "TLSv1.3" else \
                p.hrr_group if p.hrr_group else ""
            if g:
                strength = p.strength if p.group == g else "retry-request"
                prev = supported.get(g)
                if not prev or _rank_strength(strength) > _rank_strength(prev["strength"]):
                    supported[g] = {"result": "accepted", "strength": strength, "probe": p.id}
        sweep = [p for p in rep.probes if p.id.startswith("pq-sweep")]
        last = sweep[-1] if sweep else None
        flag = (True, "full") if self.full else (True,)
        for g, e in self.P["groups"].items():
            if e.get("pq_probe") not in flag or g in supported:
                continue
            if m and m.result == "accepted" and m.version != "TLSv1.3":
                supported[g] = {"result": "rejected", "strength": "server-share", "probe": "modern",
                                "basis": f"server chose {m.version}"}
            elif last and last.result == "rejected":
                supported[g] = {"result": "rejected", "strength": "alert", "probe": last.id}
            else:
                supported[g] = {"result": "inconclusive", "probe": last.id if last else "",
                                "basis": last.note if last else "not probed"}
        for p in rep.probes:
            if p.id.startswith("group:"):
                g = p.id[6:]
                supported[g] = {"result": "accepted" if _accepts(p) else p.result, "probe": p.id,
                                "strength": p.strength or ("alert" if p.result == "rejected" else "")}
        if cl and cl.result == "accepted" and cl.group and cl.group not in supported:
            supported[cl.group] = {"result": "accepted", "strength": cl.strength or "server-share", "probe": cl.id}

        # negotiated
        neg: dict[str, Any] = {"probe": "modern", "result": state(m)}
        if m and m.result == "accepted":
            neg.update({"group": m.group, "version": m.version, "cipher": m.cipher, "strength": m.strength,
                        "hrr": bool(m.hrr_group), "pq": is_pq(m.group)})
        elif m and m.result == "rejected":
            neg["detail"] = m.observation.get("description", "")
        # preferred
        pref_p = rep.probe("preference")
        pref: dict[str, Any] = {"result": "not tested"}
        if pref_p and pref_p.derived_from:
            pref = {"result": "classical", "group": pref_p.group, "probe": "modern", "detail": pref_p.note}
        elif pref_p:
            g = pref_p.group or pref_p.hrr_group
            if pref_p.result in ("accepted", "retry") and is_pq(g):
                pref = {"result": "post-quantum", "group": g, "probe": pref_p.id,
                        "detail": "the server picked the post-quantum group although a classical group was listed first"}
            elif pref_p.result == "accepted":
                pref = {"result": "client order", "group": g, "probe": pref_p.id,
                        "detail": "the server picked the classical group the client listed first"}
            else:
                pref = {"result": "inconclusive", "probe": pref_p.id, "detail": pref_p.note}
        hrr_p = rep.probe("hrr-upgrade")
        if hrr_p:
            pref["hrr_upgrade"] = ("yes" if hrr_p.result == "retry" and is_pq(hrr_p.hrr_group) else
                                   "no" if hrr_p.result == "accepted" else hrr_p.result)
        # fallback: does a classical-only client connect?
        fb_parts = {"classical-13": state(cl), "tls12": state(t12), "legacy": state(leg)}
        if any(v == "accepted" for v in fb_parts.values()):
            via = next(k for k, v in fb_parts.items() if v == "accepted")
            p = ev[via]
            fb = {"result": "accepted", "via": via, "group": p.group if p else "", "version": p.version if p else "",
                  "cipher": p.cipher if p else ""}
        elif all(v == "rejected" for v in fb_parts.values()):
            fb = {"result": "refused"}
        else:
            fb = {"result": "inconclusive"}
        fb["probes"] = fb_parts

        pq_ok = [g for g, s in supported.items() if s["result"] == "accepted" and is_pq(g)]
        if neg.get("pq"):
            status = {"accepted": "pq-with-fallback", "refused": "pq-enforced"}.get(fb["result"], "pq-negotiated")
        elif pq_ok:
            # Classical TLS 1.3 chosen over a post-quantum group is a preference. A browser-class offer
            # that got no TLS 1.3 at all means the server's post-quantum groups are ones it does not send.
            chose_classical = bool(m and m.result == "accepted" and m.version == "TLSv1.3")
            status = "pq-available-not-negotiated" if chose_classical else "pq-supported"
        elif (m and m.result == "accepted") or fb["result"] == "accepted":
            undecided = [g for g, s in supported.items() if is_pq(g) and s["result"] == "inconclusive"]
            status = "classical-only" if not undecided else "classical-negotiated"
        else:
            status = "inconclusive"
        rep.kx = {"status": status, "supported": supported, "negotiated": neg, "preferred": pref, "fallback": fb,
                  "pq_groups": pq_ok}

        # authentication
        md = rep.probe("mldsa")
        rep.auth = {
            "negotiated": {"scheme": (m.certificate_verify or {}).get("scheme", "") if m else "",
                           "verified": (m.certificate_verify or {}).get("verified") if m else None,
                           "how": (m.certificate_verify or {}).get("how", "") if m else "",
                           "leaf_key": _leaf_key(rep.certificates)},
            "mldsa": {"result": state(md), "probe": md.id if md else "",
                      "scheme": (md.certificate_verify or {}).get("scheme", "") if md else "",
                      "leaf_key": _leaf_key(md.certificates) if md else "",
                      "verified": (md.certificate_verify or {}).get("verified") if md else None,
                      "detail": md.note if md else ""},
        }
        if t12 and t12.certificate_verify:
            rep.auth["tls12"] = t12.certificate_verify
        self._auth_summary(rep, m, md, t12)
        if m and m.http and "_error" not in m.http:
            rep.http = m.http

    def _auth_summary(self, rep: TLSReport, m, md, t12) -> None:
        """Authentication the same way as key exchange: supported, preferred and fallback.

        negotiated is already there (what the browser-class client was shown). A scheme
        is supported only when a handshake used it; ML-DSA that got no clear answer is
        inconclusive."""
        neg = rep.auth["negotiated"]
        supported: dict[str, dict[str, Any]] = {}
        if neg["scheme"]:
            supported[neg["scheme"]] = {"result": "accepted", "probe": "modern", "leaf_key": neg["leaf_key"],
                                        "pq": neg["scheme"].lower().startswith(("mldsa", "slhdsa"))}
        t12s = (rep.auth.get("tls12") or {}).get("scheme", "")
        if t12s and t12s not in supported:
            supported[t12s] = {"result": "accepted", "probe": "tls12", "leaf_key": neg["leaf_key"], "pq": False}
        mres = rep.auth["mldsa"]
        if md is not None:
            name = mres["scheme"] or "ML-DSA"
            if name not in supported:
                supported[name] = {"result": mres["result"], "probe": md.id, "leaf_key": mres["leaf_key"], "pq": True}
        pq_ok = [k for k, v in supported.items() if v["pq"] and v["result"] == "accepted"]
        classical_ok = [k for k, v in supported.items() if not v["pq"] and v["result"] == "accepted"]
        ap = rep.probe("auth-preference")
        if ap is not None and ap.result == "accepted" and (ap.certificate_verify or {}).get("scheme"):
            sch = ap.certificate_verify["scheme"]
            pref = {"scheme": sch, "pq": sch.lower().startswith(("mldsa", "slhdsa")), "probe": ap.id,
                    "basis": "chosen when ML-DSA and classical schemes were offered together"}
        elif pq_ok and not classical_ok:
            pref = {"scheme": pq_ok[0], "pq": True, "probe": supported[pq_ok[0]]["probe"],
                    "basis": "the only kind of signature the endpoint used"}
        elif classical_ok and not pq_ok:
            undecided = any(v["pq"] and v["result"] == "inconclusive" for v in supported.values())
            pref = {"scheme": classical_ok[0], "pq": False, "probe": supported[classical_ok[0]]["probe"],
                    "basis": "ML-DSA probe inconclusive" if undecided else "the only kind of signature the endpoint used"}
        elif pq_ok and classical_ok:
            pref = {"scheme": "", "pq": None, "probe": ap.id if ap else "", "basis": "inconclusive: the mixed offer got no clear answer"}
        else:
            pref = {"scheme": "", "pq": None, "probe": "", "basis": "inconclusive: no signature was observed"}
        if not pq_ok and not classical_ok:
            fb = {"result": "inconclusive", "detail": "no signature was observed"}
        elif classical_ok:
            fb = {"result": "accepted", "detail": f"clients that verify only classical signatures are served {classical_ok[0]}"}
        else:
            fb = {"result": "rejected", "detail": "only post-quantum signatures were used"}
        rep.auth.update({
            "supported": supported, "preferred": pref, "fallback": fb,
            "status": ("inconclusive" if not (pq_ok or classical_ok) else "pq-enforced" if not classical_ok
                       else "pq-available" if pq_ok else "classical-only"),
        })

    def _clients(self, rep: TLSReport) -> None:
        """What each client profile negotiates, worked out from the probe answers."""
        kx = rep.kx
        sup = {g for g, s in kx["supported"].items() if s["result"] == "accepted"}
        refused = {g for g, s in kx["supported"].items() if s["result"] == "rejected"}
        for p in rep.probes:
            if p.result == "rejected" and not p.derived_from and "TLSv1.3" in p.offer.get("versions", []):
                refused.update(p.offer.get("groups", []))
        v13 = rep.versions.get("TLSv1.3") == "accepted"
        v12 = rep.versions.get("TLSv1.2") == "accepted"
        pref = kx["preferred"].get("result")
        fb = kx["fallback"]
        rows = []
        for cid, c in datastore.load("clients.yaml")["tls"].items():
            row: dict[str, Any] = {"client": cid, "name": c["name"], "basis": "derived", "source": c["source"]}
            if "TLSv1.3" in c["versions"] and v13:
                common = [g for g in c["groups"] if g in sup]
                pq_common = [g for g in common if is_pq(g)]
                if pq_common and pref in ("post-quantum", "client order", "not tested") and (
                        pref != "client order" or c["groups"].index(pq_common[0]) == c["groups"].index(common[0])):
                    g = pq_common[0]
                elif common:
                    g = next((x for x in common if not is_pq(x)), common[0]) if pref == "classical" else common[0]
                elif fb.get("via") == "classical-13" and fb.get("group") in c["groups"]:
                    g = fb["group"]
                else:
                    g = ""
                if g:
                    row.update({"result": "connects", "version": "TLSv1.3", "group": g, "pq": is_pq(g),
                                "hrr": g not in c["key_shares"]})
                elif all(x in refused for x in c["groups"]):
                    row.update({"result": "refused", "version": "TLSv1.3", "group": "", "pq": False,
                                "detail": "every group this client offers was refused with an alert"})
                else:
                    row.update({"result": "undetermined", "version": "TLSv1.3", "group": "", "pq": False,
                                "detail": "no group from this client was seen accepted"})
            elif "TLSv1.2" in c["versions"] and v12:
                t12 = rep.probe("tls12")
                row.update({"result": "connects", "version": "TLSv1.2", "group": t12.group if t12 else "",
                            "pq": False})
            elif rep.versions.get("TLSv1.3") == "inconclusive" or rep.versions.get("TLSv1.2") == "inconclusive":
                row.update({"result": "undetermined", "group": "", "pq": False})
            else:
                row.update({"result": "refused", "group": "", "pq": False})
            rows.append(row)
        rep.clients = rows


def _rank_strength(s: str) -> int:
    return {"completed-handshake": 3, "server-share": 2, "retry-request": 1}.get(s, 0)


def _scheme_code(name: str) -> int | None:
    for c, e in registry.tls_sigschemes().items():
        if e["name"] == name:
            return c
    return None


def _leaf_key(certs: list[bytes]) -> str:
    return _key_name(bytes(certs[0])) if certs else ""


@functools.lru_cache(maxsize=512)
def _key_name(der: bytes) -> str:
    """The same leaf comes back from every probe of an endpoint; it is parsed once."""
    try:
        from kvant.artefacts.certs import analyse_certificate

        return analyse_certificate(der)["key"]["name"]
    except Exception:  # noqa: BLE001 - unusual certificates are reported elsewhere
        return ""


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
