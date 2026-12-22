"""Scan orchestration: targets -> scope checks -> discovery -> probes and
file analysis -> asset inventory -> risk, standards, scores, fixes.

Every network action is checked against the scope first. Anything outside
it is refused and recorded in the result.
"""

from __future__ import annotations

import asyncio
import contextlib
import fnmatch
import ipaddress
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kvant import __version__, catalogue, clock, datastore, fingerprint, risk, scoring, standards
from kvant.model import Asset, Finding, ScanResult, now_iso
from kvant.ratelimit import Limiter
from kvant.scope import OutOfScope, Scope
from kvant.targets import classify_target, read_list


@dataclass
class Options:
    targets: list[str] = field(default_factory=list)
    scope_file: str = ""
    ports: list[int] = field(default_factory=list)
    all_ports: bool = False
    enumerate: bool | None = None
    discover: bool | None = None
    standards: list[str] = field(default_factory=list)
    max_files: int = 200_000
    ai: dict[str, Any] = field(default_factory=dict)
    full: bool = False
    ca_file: str = ""
    insecure: bool = False
    third_party: bool = False  # handshake with provider hosts found through CNAME and MX
    resolve: dict[str, list[str]] = field(default_factory=dict)  # name -> addresses, instead of DNS
    concurrency: int = 0  # connections open at once; 0 keeps the scope limit
    per_target: int = 0  # connections open at once to one address and port; 0 keeps the scope limit
    rate: float = 0.0  # new connections per second to one address; 0 keeps the scope limit
    scope: Scope | None = None  # a scope already loaded; targets outside it are refused
    log: Callable[[str], None] = lambda s: None
    # progress(event, key, what, assets, findings): "start" when a check begins, "done" with the assets it produced
    progress: Callable[..., None] = lambda *a, **k: None


def _disc(key: str, sub: str = "network"):
    return datastore.load("discovery.yaml")[sub][key]["value"]


def _exposure(address: str) -> str:
    try:
        return "internet" if ipaddress.ip_address(address).is_global else "internal"
    except ValueError:
        return "unknown"


class Scan:
    def __init__(self, opts: Options):
        self.o = opts
        self._t0 = time.monotonic()
        self.log = opts.log
        if opts.scope is not None:
            self.scope = opts.scope
        elif opts.scope_file:
            self.scope = Scope.load(opts.scope_file)
        else:
            self.scope = Scope.from_targets(self._expand(opts.targets))
        if opts.enumerate is not None:
            self.scope.enumerate = opts.enumerate
        if opts.discover is not None:
            self.scope.discover = opts.discover
        if opts.third_party:
            self.scope.third_party_handshake = True
        lim = self.scope.limits
        if opts.concurrency:
            lim.concurrency = opts.concurrency
        if opts.per_target:
            lim.per_target_concurrency = opts.per_target
        if opts.rate:
            lim.per_host_rate = opts.rate
            lim.global_rate = max(lim.global_rate, opts.rate)
        self.limiter = Limiter(lim.per_host_rate, lim.global_rate, lim.concurrency, lim.per_target_concurrency)
        self.r = ScanResult(tool_version=__version__, started=now_iso(), targets=list(opts.targets),
                            scope_file=self.scope.file, data_version=datastore.versions())
        self.r.settings["scope"] = self.scope.describe()
        self.assets: dict[str, Asset] = {}
        self.seen_hosts: set[str] = set()
        self.dns_info: dict[str, Any] = {}
        self.url_paths: dict[str, str] = {}  # host:port -> URL target with a path
        self.scheme_services: dict[str, dict[str, Any]] = {}  # host:port -> service named by a URL scheme

    # ------------------------------------------------------------ helpers
    @staticmethod
    def _expand(targets: list[str]) -> list[str]:
        from kvant.discovery import scanxml

        out = []
        for t in targets:
            kind, v = classify_target(t)
            if kind == "list":
                out.extend(read_list(v))
            elif kind == "path" and scanxml.is_scan_xml(v):
                out.extend(scanxml.targets(v))
            else:
                out.append(t)
        return out

    def refuse(self, target: str, why: str) -> None:
        self.r.refused.append({"target": target, "reason": why})
        self.log(f"  refused {target}: {why}")

    def error(self, target: str, err: str) -> None:
        self.r.errors.append({"target": target, "error": err})

    def add_asset(self, a: Asset) -> Asset:
        if a.id in self.assets:
            return self.assets[a.id]
        self.assets[a.id] = a
        return a

    def add(self, findings: list[Finding]) -> None:
        self.r.findings.extend(findings)

    @contextlib.contextmanager
    def step(self, key: str, what: str):
        """Report one check to the progress display: started, then done with the assets it added."""
        before = set(self.assets)
        self.o.progress("start", key, what)
        try:
            yield
        finally:
            self.o.progress("done", key, what, [a for i, a in self.assets.items() if i not in before],
                            self.r.findings)

    def _targets(self) -> list[str]:
        if self.o.targets:
            return self._expand(self.o.targets)
        s = self.scope
        out = [d for d in s.domains if not d.startswith("*.")]
        out += [str(c) for c in s.cidrs]
        out += [str(p) for p in s.paths]
        out += s.repos + [f"image:{i}" for i in s.images if "*" not in i]
        out += [f"aws:{p}" for p in (s.cloud.get("aws", {}) or {}).get("profiles", [""])] if s.cloud.get("aws") \
            else []
        return out

    # ------------------------------------------------------------ run
    def run(self) -> ScanResult:
        clock.mark("scan set up")
        asyncio.run(self._run())
        clock.mark("probing")
        r = self.finish()
        clock.mark("findings and scoring")
        return r

    async def _run(self) -> None:
        net_jobs = []
        for t in self._targets():
            kind, v = classify_target(t)
            try:
                if kind in ("domain", "host", "url"):
                    net_jobs.append(self.network_target(kind, v, t))
                elif kind == "cidr":
                    net = ipaddress.ip_network(v, strict=False)
                    if not self.scope.cidrs or not any(net.subnet_of(c) for c in self.scope.cidrs
                                                       if c.version == net.version):
                        self.refuse(t, "CIDR outside the scope")
                        continue
                    if net.num_addresses > _disc("max_cidr_hosts"):
                        self.refuse(t, f"CIDR larger than {_disc('max_cidr_hosts')} addresses; split it")
                        continue
                    for ip in (net.hosts() if net.num_addresses > 2 else net):
                        net_jobs.append(self.network_target("host", str(ip), t, quiet=True))
                elif kind == "path":
                    self.scope.check_path(v)
                    with self.step(t, "code and files"):
                        self.local_target(Path(v), t)
                elif kind == "repo":
                    if not self.scope.repo_allowed(v):
                        self.refuse(t, "repository not listed in the scope")
                        continue
                    with self.step(t, "repository"):
                        self.repo_target(v)
                elif kind == "image":
                    if not self.scope.image_allowed(v):
                        self.refuse(t, "image not listed in the scope")
                        continue
                    with self.step(t, "image"):
                        self.image_target(v)
                elif kind == "cloud":
                    prefix, _, rest = v.partition(":")
                    listed = prefix == "aws" and self.scope.cloud.get("aws") or \
                        rest in [str(x) for x in (self.scope.cloud.get(prefix) or [])]
                    if not self.scope.implicit and not listed:
                        self.refuse(t, f"{prefix} target not listed under cloud.{prefix} in the scope")
                        continue
                    with self.step(t, "key inventory"):
                        self.cloud_target(v)
                else:
                    self.error(t, "target not recognised (domain, host[:port], URL, CIDR, path, git URL, "
                                  "image:REF, aws:[profile])")
            except OutOfScope as e:
                self.refuse(t, str(e))
        if net_jobs:
            await asyncio.gather(*net_jobs)
        await self.provider_handshakes()

    async def provider_handshakes(self) -> None:
        """Only when the scope sets third_party_handshake: standard TLS
        handshakes to the provider hosts found through CNAME and MX."""
        if not getattr(self, "_pending_provider", []):
            return
        from kvant.discovery import dns as sdns
        from kvant.net import findings as nf
        from kvant.net.tls import Endpoint, Prober

        lim = self.scope.limits
        for a, target, svc in getattr(self, "_pending_provider", []):
            addrs = await sdns.resolve_addresses(target)
            if not addrs or not await self._port_open(addrs[0], svc["port"]):
                a.scan_notes.append(f"{target}:{svc['port']} not reachable")
                continue
            self.log(f"  provider {a.name}: {target}:{svc['port']}")
            prober = Prober(self.limiter, timeout=lim.timeout, retries=lim.retries, enumerate_all=False)
            rep = await prober.probe(Endpoint(host=target, port=svc["port"], address=addrs[0],
                                              starttls=svc.get("starttls"), service=svc["name"]))
            a.scan_status = "complete" if rep.reachable else "partial"
            a.scan_notes = [n for n in a.scan_notes if "not handshaken" not in n]
            self.add(nf.tls(a, rep, None, svc.get("data_carrying", True)))

    def finish(self) -> ScanResult:
        self.r.assets = list(self.assets.values())
        self.assign_systems()
        self.r.settings["scope_domains"] = list(self.scope.domains)
        risk.apply(self.r, self.scope.assumptions)
        standards.apply(self.r, self.o.standards or None)
        catalogue.apply(self.r)  # finding IDs first: the verdict reads them
        scoring.apply(self.r)
        self.r.finished = now_iso()
        self.r.settings["elapsed_seconds"] = round(time.monotonic() - self._t0, 2)
        from kvant import present, summary, view

        by = present.by_asset(self.r)
        for a in self.r.assets:  # the lines a verdict rests on, each with its probe id
            if a.type in view.NETWORK:
                a.details["evidence"] = present.evidence_lines(a, by.get(a.id, []))
        summary.build(self.r, self.o.ai)
        return self.r

    # ------------------------------------------------------------ network
    async def network_target(self, kind: str, value: str, original: str, quiet: bool = False) -> None:
        port_only: int | None = None
        if kind == "url":
            u = urlsplit(value)
            host = (u.hostname or "").lower()
            port_only = u.port or (443 if u.scheme == "https" else 80 if u.scheme == "http" else None)
            named = self._scheme_service(u.scheme.lower(), u.port)
            if named:
                port_only = named["port"]
                self.scheme_services[f"{host}:{port_only}"] = named
            if u.scheme == "https" and u.path not in ("", "/"):
                self.url_paths[f"{host}:{port_only}"] = value
        elif kind == "host" and value.startswith("[") and "]:" in value:
            h6, p = value[1:].split("]:", 1)
            host, port_only = h6.lower(), int(p)
        elif kind == "host" and value.count(":") == 1:
            host, p = value.rsplit(":", 1)
            port_only = int(p)
        else:
            host = value.lower().rstrip(".")
        if not self.scope.host_allowed(host):
            self.refuse(original, f"{host} is outside the scope")
            return
        if host in self.seen_hosts and port_only is None:
            return
        self.seen_hosts.add(host)
        is_ip = _is_ip(host)
        names = [host]
        if not is_ip and host in self.o.resolve:
            addrs = list(self.o.resolve[host])
            self.add_asset(Asset(id=f"dns:{host}", type="domain", name=host, source=f"target {original} (--resolve)",
                                 tags={"dns": "given with --resolve"}))
        elif not is_ip:
            from kvant.discovery import ct, providers
            from kvant.discovery import dns as sdns  # slow to load; an address target never needs it

            info = await sdns.lookup(host, srv=self.scope.discover and kind == "domain")
            self.dns_info[host] = info
            dom = self.add_asset(Asset(id=f"dns:{host}", type="domain", name=host, source=f"target {original}"))
            dom.tags["dns"] = "resolved" if info.addresses else "no A/AAAA"
            self._dns_findings(dom, info)
            if kind == "domain":
                await self._dnssec(dom, host)
            provs = []
            for cname in info.cname:
                m = providers.match(cname, "cname")
                if m:
                    provs.append(self._provider(m, cname, "CNAME", host))
            for _, mx in info.mx:
                m = providers.match(mx, "mx")
                if m:
                    provs.append(self._provider(m, mx, "MX", host))
                elif self.scope.host_allowed(mx) and mx not in self.seen_hosts:
                    await self.network_target("host", f"{mx}:25", f"MX of {host}")
            if provs:
                dom.tags["providers"] = ",".join(sorted(set(provs)))
            for s in info.srv:
                if self.scope.host_allowed(s["target"]):
                    await self.network_target("host", f"{s['target']}:{s['port']}", f"SRV {s['service']}.{host}")
            if self.scope.discover and kind == "domain":
                found, err = await ct.names_for(host)
                if err:
                    self.error(f"ct:{host}", err)
                extra = [n for n in found if n != host and self.scope.host_allowed(n)][:_disc("max_ct_names")]
                self.log(f"  {host}: {len(extra)} name(s) from certificate transparency")
                await asyncio.gather(*[self.network_target("domain", n, f"CT for {host}", quiet=True) for n in extra
                                       if n not in self.seen_hosts])
            addrs = info.addresses
            if not addrs:
                if not quiet:
                    self.error(original, f"{host}: no A or AAAA record")
                return
        else:
            addrs = [host]
        allowed = [a for a in addrs if self.scope.ip_allowed(a)]
        for a in addrs:
            if a not in allowed:
                self.refuse(f"{host} ({a})", "resolved address outside the scope")
        if not allowed:
            return
        named = self.scheme_services.get(f"{host}:{port_only}")
        services = [named] if named else self._services(port_only)
        await asyncio.gather(*[self.probe_service(host, allowed, svc, names) for svc in services])

    @staticmethod
    def _scheme_service(scheme: str, port: int | None) -> dict[str, Any] | None:
        """The service a URL scheme names (smtp://, imap://, ssh://, ...), on the URL's port."""
        doc = datastore.load("ports.yaml")
        entry = (doc.get("schemes") or {}).get(scheme)
        if not entry:
            return None
        base = next((s for s in doc["services"] if s["name"] == entry["service"]), None)
        if base is None:
            return None
        extra = {k: v for k, v in entry.items() if k not in ("service", "source")}
        return {**base, **extra, "port": port or base["port"], "explicit": True}

    def _services(self, port_only: int | None) -> list[dict[str, Any]]:
        svcs = datastore.load("ports.yaml")["services"]
        by_port = {s["port"]: s for s in svcs}
        if port_only is not None:
            return [{**by_port.get(port_only, {"port": port_only, "name": f"tcp/{port_only}", "proto": "tls",
                                               "http": port_only in (443, 8443), "data_carrying": True}),
                     "explicit": True}]
        ports = self.o.ports or self.scope.ports
        if ports:
            return [by_port.get(p, {"port": p, "name": f"tcp/{p}", "proto": "tls", "data_carrying": True})
                    for p in ports]
        return [s for s in svcs if s.get("default") or self.o.all_ports]

    async def _port_open(self, address: str, port: int) -> bool:
        try:
            async with self.limiter.slot(address, port):
                _, w = await asyncio.wait_for(asyncio.open_connection(address, port), _disc("port_check_timeout"))
                w.close()
                try:
                    await w.wait_closed()
                except OSError:
                    pass
            return True
        except (OSError, asyncio.TimeoutError):
            return False

    async def _sniff(self, address: str, port: int) -> str:
        """Ports not in data/ports.yaml, one connection: "closed", "ssh" (banner first) or "open".
        The wait for a banner scales with the TCP connect time."""
        lo, hi, factor = _disc("ssh_banner_wait")
        try:
            async with self.limiter.slot(address, port):
                t0 = asyncio.get_running_loop().time()
                r, w = await asyncio.wait_for(asyncio.open_connection(address, port), _disc("port_check_timeout"))
                rtt = asyncio.get_running_loop().time() - t0
                try:
                    first = await asyncio.wait_for(r.read(4), min(hi, max(lo, factor * rtt)))
                except asyncio.TimeoutError:
                    first = b""
                w.close()
            return "ssh" if first == b"SSH-" else "open"
        except (OSError, asyncio.TimeoutError):
            return "closed"

    async def probe_service(self, host: str, addresses: list[str] | str, svc: dict[str, Any], names: list[str]) -> None:
        if isinstance(addresses, str):
            addresses = [addresses]
        address = addresses[0]
        port, proto = svc["port"], svc["proto"]
        exposure = _exposure(address)
        lim = self.scope.limits
        if proto == "ike":
            from kvant.net import ike

            rep = await ike.probe(host, port, address, self.limiter, timeout=lim.timeout)
            if not rep.reachable:
                return
            a = self.add_asset(Asset(id=f"ike://{host}:{port}", type="ike-endpoint", name=f"{host}:{port} (IKEv2)",
                                     source="port probe", exposure=exposure, tags={"address": address}))
            from kvant.net import findings as nf

            self.add(nf.ike(a, rep))
            return
        unknown = svc["name"].startswith("tcp/")
        # One named endpoint on one address needs no connection spent on asking whether the port is open
        # or what speaks on it: the first probe answers both. A sweep keeps the cheap check.
        direct = bool(svc.get("explicit")) and len(addresses) == 1 and proto in ("tls", "starttls", "ssh")
        # A named endpoint with several addresses still needs to know which of them answer, but not a
        # wait for a banner: a server that speaks first is recognised by the first probe.
        named = bool(svc.get("explicit")) and proto in ("tls", "starttls", "ssh")
        if direct:
            state = "open"
        elif unknown and not named:
            state = await self._sniff(address, port)
        else:
            state = "open" if await self._port_open(address, port) else "closed"
        if state == "closed":
            open_ = [x for x in addresses[1:] if await self._port_open(x, port)]
            if not open_:
                return
            address, addresses = open_[0], open_
            if unknown and not named:
                state = await self._sniff(address, port)
        if state == "ssh":
            svc = {**svc, "proto": "ssh", "name": "ssh"}
            proto = "ssh"
        self.log(f"  {host}:{port} open ({svc['name']})")
        with self.step(f"{host}:{port}", svc["name"]):
            if proto == "ssh":
                await self._probe_ssh(host, port, address, exposure, closed_is_quiet=direct)
            elif proto == "plain":
                await self._probe_plain(host, port, addresses, svc, exposure)
            else:
                await self._probe_tls(host, port, addresses, svc, exposure)

    async def _probe_plain(self, host: str, port: int, addresses: list[str], svc: dict[str, Any], exposure: str) -> None:
        """Ports where the service may answer without TLS: one standard greeting."""
        from kvant.findings import check
        from kvant.model import Context, Evidence
        from kvant.net import plain

        lim = self.scope.limits
        address = addresses[0]
        async with self.limiter.slot(address, port):
            res = await plain.check(svc["plain"], host, address, port, lim.timeout)
        a = self.add_asset(Asset(id=f"{svc['plain']}://{host}:{port}", type="service-endpoint",
                                 name=f"{host}:{port}", source="port probe", exposure=exposure,
                                 tags={"address": address, "service": svc["name"]}))
        a.details["plaintext"] = res.public()
        _coverage_note(a, svc.get("area", ""))
        ctx = Context(use="security", environment=a.environment, exposure=exposure, data_carrying=True,
                      reasons=[f"{svc['name']} service"])
        ev = [Evidence(kind="handshake", location=f"{host}:{port}", data=res.public(), excerpt=res.detail[:200])]
        if res.encryption == "required":
            self.add([check(a.id, "tls-required", ev, detail=res.detail + ".", context=ctx)])
        elif res.encryption == "not-supported":
            self.add([check(a.id, "tls-not-offered", ev, detail=res.detail + ".", context=ctx)])
        elif res.result == "plaintext":
            self.add([check(a.id, "plaintext-accepted", ev, detail=f"{svc['name']}: {res.detail}.", context=ctx,
                            title=f"Plaintext {svc['name']} answers on port {port}")])
        elif res.result in ("inconclusive", "unreachable"):
            a.scan_status = "partial"
            a.scan_notes.append(f"plaintext check inconclusive: {res.detail}")
        if svc.get("tls_too"):
            await self._probe_tls(host, port, addresses, {**svc, "proto": "tls"}, exposure, only_if_tls=True)

    async def _probe_ssh(self, host: str, port: int, address: str, exposure: str,
                         closed_is_quiet: bool = False) -> None:
        from kvant.net import ssh

        lim = self.scope.limits
        rep = await ssh.probe(host, port, address, self.limiter, timeout=lim.timeout, retries=lim.retries)
        # the findings code and the certificate parser load once there is an answer to work on
        from kvant.net import findings as nf
        if not rep.reachable and closed_is_quiet:
            return
        a = self.add_asset(Asset(id=f"ssh://{host}:{port}", type="ssh-endpoint", name=f"{host}:{port}",
                                 source="port probe", exposure=exposure, tags={"address": address}))
        a.software = fingerprint.match("ssh_banner", rep.software)
        _coverage_note(a, "ssh")
        if not rep.reachable:
            a.scan_status = "failed"
            a.scan_notes.append(rep.error)
        kex, fb = rep.negotiated.get("kex", ""), (rep.fallback or {}).get("result")
        status = "inconclusive" if not kex else \
            ("pq-enforced" if fb == "refused" else "pq-with-fallback") if _is_pq(kex) else \
            "pq-available-not-negotiated" if any(_is_pq(k) for k in rep.offered.get("kex", [])) else "classical-only"
        a.details["ssh"] = {"status": status, "banner": rep.banner, "negotiated": rep.negotiated, "preferred": rep.preferred,
                            "offered": rep.offered, "exchange": rep.exchange, "fallback": rep.fallback,
                            "clients": rep.clients, "strict_kex": rep.strict_kex}
        self.add(nf.ssh(a, rep))

    async def _probe_tls(self, host: str, port: int, addresses: list[str], svc: dict[str, Any], exposure: str,
                         only_if_tls: bool = False) -> None:
        from kvant.net import http as nhttp
        from kvant.net.tls import Endpoint, Prober

        lim = self.scope.limits
        prober = getattr(self, "_prober", None)  # one for the scan: its offers and suite lists are the same for every endpoint
        if prober is None:
            prober = self._prober = Prober(self.limiter, timeout=lim.timeout, retries=lim.retries,
                                           full=self.o.full or self.scope.enumerate)
        address = addresses[0]
        ep = Endpoint(host=host, port=port, address=address, starttls=svc.get("starttls"), service=svc["name"],
                      http=bool(svc.get("http")))
        if only_if_tls:
            first = await prober.run(ep, "modern", prober._offer("modern", ep), "hello")
            if first.result not in ("accepted", "retry", "rejected"):
                return
        rep = await prober.probe(ep)
        if rep.error == "ssh-banner":
            await self._probe_ssh(host, port, address, exposure)
            return
        first = rep.probe("modern")
        if first is not None and first.result == "unreachable" and svc.get("explicit") and len(addresses) == 1:
            return  # nothing listens there: same outcome as the port check this probe replaced
        a = self.add_asset(Asset(id=f"tls://{host}:{port}", type="tls-endpoint", name=f"{host}:{port}",
                                 source="port probe", exposure=exposure,
                                 tags={"address": address, "service": svc["name"]}))
        http_info = None
        if svc.get("http") and rep.reachable and not rep.http:
            http_info = await nhttp.headers(host, port, address, self.limiter, lim.timeout)
        headers = rep.http or http_info or {}
        if headers.get("server"):
            a.software = fingerprint.match("http_server", headers.get("server", ""))
        if rep.preamble.get("banner"):
            a.software += fingerprint.match("smtp_banner", rep.preamble["banner"])
        if not rep.reachable:
            a.scan_status = "failed"
            a.scan_notes.append(rep.error)
        dom = self.assets.get(f"dns:{host}")
        if dom and dom.tags.get("providers"):
            a.tags["providers"] = dom.tags["providers"]
        # the findings code and the certificate parser load once there is an answer to work on
        from kvant.net import findings as nf
        from kvant.net import validate

        validation = validate.check(host, rep.certificates, self.o.ca_file) if rep.certificates else None
        backends = await self._backends(prober, ep, rep, addresses, headers) if rep.reachable else []
        quic_res = None
        info = self.dns_info.get(host)
        alt = headers.get("alt-svc", "")
        rr_h3 = any("h3" in str(r.get("alpn", "")) for r in (info.https if info else []))
        if rep.reachable and svc.get("http") and ("h3" in alt or rr_h3):
            from kvant.net import quic

            qport = _alt_svc_port(alt) or port
            async with self.limiter.slot(address):
                quic_res = await quic.probe(host, address, qport, lim.timeout, None if _is_ip(host) else host)
        ech_cfgs: list[dict[str, Any]] = []
        if info and port == 443:
            from kvant.net import ech

            for r in info.https:
                if r.get("ech"):
                    try:
                        ech_cfgs.extend(ech.parse(r["ech"]))
                    except Exception as e:  # noqa: BLE001 - a malformed record is noted, not fatal
                        a.scan_notes.append(f"ECH record not read: {e}")
        _coverage_note(a, svc.get("area", "") or "tls")
        if rep.reachable and not rep.tls_refused and (svc.get("http") or f"{host}:{port}" in self.url_paths):
            await self._identity(host, port, a)
        if not rep.full and rep.reachable:
            a.scan_notes.append("targeted probes; --full adds every group, TLS 1.0 and SSL 3.0 on their own, "
                                "cipher suite enumeration and observed client handshakes")
        a.details["tls"] = {
            "status": rep.kx.get("status"), "key_exchange": rep.kx, "authentication": rep.auth,
            "versions": rep.versions, "clients": rep.clients, "large_hello": rep.large_hello,
            "backends": backends, "validation": validation, "chain_source": rep.chain_source,
            "quic": quic_res.public() if quic_res else None, "ech": ech_cfgs,
            "probes": rep.transcript, "connections": rep.handshakes, "full": rep.full,
        }
        self.add(nf.tls(a, rep, http_info, svc.get("data_carrying", True), validation=validation,
                        insecure=self.o.insecure, quic=quic_res, ech=ech_cfgs, backends=backends))

    async def _identity(self, host: str, port: int, tls_asset: Asset) -> None:
        """OIDC discovery and JWKS on port 443; a URL target read as JWKS, OIDC or SAML metadata."""
        from kvant import identity
        from kvant.model import Context

        lim = self.scope.limits
        verify: Any = False if self.o.insecure else (self.o.ca_file or True)
        base = f"https://{host}" + ("" if port == 443 else f":{port}")
        urls = []
        if f"{host}:{port}" in self.url_paths:
            urls.append(self.url_paths[f"{host}:{port}"])
        if port == 443:
            urls += [base + p for p in identity._cfg()["paths"]["value"]]
        seen: set[str] = set()
        while urls:
            url = urls.pop(0)
            if url in seen or len(seen) >= 4:
                continue
            seen.add(url)
            try:
                async with self.limiter.slot(tls_asset.tags.get("address", host)):
                    status, ctype, body = await identity.fetch(url, lim.timeout, verify)
            except Exception as e:  # noqa: BLE001 - network and TLS errors are notes, not failures
                tls_asset.scan_notes.append(f"{url}: {type(e).__name__}")
                continue
            if status != 200:
                continue
            kind, doc = identity.sniff(body, ctype)
            if not kind:
                continue
            a = self.add_asset(Asset(id=f"idp:{url}", type="identity-provider", name=url, source=f"HTTPS {host}:{port}",
                                     exposure=tls_asset.exposure, tags={"document": kind}))
            _coverage_note(a, "identity")
            ctx = Context(use="security", environment=a.environment, exposure=a.exposure, data_carrying=False,
                          reasons=[f"identity provider {kind}"])
            a.details["identity"] = {"kind": kind, "url": url}
            self.add(identity.findings_for(a.id, url, kind, doc, ctx))
            if kind == "oidc" and isinstance(doc.get("jwks_uri"), str):
                ju = doc["jwks_uri"]
                if ju.startswith("https://") and identity.same_scope(ju, self.scope.host_allowed):
                    urls.append(ju)
                else:
                    self.refuse(ju, "jwks_uri outside the scope or not https")

    async def _backends(self, prober, ep, rep, addresses: list[str], headers: dict[str, str]) -> list[dict[str, Any]]:
        """Every resolved address: the modern probe, and the full set where it differs."""
        from dataclasses import replace

        cdn = self._cdn(ep.host, headers)

        def row(addr: str, p, full=None) -> dict[str, Any]:
            g = p.group if p else ""
            r = {"address": addr, "family": "IPv6" if ":" in addr else "IPv4", "result": p.result if p else "",
                 "group": g, "version": p.version if p else "", "pq": bool(g) and _is_pq(g),
                 "cert": _leaf_sha256(p.certificates if p else []), "edge": cdn,
                 "strength": p.strength if p else ""}
            if full is not None:
                r["status"] = full.kx.get("status")
                r["fallback"] = full.kx.get("fallback", {}).get("result")
            return r

        first = rep.probe("modern")
        rows = [row(ep.address, first, rep)]
        for addr in addresses[1:]:
            if not self.scope.ip_allowed(addr):
                continue
            ep2 = replace(ep, address=addr)
            p = await prober.run(ep2, "modern", prober._offer("modern", ep2), "complete",
                                 split_at=int(prober.setting("split_at")))
            r = row(addr, p)
            if p.result == "accepted" and not r["pq"]:
                # one more handshake settles this address: does it take a post-quantum group when asked for one?
                o = prober._offer("modern", ep2)
                o.groups, o.key_shares = [g for g in o.groups if _is_pq(g)], []
                q = await prober.run(ep2, "pq-on-request", o, "complete") if o.groups else None
                got = q and (q.result in ("accepted", "retry"))
                r["pq_on_request"] = bool(got) if q and q.result in ("accepted", "retry", "rejected") else None
                r["probe"] = "modern, pq-on-request"
            # The one handshake shows whether this address differs. Its own fallback and group list take a
            # whole probe set more, which --full asks for.
            if (r["group"], r["version"], r["cert"]) != (rows[0]["group"], rows[0]["version"], rows[0]["cert"]) \
                    and p.result == "accepted" and prober.full:
                full = await prober.probe(ep2)
                r = row(addr, full.probe("modern"), full)
            rows.append(r)
        return rows

    def _cdn(self, host: str, headers: dict[str, str]) -> str:
        """CDN edge when DNS (CNAME) or response headers say so; empty when it cannot be told."""
        from kvant.discovery import providers

        info = self.dns_info.get(host)
        for c in (info.cname if info else []):
            m = providers.match(c, "cname")
            if m and m[1].get("type") == "cdn":
                return f"CDN edge: {m[1]['name']} (CNAME {c})"
        for p in datastore.load("providers.yaml").get("providers", {}).values():
            for h, prefix in (p.get("headers") or {}).items():
                v = headers.get(h.lower())
                if v is not None and str(v).startswith(prefix or ""):
                    return f"CDN edge: {p['name']} ({h} header)"
        return ""

    async def _dnssec(self, dom: Asset, host: str) -> None:
        from kvant.discovery import dns as sdns
        from kvant.findings import from_name
        from kvant.model import Context, Evidence

        keys, errors = await sdns.dnskeys(host)
        if errors:
            dom.scan_notes.append(f"DNSKEY lookup: {', '.join(errors)}")
        if not keys:
            return
        _coverage_note(dom, "dnssec")
        reg = {e["code"]: e for e in datastore.load("registry/dnssec_algorithms.yaml")["algorithms"]}
        dom.details["dnssec"] = keys
        ctx = Context(use="security", environment=dom.environment, exposure="internet", data_carrying=False,
                      reasons=["DNSSEC zone signing key"])
        for code in sorted({k["algorithm"] for k in keys}):
            e = reg.get(code)
            ks = [k for k in keys if k["algorithm"] == code]
            ev = [Evidence(kind="dnssec", location=f"{host} DNSKEY", data={"keys": ks, "registry": e or {}},
                           excerpt=f"DNSKEY algorithm {code} ({e['mnemonic'] if e else 'unassigned'}), "
                                   f"{len(ks)} key(s): {', '.join(k['role'] + ' ' + str(k['key_tag']) for k in ks)}")]
            name = e["algorithm"] if e else f"DNSSEC algorithm {code}"
            f = from_name(dom.id, f"DNSSEC {e['mnemonic'] if e else code} (algorithm {code})", "authentication", name,
                          "signature", ev, ctx, agility="config")
            if e and e.get("use_for_signing") == "MUST NOT" and f.verdict != "weak":
                f.classification.verdict = "weak"
                f.classification.reason += " The IANA registry marks it MUST NOT for signing."
                f.finalise()
            self.add([f])

    def _dns_findings(self, dom: Asset, info) -> None:
        dom.tags.update({"cname": ",".join(info.cname)[:200], "mx": ",".join(m for _, m in info.mx)[:200]})
        dom.scan_notes.append(f"DNS: {len(info.a)} A, {len(info.aaaa)} AAAA, {len(info.cname)} CNAME, "
                              f"{len(info.mx)} MX, {len(info.https)} HTTPS/SVCB, {len(info.srv)} SRV")
        dom.tags["https_rr"] = "yes" if info.https else "no"
        sts = next((x for x in getattr(info, "mta_sts", []) if x.lower().startswith("v=stsv1")), "")
        dom.details["dns"] = {"caa": list(info.caa), "mx": [m for _, m in info.mx],
                              "mta_sts": {"record": sts, "mode": getattr(info, "mta_sts_mode", "")}}
        import yaml

        dom.tags["dns_evidence"] = yaml.safe_dump({"a": info.a, "aaaa": info.aaaa, "cname": info.cname,
                                                  "mx": [m for _, m in info.mx], "https": info.https[:3]},
                                                 default_flow_style=True, width=1000)[:1000]

    def _provider(self, m, target: str, via: str, host: str) -> str:
        pid, p = m
        a = self.add_asset(Asset(id=f"provider:{pid}", type="third-party", name=p.get("name", pid),
                                 source=f"{via} {host} -> {target}", third_party=pid, exposure="internet",
                                 tags={"via": via, "target": target}))
        if a.scan_status == "complete" and not a.tags.get("observed"):
            a.scan_status = "partial"
            a.scan_notes.append("Provider crypto not handshaken (third_party_handshake is off)." if
                                not self.scope.third_party_handshake else "Provider crypto observed by handshake.")
        if self.scope.third_party_handshake and not a.tags.get("observed"):
            a.tags["observed"] = target
            port = 25 if via == "MX" else 443
            svc = next((s for s in datastore.load("ports.yaml")["services"] if s["port"] == port), None)
            if svc:
                self._pending_provider = getattr(self, "_pending_provider", [])
                self._pending_provider.append((a, target, svc))
        return pid

    # ------------------------------------------------------------ files
    def local_target(self, path: Path, label: str, asset: Asset | None = None) -> Asset:
        from kvant.artefacts import binaries, deps, keys
        from kvant.code import engine as code
        from kvant.configscan import engine as configscan

        path = path.resolve()
        a = asset or self.add_asset(Asset(id=f"path:{path}", type="repository" if path.is_dir() else "file",
                                          name=label if label else str(path), source="local path",
                                          exposure="unknown"))
        a.tags.setdefault("root", str(path))
        _coverage_note(a, "code")
        self.log(f"  {a.name}: code")
        hints = self._ai_hints(path)
        cres = code.scan(path, a, max_files=self.o.max_files, hint_paths=hints)
        self.add(cres.findings)
        if hints is not None and self.r.ai.get("runs"):
            with_findings = {e.location.rsplit(":", 1)[0] for f in cres.findings for e in f.evidence}
            run_meta = self.r.ai["runs"][-1]
            run_meta["confirmed"] = sorted(h for h in hints if h in with_findings)
            run_meta["no_deterministic_finding"] = sorted(h for h in hints if h not in with_findings)
        a.tags["files_scanned"] = str(cres.files_scanned)
        if cres.skipped:
            a.scan_notes.append(f"{len(cres.skipped)} file(s) not read (size or encoding)")
            a.scan_status = "partial"
        self.log(f"  {a.name}: configuration")
        cf, n = configscan.scan(path, a)
        self.add(cf)
        for sid in sorted(configscan.software_hits(cf) - {""}):
            a.software += fingerprint.match("config", sid)
        self.log(f"  {a.name}: keys, dependencies, binaries")
        self.add(keys.scan(path, a, max_files=self.o.max_files))
        df, dl = deps.scan(path, a, max_files=self.o.max_files)
        self.add(df)
        a.tags["dependencies"] = str(len(dl))
        self.add(binaries.scan(path, a, max_files=self.o.max_files))
        return a

    def _ai_hints(self, path: Path) -> set[str] | None:
        if not self.o.ai.get("enabled"):
            return None
        from kvant.ai import assist

        hints, meta = assist.hint_files(path, self.o.ai)
        self.r.ai.setdefault("runs", []).append(meta)
        return hints

    def repo_target(self, url: str) -> None:
        import shutil
        import subprocess  # nosec B404 - git is run with a fixed argument list, never a shell
        import tempfile

        if not shutil.which("git"):
            self.error(url, "git is not installed")
            return
        td = tempfile.mkdtemp(prefix="kvant-repo-")
        try:
            env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
            cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
                   "-c", "core.symlinks=false", "clone", "--quiet", "--no-tags", "--single-branch",
                   "--depth", str(_disc("clone_depth", "git")), "--", url, td]
            self.log(f"  cloning {url}")
            subprocess.run(cmd, check=True, timeout=_disc("clone_timeout", "git"), env=env,  # noqa: S603  # nosec B603
                           capture_output=True)
            a = self.add_asset(Asset(id=f"repo:{url}", type="repository", name=url, source="git clone",
                                     exposure="unknown", tags={"root": ""}))
            self.local_target(Path(td), url, a)
            for f in self.r.findings:
                if f.asset_id == a.id:
                    for e in f.evidence:
                        e.location = e.location.replace(td + os.sep, "").replace(td, "")
        except subprocess.CalledProcessError as e:
            self.error(url, f"git clone failed: {(e.stderr or b'').decode(errors='replace')[:200]}")
        except subprocess.TimeoutExpired:
            self.error(url, "git clone timed out")
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def image_target(self, ref: str) -> None:
        from kvant.artefacts import containers

        a = self.add_asset(Asset(id=f"image:{ref}", type="image", name=ref, source="container image",
                                 exposure="unknown"))
        _coverage_note(a, "containers")
        self.log(f"  image {ref}")
        try:
            fs, info = containers.scan(ref, a, log=self.log)
            self.add(fs)
            a.tags.update({k: str(v) for k, v in info.items()})
        except Exception as e:  # noqa: BLE001 - an image failure is reported, not fatal
            a.scan_status = "failed"
            a.scan_notes.append(f"{type(e).__name__}: {str(e)[:200]}")
            self.error(ref, f"{type(e).__name__}: {str(e)[:200]}")

    def cloud_target(self, target: str) -> None:
        from kvant.cloud import aws, kms

        prefix, _, rest = target.partition(":")
        if prefix in kms.PROVIDERS:
            try:
                assets, findings = kms.PROVIDERS[prefix](rest)
            except Exception as e:  # noqa: BLE001 - credentials and API errors are reported, not fatal
                self.error(target, f"{type(e).__name__}: {str(e)[:200]}")
                return
            for a in assets:
                _coverage_note(self.add_asset(a), "cloud")
            self.add(findings)
            self.log(f"  {target}: {len(assets)} key(s) or certificate(s)")
            return

        if not aws.available():
            self.error(target, "AWS scanning needs the aws extra: pipx install './kvant-scanner[aws]'")
            return
        try:
            session = aws.session_from(target)
            regions = aws.regions(session, (self.scope.cloud.get("aws") or {}).get("regions"))
        except Exception as e:  # noqa: BLE001
            self.error(target, f"{type(e).__name__}: {str(e)[:200]}")
            return
        for region in regions:
            assets, findings, errors = aws.scan(session, region, log=self.log)
            for a in assets:
                self.add_asset(a)
            self.add(findings)
            self.r.errors.extend(errors)

    # ------------------------------------------------------------ systems
    def assign_systems(self) -> None:
        """Scope file systems group assets and set environment and data class."""
        systems = []
        for name, spec in (self.scope.systems or {}).items():
            spec = {"assets": spec} if isinstance(spec, list) else dict(spec or {})
            systems.append((name, spec))
        for a in self.r.assets:
            keys = [a.name.lower(), a.id.lower(), a.name.split(":")[0].lower()]
            for name, spec in systems:
                if any(fnmatch.fnmatch(k, str(g).lower()) for g in spec.get("assets", []) for k in keys):
                    a.system = a.system or name
                    a.data_class = a.data_class or spec.get("data_class", "")
                    if spec.get("environment"):
                        a.environment = spec["environment"]


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def run(opts: Options) -> ScanResult:
    return Scan(opts).run()



def _alt_svc_port(alt: str) -> int | None:
    import re

    m = re.search(r'h3="[^"]*:(\d+)"', alt or "")
    return int(m.group(1)) if m else None


def _is_pq(name: str) -> bool:
    from kvant.classify import is_pq

    return is_pq(name)


def _leaf_sha256(certs: list[bytes]) -> str:
    import hashlib

    return hashlib.sha256(certs[0]).hexdigest()[:16] if certs else ""


def _coverage_note(a: Asset, area: str) -> None:
    """Every asset carries what its scan area can and cannot see (data/coverage.yaml)."""
    cov = datastore.load("coverage.yaml")["areas"].get(area)
    if cov:
        a.details.setdefault("coverage", {"area": area, "sees": cov["sees"], "cannot_see": cov["cannot_see"]})
