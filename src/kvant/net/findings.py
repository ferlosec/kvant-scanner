"""Turn TLS, SSH and IKE probe reports into findings with evidence."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from kvant import datastore
from kvant.artefacts.certs import analyse_certificate
from kvant.classify import analyse, is_pq
from kvant.findings import check, from_classification, from_name
from kvant.model import INFORMATIONAL, Context, Evidence, Finding
from kvant.net.http import parse_hsts
from kvant.net.ssh import SSHReport, to_evidence
from kvant.net.tls import TLSReport  # noqa: F401 - type in signatures

WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")


def _ctx(asset, data_carrying: bool | None) -> Context:
    return Context(use="security", environment=asset.environment, exposure=asset.exposure,
                   data_carrying=data_carrying, reasons=["network endpoint: cryptography protects the channel"])


def suite_parts(name: str) -> tuple[str, str]:
    """IANA suite name -> (key exchange/auth part, cipher/MAC part)."""
    n = name.removeprefix("TLS_").removeprefix("SSL_")
    if "_WITH_" in n:
        k, c = n.split("_WITH_", 1)
        return k, c
    return "", n


def _probes(rep: TLSReport, *ids: str) -> list[dict[str, Any]]:
    out = []
    for p in rep.probes:
        if any(p.id == i or p.id.startswith(i + ":") for i in ids):
            out.append(p.public())
    return out


def _hello_excerpt(p) -> str:
    if p is None:
        return ""
    if p.derived_from:
        return f"{p.id}: {p.result} (derived from {p.derived_from}: {p.note})"
    o = p.observation or {}
    if o.get("type") == "alert":
        return f"{p.id}: alert {o.get('description')}"
    if o.get("type") == "hello-retry-request":
        return f"{p.id}: HelloRetryRequest group={o.get('group')}"
    if p.result == "accepted":
        extra = " after HelloRetryRequest" if p.hrr_group else ""
        done = ", handshake completed, Finished verified" if p.finished_verified else ""
        return f"{p.id}: ServerHello {p.version} {p.cipher} group={p.group or 'n/a'}{extra}{done}"
    return f"{p.id}: {p.result} ({p.note})" if p.note else f"{p.id}: {p.result}"


def tls(asset, rep: TLSReport, http_info: dict[str, Any] | None, data_carrying: bool, *,
        validation: dict[str, Any] | None = None, insecure: bool = False, quic: Any = None,
        ech: list[dict[str, Any]] | None = None, backends: list[dict[str, Any]] | None = None) -> list[Finding]:
    ep = rep.endpoint
    loc = f"{ep.host}:{ep.port}" + (f" (STARTTLS {ep.starttls})" if ep.starttls else "")
    ctx = _ctx(asset, data_carrying)
    out: list[Finding] = []
    aid = asset.id

    def ev(data: dict[str, Any], excerpt: str = "", kind: str = "handshake") -> Evidence:
        return Evidence(kind=kind, location=loc, data=data, excerpt=excerpt[:300])

    def pev(ids: tuple[str, ...], excerpt: str, **extra) -> Evidence:
        return ev({"probes": _probes(rep, *ids), **extra}, excerpt)

    if rep.tls_refused:
        out.append(check(aid, "tls-not-offered", [ev({"preamble": rep.preamble, "refusal": rep.tls_refused,
                                                      "probes": rep.transcript[:1]}, rep.tls_refused)],
                         detail=f"{ep.starttls or ep.service}: {rep.tls_refused}.", context=ctx))
        return out
    if not rep.reachable:
        out.append(check(aid, "scan-incomplete", [ev({"error": rep.error, "probes": rep.transcript[:5]})],
                         detail=rep.error, context=ctx))
        return out

    kx = rep.kx
    m = rep.probe("modern")
    neg = kx.get("negotiated", {})
    status = kx.get("status", "inconclusive")
    kx_summary = {k: kx.get(k) for k in ("status", "negotiated", "preferred", "fallback")}

    # ---- negotiated
    if neg.get("result") == "accepted":
        group, version = neg.get("group") or "", neg.get("version")
        if group:
            name, label = group, group
        else:
            kpart, _ = suite_parts(neg.get("cipher", ""))
            name, label = kpart or neg.get("cipher", ""), kpart.replace("_", " ") or "unknown"
        f = from_name(aid, f"Key exchange {label} ({version}, negotiated)", "key_exchange", name, "kex",
                      [pev(("modern",), _hello_excerpt(m), key_exchange=kx_summary)], ctx, agility="config")
        f.classification.params["offered"] = rep.probe("modern").offer.get("groups", []) if m else []
        out.append(f)
        if neg.get("hrr") and is_pq(group):
            out.append(check(aid, "pq-needs-retry", [pev(("modern",), _hello_excerpt(m))],
                             detail=f"Requested group: {group}.", context=ctx))
    neg_version = neg.get("version") or "" if neg.get("result") == "accepted" else ""
    neg_cipher_alg = ""
    if neg_version == "TLSv1.3":
        out.append(from_name(aid, "Protocol TLSv1.3 (negotiated)", "protocol_hygiene", "TLSv1.3", "protocol",
                             [pev(("modern",), _hello_excerpt(m))], ctx, agility="config"))
    if neg_version and neg.get("cipher"):
        cpart = suite_parts(neg["cipher"])[1]
        f = from_name(aid, f"Cipher {cpart.replace('_', '-')} ({neg_version}, negotiated)", "symmetric_hash", cpart,
                      "cipher", [pev(("modern",), _hello_excerpt(m))], ctx, agility="config")
        neg_cipher_alg = f.classification.algorithm
        out.append(f)
    for g in kx.get("pq_groups", []):
        if g == neg.get("group"):
            continue
        s = kx["supported"][g]
        p = rep.probe(s.get("probe", ""))
        f = from_name(aid, f"Key exchange {g} (TLSv1.3, supported)", "key_exchange", g, "kex",
                      [pev(("pq-sweep", s.get("probe", "")), _hello_excerpt(p), supported=s)], ctx,
                      agility="config")
        f.rule_id = "KVANT-TLS-KX-PQ-NOT-NEGOTIATED"
        if neg.get("result") == "accepted" and is_pq(neg.get("group", "")):
            f.status = INFORMATIONAL
        out.append(f)

    # ---- status: enforced, fallback, available but not negotiated
    if status == "pq-enforced":
        out.append(check(aid, "pq-enforced", [pev(("classical-13", "tls12", "legacy"),
                                                  "classical TLS 1.3, TLS 1.2 and older refused with alerts")],
                         context=ctx))
    elif status == "pq-with-fallback":
        fb = kx["fallback"]
        p = rep.probe(fb.get("via", ""))
        name = fb.get("group") or suite_parts(fb.get("cipher", ""))[0] or "classical"
        f = check(aid, "classical-fallback", [pev((fb.get("via", ""),), _hello_excerpt(p), fallback=fb)],
                  detail=f"Via {fb.get('via')}: {name} ({fb.get('version')}).", context=ctx,
                  title=f"Classical fallback accepted: {name} ({fb.get('version')})")
        out.append(f)
    elif status == "pq-available-not-negotiated" and neg.get("result") == "accepted":
        out.append(check(aid, "pq-supported-not-negotiated",
                         [pev(("modern", "pq-sweep", "preference"), _hello_excerpt(m), key_exchange=kx_summary)],
                         detail=f"Supported: {', '.join(kx.get('pq_groups', []))}.", context=ctx))
    elif status == "pq-supported":
        out.append(check(aid, "pq-supported-not-negotiated",
                         [pev(("modern", "pq-sweep"), _hello_excerpt(m), key_exchange=kx_summary)],
                         detail=f"Supported: {', '.join(kx.get('pq_groups', []))}. The browser-class offer "
                                "holds none of them and got no TLS 1.3 connection.", context=ctx))
    elif status == "inconclusive" or neg.get("result") == "inconclusive":
        f = check(aid, "scan-incomplete", [pev(("modern", "classical-13", "small-classical", "modern-unsplit"),
                                               _hello_excerpt(m))],
                  detail="The key exchange probes got no conclusive answer.", context=ctx,
                  title="Key exchange inconclusive")
        f.rule_id = "KVANT-TLS-KX-UNKNOWN"
        out.append(f)
    pref = kx.get("preferred", {})
    if pref.get("result") == "client order":
        out.append(check(aid, "pq-not-preferred", [pev(("preference",), _hello_excerpt(rep.probe("preference")))],
                         detail=pref.get("detail", "") + ".", context=ctx))

    # ---- path: large ClientHello
    lh = rep.large_hello
    if lh.get("result") in ("not tolerated", "split not tolerated"):
        out.append(check(aid, "large-hello", [pev(("modern", "modern-unsplit", "small-classical"), lh.get("detail", ""),
                                                  large_hello=lh)],
                         detail=lh.get("detail", "") + ".", context=ctx))

    # ---- protocol versions
    vers = rep.versions
    vev = pev(("modern", "classical-13", "tls12", "legacy", "tls10", "ssl3"), f"versions: {vers}", versions=vers)
    if vers.get("TLSv1.3") == "rejected":
        out.append(check(aid, "tls13-missing", [vev], context=ctx))
    for v in WEAK_PROTOCOLS:
        if vers.get(v) == "accepted":
            f = from_name(aid, f"Protocol {v} accepted", "protocol_hygiene", v, "protocol", [vev], ctx,
                          agility="config")
            if neg_version and neg_version != v:
                f.tier = "offered"  # current clients get neg_version; only old clients reach this one
            out.append(f)
    if vers.get("TLSv1.2") == "accepted" and vers.get("TLSv1.3") == "rejected":
        out.append(from_name(aid, "Highest protocol TLSv1.2", "protocol_hygiene", "TLSv1.2", "protocol", [vev], ctx,
                             agility="config"))

    # ---- static RSA key transport
    rk = rep.probe("rsa-kex")
    if rk and rk.result == "accepted":
        a = analyse("RSA", "kex").classification
        f = from_classification(aid, "RSA key transport accepted (no forward secrecy)", "key_exchange", a,
                                [pev(("rsa-kex", rk.derived_from or "rsa-kex"), _hello_excerpt(rk))], ctx,
                                agility="config")
        if neg.get("group") or neg_version == "TLSv1.3":
            f.tier = "offered"  # the browser-class handshake used an ephemeral key exchange
        out.append(f)

    # ---- cipher suites seen accepted
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    worst_cipher = None
    for ver, suites in rep.suites.items():
        for s in suites:
            _k, c = suite_parts(s)
            ca = analyse(c, "cipher").classification
            groups[(ca.algorithm, ca.verdict)].append(f"{ver} {s}")
            if worst_cipher is None or _rank(ca.verdict) < _rank(worst_cipher.verdict):
                worst_cipher = ca
    if groups:
        weak = {k: v for k, v in groups.items() if k[1] == "weak"}
        if weak:
            for (alg, _verdict), suites in weak.items():
                a = analyse(suite_parts(suites[0].split(" ", 1)[1])[1], "cipher").classification
                f = from_classification(aid, f"Broken cipher accepted: {alg}", "symmetric_hash", a,
                                        [ev({"suites": suites}, suites[0])], ctx, agility="config")
                if neg_cipher_alg and alg != neg_cipher_alg:
                    f.tier = "offered"
                out.append(f)
        elif not neg_cipher_alg:
            algs = sorted({k[0] for k in groups})
            a = worst_cipher
            a.params["accepted"] = algs
            note = "" if rep.full else " (suites the probes negotiated; --full enumerates every suite)"
            out.append(from_classification(aid, f"Symmetric ciphers: {', '.join(algs)}", "symmetric_hash", a,
                                           [ev({"suites": rep.suites, "complete": rep.full},
                                               f"accepted suites{note}")], ctx, agility="config"))
        else:
            others = {k: v for k, v in groups.items() if k[0] != neg_cipher_alg}
            if others:
                worst_other = min(others, key=lambda k: _rank(k[1]))
                a = analyse(suite_parts(others[worst_other][0].split(" ", 1)[1])[1], "cipher").classification
                a.params["accepted"] = sorted(k[0] for k in others)
                note = "" if rep.full else " (suites the probes negotiated; --full enumerates every suite)"
                f = from_classification(aid, f"Other ciphers accepted: {', '.join(sorted(k[0] for k in others))}",
                                        "symmetric_hash", a,
                                        [ev({"suites": rep.suites, "complete": rep.full}, f"accepted suites{note}")],
                                        ctx, agility="config")
                f.tier = "offered"
                out.append(f)
    if rep.tls12_kex.get("dh_bits"):
        f = from_name(aid, f"TLS 1.2 DHE group {rep.tls12_kex['dh_bits']} bits", "key_exchange",
                      f"DH-{rep.tls12_kex['dh_bits']} ffdhe{rep.tls12_kex['dh_bits']}", "kex",
                      [pev(("tls12",), "ServerKeyExchange DHE prime", tls12_kex=rep.tls12_kex)], ctx,
                      agility="config")
        if neg_version == "TLSv1.3":
            f.tier = "offered"
        out.append(f)

    # ---- certificates and authentication
    cfs = certificate_findings(aid, loc, rep.certificates, rep.chain_source, ctx)
    auth = rep.auth.get("negotiated", {})
    scheme = auth.get("scheme") or (rep.auth.get("tls12") or {}).get("scheme", "")
    leaf_key = auth.get("leaf_key", "")
    if scheme or leaf_key:
        via = "modern" if auth.get("scheme") else "tls12"
        how = f"{scheme}, key {leaf_key}" if scheme and leaf_key else scheme or leaf_key
        f = from_name(aid, f"Handshake signature {how} (negotiated)", "authentication", leaf_key or scheme,
                      "signature", [pev((via,), f"CertificateVerify {scheme}: {auth.get('how', '')}",
                                        authentication={k: rep.auth.get(k) for k in
                                                        ("negotiated", "preferred", "fallback", "status")})],
                      ctx, agility="config")
        f.rule_id = {"weak": "KVANT-TLS-AUTH-BROKEN", "safe": "KVANT-TLS-AUTH-PQ",
                     "hybrid": "KVANT-TLS-AUTH-PQ"}.get(f.verdict, "KVANT-TLS-AUTH-CLASSICAL")
        out.append(f)
    for f in cfs:
        f.evidence[0].data["certificate_verify"] = auth
    out.extend(cfs)
    if validation:
        vev2 = Evidence(kind="certificate", location=f"{loc} chain", data=validation,
                        excerpt=f"validation {validation.get('result')}: {validation.get('error', '')}"[:300])
        if validation.get("result") == "invalid":
            f = check(aid, "chain-invalid", [vev2], detail=str(validation.get("error", ""))[:200] + ".", context=ctx)
            if insecure:
                f.status = INFORMATIONAL
                f.classification.reason += " Recorded with --insecure."
            out.append(f)
        if validation.get("pki") == "private":
            out.append(check(aid, "chain-private", [vev2], context=ctx))
    if rep.ocsp_stapled is False:
        out.append(check(aid, "ocsp-not-stapled", [ev({"ocsp_stapled": False, "checked_in": "TLS 1.2 handshake"})],
                         context=ctx))
    md = rep.auth.get("mldsa", {})
    if md.get("result") == "accepted" and not str(auth.get("leaf_key", "")).upper().startswith("ML-DSA"):
        out.append(check(aid, "mldsa-available", [pev(("mldsa",), _hello_excerpt(rep.probe("mldsa")), mldsa=md)],
                         detail=f"Scheme {md.get('scheme')}, key {md.get('leaf_key')}.", context=ctx))

    # ---- HTTP headers (read on the modern probe's connection)
    hi = dict(rep.http) if rep.http else (http_info or {})
    if hi and "error" not in hi:
        url = hi.get("url") or f"https://{ep.host}:{ep.port}/"
        hsts = parse_hsts(hi.get("strict-transport-security"))
        hev = Evidence(kind="http", location=url, data={k: v for k, v in hi.items() if k != "url"},
                       excerpt=f"Strict-Transport-Security: {hsts.get('raw', '(absent)')}")
        if not hsts["present"]:
            out.append(check(aid, "hsts-missing", [hev], context=ctx))
        elif (hsts.get("max_age") or 0) < datastore.load("checks.yaml")["checks"]["hsts-short"]["threshold_seconds"]:
            out.append(check(aid, "hsts-short", [hev], detail=f"max-age={hsts.get('max_age')}.", context=ctx))

    # ---- QUIC
    if quic is not None:
        qd = quic.public()
        qev = Evidence(kind="handshake", location=f"{ep.host}:{quic.port}/udp", data=qd,
                       excerpt=f"QUIC Initial: {qd.get('observation', {})}"[:300])
        g = quic.group or quic.hrr_group
        if quic.result in ("accepted", "retry") and g:
            f = from_name(aid, f"HTTP/3 key exchange {g} (QUIC)", "key_exchange", g, "kex", [qev], ctx,
                          agility="config")
            f.rule_id = "KVANT-QUIC-KX"
            out.append(f)
        else:
            out.append(check(aid, "http3-advertised", [qev], detail=quic.note, context=ctx))

    # ---- ECH
    for e in ech or []:
        if not e.get("algorithm"):
            continue
        f = from_name(aid, f"ECH key {e['kem']} (DNS HTTPS record)", "key_exchange", e["algorithm"], "kex",
                      [Evidence(kind="dns", location=f"{ep.host} HTTPS", data=e,
                                excerpt=f"ECHConfig kem={e['kem_id']} public_name={e.get('public_name')}")], ctx,
                      agility="config")
        f.rule_id = "KVANT-TLS-ECH"
        f.status = INFORMATIONAL
        out.append(f)

    # ---- backends
    if backends and len(backends) > 1:
        keys = {(b.get("group"), b.get("version"), b.get("cert")) for b in backends if b.get("result") == "accepted"}
        if len(keys) > 1:
            pq_n = sum(1 for b in backends if b.get("pq"))
            out.append(check(aid, "backends-inconsistent",
                             [ev({"backends": backends}, f"{pq_n} of {len(backends)} addresses negotiate post-quantum")],
                             detail=f"{pq_n} of {len(backends)} addresses negotiate post-quantum.", context=ctx))
            out.extend(classical_backends(aid, backends, ctx))

    # ---- coverage
    key_probes = [p for p in rep.probes if p.id in ("classical-13", "tls12", "legacy", "mldsa", "preference",
                                                     "hrr-upgrade", "rsa-kex") and p.result == "inconclusive"]
    if key_probes and status != "inconclusive":
        out.append(check(aid, "scan-incomplete", [ev({"inconclusive": [p.public() for p in key_probes]})],
                         detail=f"Inconclusive: {', '.join(p.id for p in key_probes)}.", context=ctx))
    for f in out:
        f.evidence[0].data.setdefault("handshakes", rep.handshakes)
    return out


def certificate_findings(aid: str, loc: str, certs: list[bytes], chain_source: str, ctx: Context,
                         kind: str = "certificate", public_tls: bool = True) -> list[Finding]:
    out: list[Finding] = []
    lim = datastore.load("oids.yaml")["certificate_limits"]
    for i, der in enumerate(certs[:10]):
        try:
            info = analyse_certificate(der)
        except Exception as e:  # noqa: BLE001 - a malformed certificate is recorded, not fatal
            out.append(check(aid, "scan-incomplete", [Evidence(kind=kind, location=loc,
                                                                 data={"position": i, "error": str(e)[:200]})],
                             detail="A certificate could not be parsed.", context=ctx))
            continue
        role = "leaf" if i == 0 else ("root" if info["self_signed"] else "intermediate")
        cev = Evidence(kind=kind, location=f"{loc} chain[{i}] {role}",
                       data={**info, "chain_source": chain_source},
                       excerpt=f"subject={info['subject'][:80]} key={info['key']['name']} sig={info['signature']['name']}")
        if role == "leaf":
            out.append(from_name(aid, f"Certificate key {info['key']['name']}", "certificate_chain",
                                 info["key"]["name"], "signature", [cev], ctx, agility="config"))
        else:
            # The key of an issuing certificate signs everything below it in the chain.
            out.append(from_name(aid, f"Certificate key ({role}) {info['key']['name']}", "certificate_chain",
                                 info["key"]["name"], "signature", [cev], ctx, agility="config"))
        if role != "root":
            out.append(from_name(aid, f"Certificate signature ({role}) {info['signature']['name']}",
                                 "certificate_chain", info["signature"]["name"], "signature", [cev], ctx,
                                 agility="config"))
        if info["expired"]:
            out.append(check(aid, "cert-expired", [cev], detail=f"{role} expired {info['not_after']}.",
                             context=ctx))
        elif role == "leaf" and info["days_left"] < lim["expiry_warning_days"]["value"]:
            out.append(check(aid, "cert-expiring", [cev], detail=f"{info['days_left']} days left.", context=ctx))
        if role == "leaf" and public_tls and not info["self_signed"] and \
                info["lifetime_days"] > lim["public_tls_max_days"]["value"]:
            out.append(check(aid, "cert-long-lifetime", [cev], detail=f"{info['lifetime_days']} days.",
                             context=ctx))
        if role == "leaf" and info["self_signed"]:
            out.append(check(aid, "cert-self-signed", [cev], context=ctx))
    return out


def ssh(asset, rep: SSHReport) -> list[Finding]:
    loc = f"{rep.host}:{rep.port}"
    ctx = _ctx(asset, True)
    aid = asset.id
    if not rep.reachable or not rep.offered:
        if rep.protocol in ("1.5", "1.0"):
            return [from_name(aid, "SSH protocol 1 only", "protocol_hygiene", "SSH1", "protocol",
                              [Evidence(kind="banner", location=loc, data={"banner": rep.banner},
                                        excerpt=rep.banner)], ctx)]
        return [check(aid, "scan-incomplete", [Evidence(kind="handshake", location=loc,
                                                          data={"error": rep.error, "banner": rep.banner})],
                      detail=rep.error, context=ctx)]
    data = to_evidence(rep)
    out: list[Finding] = []

    def ev(excerpt):
        return [Evidence(kind="handshake", location=loc, data=data, excerpt=excerpt)]

    kex = rep.negotiated.get("kex", "")
    x = rep.exchange
    if kex:
        exc = f"KEXINIT kex={','.join(rep.offered['kex'][:6])}"
        if x.get("algorithm") == kex and x.get("result") == "completed":
            exc = f"{kex} exchange completed to the server reply ({x.get('reply_bytes')} bytes); {x.get('how')}"
        f = from_name(aid, f"SSH key exchange {kex} (negotiated)", "key_exchange", kex, "kex", ev(exc), ctx,
                      agility="config")
        out.append(f)
        if is_pq(kex) and rep.fallback.get("result") == "accepted":
            out.append(check(aid, "ssh-classical-fallback",
                             ev(f"KEXINIT also lists {', '.join(rep.fallback.get('algorithms', [])[:4])}"),
                             detail=f"Classical: {', '.join(rep.fallback.get('algorithms', [])[:4])}.", context=ctx))
        pq_offered = [k for k in rep.offered["kex"] if is_pq(k)]
        if pq_offered and not is_pq(kex):
            out.append(check(aid, "pq-supported-not-negotiated", ev(f"server offers {', '.join(pq_offered)}"),
                             context=ctx))
        if pq_offered and not is_pq(rep.preferred.get("kex", "")):
            out.append(check(aid, "pq-not-preferred", ev(f"server's first kex: {rep.preferred.get('kex')}"),
                             detail=f"Server lists {rep.preferred.get('kex')} first.", context=ctx))
    else:
        out.append(check(aid, "scan-incomplete", ev("no common key exchange with OpenSSH defaults"),
                         detail="No key exchange in common with current OpenSSH defaults.", context=ctx))
    # every offered algorithm that is weak gets its own finding
    seen = set()
    for cat, role, dim in (("kex", "kex", "key_exchange"), ("hostkey", "signature", "authentication"),
                           ("enc_c2s", "cipher", "symmetric_hash"), ("mac_c2s", "mac", "symmetric_hash")):
        for alg in rep.offered.get(cat, []):
            a = analyse(alg, role).classification
            if a.verdict == "weak" and (cat, alg) not in seen:
                seen.add((cat, alg))
                f = from_classification(aid, f"SSH {cat.split('_')[0]} offers {alg}", dim, a,
                                        ev(f"KEXINIT {cat}: {alg}"), ctx, agility="config")
                chosen = rep.negotiated.get({"enc_c2s": "enc", "mac_c2s": "mac"}.get(cat, cat), "")
                if chosen and chosen != alg:
                    f.tier = "offered"  # a current OpenSSH client negotiates something else
                out.append(f)
    hk = rep.negotiated.get("hostkey") or (rep.offered.get("hostkey") or [""])[0]
    used = x.get("signature") if x.get("result") == "completed" else ""
    if used:
        key = x.get("host_key", {})
        out.append(from_name(aid, f"SSH host key {key.get('type')} ({used}, from the key exchange)", "authentication",
                             used, "signature", ev(f"host key {key.get('fingerprint')}: {x.get('how')}"), ctx,
                             agility="config"))
    elif hk:
        out.append(from_name(aid, f"SSH host key algorithm {hk}", "authentication", hk, "signature",
                             ev(f"KEXINIT hostkey={','.join(rep.offered.get('hostkey', [])[:6])}"), ctx,
                             agility="config"))
    enc = rep.negotiated.get("enc", "")
    if enc:
        out.append(from_name(aid, f"SSH cipher {enc} (negotiated)", "symmetric_hash", enc, "cipher",
                             ev(f"KEXINIT enc={','.join(rep.offered.get('enc_c2s', [])[:6])}"), ctx,
                             agility="config"))
    if not rep.strict_kex:
        out.append(check(aid, "ssh-no-strict-kex", ev("kex-strict-s-v00@openssh.com absent"), context=ctx))
    return out


def ike(asset, rep) -> list[Finding]:
    loc = f"{rep.host}:{rep.port}/udp"
    ctx = _ctx(asset, True)
    aid = asset.id
    be = "IKEv2 probing is best effort: responders may ignore unknown peers or answer differently to real peers."
    data = {"negotiated": rep.negotiated, "preferred_group": rep.preferred_group,
            "mlkem_additional_ke": rep.mlkem_additional_ke, "weak_accepted": rep.weak_accepted,
            "exchanges": rep.exchanges}
    ev = [Evidence(kind="handshake", location=loc, data=data,
                   excerpt=f"IKE_SA_INIT response {rep.negotiated}"[:200])]
    if not rep.reachable:
        f = check(aid, "scan-incomplete", ev, detail=rep.error, context=ctx)
        f.status = INFORMATIONAL
        f.best_effort = be
        return [f]
    out = []
    ke = rep.negotiated.get("key_exchange") or rep.preferred_group
    if ke:
        name = ke + (" " + rep.negotiated["additional_key_exchange"]
                     if rep.mlkem_additional_ke else "")
        f = from_name(aid, f"IKEv2 key exchange {name}", "key_exchange", name, "kex", ev, ctx, best_effort=be,
                      agility="config")
        out.append(f)
    if rep.mlkem_additional_ke is False:
        f = check(aid, "ike-no-mlkem", ev, context=ctx)
        f.best_effort = be
        out.append(f)
    if rep.weak_accepted:
        f = check(aid, "ike-weak-accepted", ev, context=ctx)
        f.best_effort = be
        out.append(f)
    if rep.negotiated.get("encryption"):
        out.append(from_name(aid, f"IKEv2 encryption {rep.negotiated['encryption']}", "symmetric_hash",
                             rep.negotiated["encryption"], "cipher", ev, ctx, best_effort=be, agility="config"))
    return out


def _rank(v: str) -> int:
    from kvant.model import VERDICT_ORDER

    return VERDICT_ORDER.index(v) if v in VERDICT_ORDER else 2


def classical_backends(asset_id: str, backends: list[dict], context: Context | None = None) -> list[Finding]:
    """Key exchange findings for the addresses that negotiate a classical group while others negotiate a
    post-quantum one. Clients reach any address, so the classical group is what some current clients get:
    without this finding the service would be scored on its post-quantum addresses alone."""
    done = [b for b in backends if b.get("result") == "accepted" and b.get("group")]
    if not any(b.get("pq") for b in done):
        return []  # every address is classical: the negotiated finding of the service already says so
    out = []
    for g in sorted({b["group"] for b in done if not b.get("pq")}):
        at = [b["address"] for b in done if not b.get("pq") and b["group"] == g]
        e = Evidence(kind="handshake", location=", ".join(at), data={"backends": [b for b in done if b["group"] == g]},
                     excerpt=f"{len(at)} of {len(done)} addresses negotiate {g}")
        out.append(from_name(asset_id, f"Key exchange {g} ({len(at)} of {len(done)} addresses, negotiated)",
                             "key_exchange", g, "kex", [e], context, agility="config"))
    return out
