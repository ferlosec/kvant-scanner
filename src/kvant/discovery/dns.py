"""DNS discovery: addresses, aliases, mail exchangers, SRV services, TXT and
HTTPS/SVCB records for an in-scope name."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver

from kvant import datastore


@dataclass
class DNSInfo:
    name: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    mx: list[tuple[int, str]] = field(default_factory=list)
    txt: list[str] = field(default_factory=list)
    https: list[dict[str, Any]] = field(default_factory=list)
    caa: list[str] = field(default_factory=list)
    srv: list[dict[str, Any]] = field(default_factory=list)
    mta_sts: list[str] = field(default_factory=list)  # TXT at _mta-sts.<name>
    mta_sts_mode: str = ""  # mode line of the published policy, when it could be read
    errors: list[str] = field(default_factory=list)

    @property
    def addresses(self) -> list[str]:
        return self.a + self.aaaa


def _resolver(timeout: float) -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver()
    r.lifetime = timeout
    r.timeout = timeout
    return r


async def _q(res, name: str, rtype: str, info: DNSInfo):
    try:
        return await res.resolve(name, rtype, raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.resolver.NoAnswer):
        return None
    except (dns.exception.Timeout, dns.exception.DNSException) as e:
        info.errors.append(f"{rtype}: {type(e).__name__}")
        return None


async def lookup(name: str, timeout: float = 5.0, srv: bool = False) -> DNSInfo:
    info = DNSInfo(name=name)
    res = _resolver(timeout)
    cfg = datastore.load("discovery.yaml")["dns"]
    types = cfg["records"]["types"]
    answers = await asyncio.gather(*[_q(res, name, t, info) for t in types])
    for t, ans in zip(types, answers, strict=True):
        if ans is None or ans.rrset is None:
            continue
        for rr in ans.rrset:
            if t == "A":
                info.a.append(rr.address)
            elif t == "AAAA":
                info.aaaa.append(rr.address)
            elif t == "CNAME":
                info.cname.append(str(rr.target).rstrip(".").lower())
            elif t == "MX":
                info.mx.append((rr.preference, str(rr.exchange).rstrip(".").lower()))
            elif t == "TXT":
                info.txt.append(b"".join(rr.strings).decode("utf-8", "replace")[:500])
            elif t in ("HTTPS", "SVCB"):
                rec: dict[str, Any] = {"type": t, "priority": rr.priority, "target": str(rr.target)}
                try:
                    for k, v in rr.params.items():
                        rec[dns.rdtypes.svcbbase.key_to_text(k)] = v.to_text().strip('"')
                except Exception:  # noqa: BLE001 - parameter decoding is best effort
                    rec["params"] = rr.to_text()[:200]
                info.https.append(rec)
            elif t == "CAA":
                info.caa.append(rr.to_text()[:200])
    if srv:
        names = cfg["srv"]["names"]
        srv_ans = await asyncio.gather(*[_q(res, f"{s}.{name}", "SRV", info) for s in names])
        for s, ans in zip(names, srv_ans, strict=True):
            if ans is None or ans.rrset is None:
                continue
            for rr in ans.rrset:
                info.srv.append({"service": s, "target": str(rr.target).rstrip(".").lower(), "port": rr.port})
    info.mx.sort()
    if info.mx:
        ans = await _q(res, f"_mta-sts.{name}", "TXT", info)
        if ans is not None and ans.rrset is not None:
            info.mta_sts = [b"".join(rr.strings).decode("utf-8", "replace")[:200] for rr in ans.rrset]
        if any(x.lower().startswith("v=stsv1") for x in info.mta_sts):
            info.mta_sts_mode = await _sts_mode(name, timeout)
    return info


async def _sts_mode(name: str, timeout: float) -> str:
    """The mode line of the MTA-STS policy (RFC 8461), or '' when it cannot be read."""
    import httpx

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as c:
            r = await c.get(f"https://mta-sts.{name}/.well-known/mta-sts.txt")
        if r.status_code != 200:
            return ""
        for line in r.text[:4000].splitlines():
            k, _, v = line.partition(":")
            if k.strip().lower() == "mode":
                return v.strip().lower()[:20]
    except httpx.HTTPError:
        return ""
    return ""


async def resolve_addresses(name: str, timeout: float = 5.0) -> list[str]:
    res = _resolver(timeout)
    info = DNSInfo(name=name)
    out: list[str] = []
    for t in ("A", "AAAA"):
        ans = await _q(res, name, t, info)
        if ans is not None and ans.rrset is not None:
            out.extend(rr.address for rr in ans.rrset)
    return out


async def dnskeys(name: str, timeout: float = 5.0) -> tuple[list[dict[str, Any]], list[str]]:
    """DNSKEY records at `name` (empty when the name is not a signed zone apex)."""
    import dns.dnssec

    res = _resolver(timeout)
    info = DNSInfo(name=name)
    ans = await _q(res, name, "DNSKEY", info)
    out: list[dict[str, Any]] = []
    if ans is not None and ans.rrset is not None:
        for rr in ans.rrset:
            out.append({"flags": rr.flags, "role": "KSK" if rr.flags & 1 else "ZSK", "algorithm": int(rr.algorithm),
                        "key_tag": dns.dnssec.key_id(rr), "key_bytes": len(rr.key)})
    return out, info.errors
