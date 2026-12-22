"""Targets from nmap or masscan XML output (both use the nmaprun format).

Only open TCP ports are taken. Hostnames from nmap are used when present, so SNI
and scope checks see the name; otherwise the address. The XML is parsed with
defusedxml (no entities, no external references).
"""

from __future__ import annotations

from pathlib import Path

MAX_BYTES = 64 * 1024 * 1024


def is_scan_xml(path: str) -> bool:
    p = Path(path)
    if p.suffix.lower() != ".xml" or not p.is_file():
        return False
    with p.open("rb") as fh:
        head = fh.read(2048)
    return b"<nmaprun" in head


def targets(path: str) -> list[str]:
    from defusedxml import ElementTree

    p = Path(path)
    if p.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path} is larger than {MAX_BYTES // (1024 * 1024)} MB")
    root = ElementTree.parse(str(p)).getroot()
    out: list[str] = []
    for host in root.iter("host"):
        addr = ""
        for a in host.iter("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
                break
        names = [h.get("name", "") for h in host.iter("hostname") if h.get("name")]
        name = names[0] if names else addr
        if not name:
            continue
        for port in host.iter("port"):
            state = port.find("state")
            if port.get("protocol", "tcp") != "tcp" or state is None or state.get("state") != "open":
                continue
            pn = port.get("portid", "")
            if not pn.isdigit():
                continue
            t = f"[{name}]:{pn}" if ":" in name else f"{name}:{pn}"
            if t not in out:
                out.append(t)
    return out
