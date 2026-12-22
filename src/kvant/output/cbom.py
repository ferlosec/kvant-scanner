"""CycloneDX 1.6 CBOM: every algorithm, certificate and protocol KVANT saw,
with where it was seen (evidence occurrences) and which assets use it."""

from __future__ import annotations

import functools
import hashlib
import re
import uuid
from typing import Any
from xml.sax.saxutils import escape, quoteattr  # nosec B406 - output escaping only, nothing is parsed

from kvant import __version__, datastore
from kvant.classify import analyse
from kvant.model import Asset, Finding, ScanResult

SPEC = "1.6"
ROLE = {"key_exchange": "kex", "authentication": "signature", "certificate_chain": "signature", "symmetric_hash": "cipher",
        "protocol_hygiene": "protocol", "crypto_agility": "kex"}
ASSET_COMPONENT = {"repository": "application", "file": "file", "image": "container",
                   "cloud-resource": "platform"}


@functools.cache
def _map() -> dict[str, Any]:
    return datastore.load("cbom.yaml")


def _ref(prefix: str, name: str) -> str:
    return f"{prefix}:{re.sub(r'[^A-Za-z0-9._@/+-]+', '-', name)}"


def _level(comp) -> int | None:
    if comp.quantum == "shor":
        return 0
    for e in _map()["security_categories"]:
        if e["alg"] != comp.alg:
            continue
        if "size" in e and str(comp.params.get("size")) == str(e["size"]):
            return e["level"]
        if "bits" in e and str(comp.params.get("bits")) == str(e["bits"]):
            return e["level"]
    return None


def _occurrence(f: Finding) -> list[dict[str, Any]]:
    out = []
    for e in f.evidence:
        occ: dict[str, Any] = {"location": e.location}
        m = re.match(r"^(.*):(\d+)$", e.location)
        if e.kind in ("file", "config", "dependency") and m:
            occ = {"location": m.group(1), "line": int(m.group(2))}
        if e.excerpt:
            occ["additionalContext"] = e.excerpt[:200]
        out.append(occ)
    return out


def build(result: ScanResult) -> dict[str, Any]:
    comps: dict[str, dict[str, Any]] = {}
    uses: dict[str, set[str]] = {}
    pmap, over = _map()["primitives"], _map()["primitive_overrides"]

    def add_use(asset_id: str, ref: str) -> None:
        uses.setdefault(_ref("asset", asset_id), set()).add(ref)

    for f in result.findings:
        c = f.classification
        if c.rule.startswith(("checks:", "deps:")):
            continue
        name = c.params.get("input") or c.algorithm
        an = analyse(str(name), ROLE.get(f.dimension, "kex"))
        for comp in an.components:
            prim = sorted(comp.primitives)
            if prim == ["protocol"]:
                continue
            disp = comp.display(ROLE.get(f.dimension, ""))
            ref = _ref("crypto/algorithm", disp)
            if ref not in comps:
                cdx_prim = (over.get(comp.alg) or pmap.get(prim[0] if prim else "", {"cdx": "unknown"}))["cdx"]
                props: dict[str, Any] = {"primitive": cdx_prim}
                if comp.params.get("size"):
                    props["parameterSetIdentifier"] = str(comp.params["size"])
                elif comp.params.get("bits"):
                    props["parameterSetIdentifier"] = str(comp.params["bits"])
                if comp.params.get("curve"):
                    props["curve"] = str(comp.params["curve"])
                if comp.params.get("mode"):
                    props["mode"] = str(comp.params["mode"]).lower()
                lvl = _level(comp)
                if lvl is not None:
                    props["nistQuantumSecurityLevel"] = lvl
                comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": disp,
                              "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                              "properties": [], "evidence": {"occurrences": []}, "_verdicts": set()}
            comp_d = comps[ref]
            comp_d["_verdicts"].add(c.verdict)
            if len(comp_d["evidence"]["occurrences"]) < 50:
                comp_d["evidence"]["occurrences"].extend(_occurrence(f))
            comp_d["properties"].append({"name": "kvant:finding", "value": f.id})
            add_use(f.asset_id, ref)
        for e in f.evidence:
            d = e.data
            if e.kind == "certificate" and isinstance(d, dict) and d.get("subject") and d.get("serial"):
                key = hashlib.sha256(f"{d.get('issuer', '')}|{d['serial']}".encode()).hexdigest()[:24]
                ref = _ref("crypto/certificate", key)
                if ref not in comps:
                    comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": d["subject"][:200],
                                  "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                                      "subjectName": d["subject"][:500], "issuerName": d.get("issuer", "")[:500],
                                      "notValidBefore": d.get("not_before", ""), "notValidAfter": d.get("not_after", ""),
                                      "certificateFormat": "X.509"}},
                                  "properties": [], "evidence": {"occurrences": []}, "_verdicts": set()}
                    if d.get("key", {}).get("name"):
                        comps[ref]["properties"].append({"name": "kvant:subjectPublicKey", "value": d["key"]["name"]})
                    if d.get("signature", {}).get("name"):
                        comps[ref]["properties"].append({"name": "kvant:signatureAlgorithm",
                                                         "value": d["signature"]["name"]})
                comps[ref]["_verdicts"].add(c.verdict)
                if len(comps[ref]["evidence"]["occurrences"]) < 20:
                    comps[ref]["evidence"]["occurrences"].append({"location": e.location})
                add_use(f.asset_id, ref)
    for a in result.assets:
        pt = _map()["protocols"].get(a.type)
        if not pt:
            continue
        neg = {}
        for f in result.findings:
            if f.asset_id == a.id and f.evidence and isinstance(f.evidence[0].data.get("negotiated"), dict):
                neg = f.evidence[0].data["negotiated"]
                break
        ref = _ref("crypto/protocol", a.id)
        props: dict[str, Any] = {"type": pt["type"]}
        if neg.get("version"):
            props["version"] = str(neg["version"]).replace("TLSv", "")
        if neg.get("cipher"):
            props["cipherSuites"] = [{"name": neg["cipher"]}]
        comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": f"{pt['type'].upper()} {a.name}",
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": props},
                      "properties": [], "evidence": {"occurrences": [{"location": a.name}]},
                      "_verdicts": {a.verdict}}
        add_use(a.id, ref)
    components, services = [], []
    for a in result.assets:
        ref = _ref("asset", a.id)
        if a.type in ASSET_COMPONENT:
            components.append({"type": ASSET_COMPONENT[a.type], "bom-ref": ref, "name": a.name,
                               "properties": _asset_props(a)})
        else:
            svc: dict[str, Any] = {"bom-ref": ref, "name": a.name, "properties": _asset_props(a)}
            if a.type.endswith("-endpoint"):
                scheme = a.type.split("-")[0]
                svc["endpoints"] = [f"{scheme}://{a.name}"]
            if a.type == "third-party":
                svc["provider"] = {"name": a.name}
            services.append(svc)
    for c in comps.values():
        vs = c.pop("_verdicts")
        from kvant.model import worst

        c["properties"].insert(0, {"name": "kvant:verdict", "value": worst(vs)})
        # one property per finding id is enough; keep the list bounded
        fids = [p for p in c["properties"] if p["name"] == "kvant:finding"]
        if len(fids) > 50:
            keep = set(id(p) for p in fids[:50])
            c["properties"] = [p for p in c["properties"] if p["name"] != "kvant:finding" or id(p) in keep]
        if not c["evidence"]["occurrences"]:
            del c["evidence"]
        components.append(c)
    deps = [{"ref": r, "dependsOn": sorted(v)} for r, v in sorted(uses.items())
            if r in {x["bom-ref"] for x in components} | {s["bom-ref"] for s in services}]
    org = (result.summary.get("overall") or {})
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX", "specVersion": SPEC,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": result.finished or result.started,
            "tools": {"components": [{"type": "application", "name": "kvant-scanner", "version": __version__,
                                      "publisher": "Benjamin Ferlauto"}]},
            "properties": [{"name": "kvant:org_score", "value": str(org.get("score"))},
                           {"name": "kvant:org_band", "value": str(org.get("band", ""))},
                           {"name": "kvant:data_version", "value": str(result.data_version.get("sources.yaml", ""))}],
        },
        "components": components,
        "dependencies": deps,
    }
    if services:
        bom["services"] = services
    return bom


def _asset_props(a: Asset) -> list[dict[str, str]]:
    p = [{"name": "kvant:asset_type", "value": a.type}, {"name": "kvant:verdict", "value": a.verdict}]
    if a.score.get("score") is not None:
        p.append({"name": "kvant:score", "value": str(a.score["score"])})
    if a.exposure != "unknown":
        p.append({"name": "kvant:exposure", "value": a.exposure})
    return p


# ---------------------------------------------------------------- XML
NS = "http://cyclonedx.org/schema/bom/1.6"


def _el(tag: str, content: str, attrs: dict[str, str] | None = None) -> str:
    a = "".join(f" {k}={quoteattr(str(v))}" for k, v in (attrs or {}).items())
    return f"<{tag}{a}>{content}</{tag}>"


def _txt(tag: str, v: Any) -> str:
    return _el(tag, escape(str(v)))


def _props(ps: list[dict[str, str]]) -> str:
    if not ps:
        return ""
    return _el("properties", "".join(_el("property", escape(p["value"]), {"name": p["name"]}) for p in ps))


def _crypto(cp: dict[str, Any]) -> str:
    out = _txt("assetType", cp["assetType"])
    if "algorithmProperties" in cp:
        ap = cp["algorithmProperties"]
        inner = "".join(_txt(k, ap[k]) for k in ("primitive", "parameterSetIdentifier", "curve", "mode")
                        if k in ap)
        if "nistQuantumSecurityLevel" in ap:
            inner += _txt("nistQuantumSecurityLevel", ap["nistQuantumSecurityLevel"])
        out += _el("algorithmProperties", inner)
    if "certificateProperties" in cp:
        c = cp["certificateProperties"]
        out += _el("certificateProperties", "".join(_txt(k, c[k]) for k in (
            "subjectName", "issuerName", "notValidBefore", "notValidAfter", "certificateFormat") if c.get(k)))
    if "protocolProperties" in cp:
        p = cp["protocolProperties"]
        inner = _txt("type", p["type"]) + (_txt("version", p["version"]) if "version" in p else "")
        if p.get("cipherSuites"):
            inner += _el("cipherSuites", "".join(_el("cipherSuite", _txt("name", s["name"]))
                                                 for s in p["cipherSuites"]))
        out += _el("protocolProperties", inner)
    return _el("cryptoProperties", out)


def _evidence(ev: dict[str, Any]) -> str:
    occ = ""
    for o in ev.get("occurrences", []):
        occ += _el("occurrence", "".join(_txt(k, o[k]) for k in ("location", "line", "additionalContext")
                                         if k in o))
    return _el("evidence", _el("occurrences", occ))


def to_xml(bom: dict[str, Any]) -> str:
    md = bom["metadata"]
    tools = "".join(_el("component", _txt("publisher", t["publisher"]) + _txt("name", t["name"]) +
                        _txt("version", t["version"]), {"type": t["type"]}) for t in md["tools"]["components"])
    meta = _txt("timestamp", md["timestamp"]) + _el("tools", _el("components", tools)) + _props(md["properties"])
    comps = ""
    for c in bom["components"]:
        inner = _txt("name", c["name"])
        inner += _props(c.get("properties", []))
        if "evidence" in c:
            inner += _evidence(c["evidence"])
        if "cryptoProperties" in c:
            inner += _crypto(c["cryptoProperties"])
        comps += _el("component", inner, {"type": c["type"], "bom-ref": c["bom-ref"]})
    body = _el("metadata", meta) + _el("components", comps)
    if bom.get("services"):
        svcs = ""
        for s in bom["services"]:
            inner = ""
            if s.get("provider"):
                inner += _el("provider", _txt("name", s["provider"]["name"]))
            inner += _txt("name", s["name"])
            if s.get("endpoints"):
                inner += _el("endpoints", "".join(_txt("endpoint", e) for e in s["endpoints"]))
            inner += _props(s.get("properties", []))
            svcs += _el("service", inner, {"bom-ref": s["bom-ref"]})
        body += _el("services", svcs)
    deps = "".join(_el("dependency", "".join(f"<dependency ref={quoteattr(r)}/>" for r in d["dependsOn"]),
                       {"ref": d["ref"]}) for d in bom["dependencies"])
    body += _el("dependencies", deps)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n' +
            _el("bom", body, {"xmlns": NS, "serialNumber": bom["serialNumber"], "version": str(bom["version"])}))
