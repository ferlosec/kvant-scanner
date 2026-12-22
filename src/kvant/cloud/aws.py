"""AWS inventory with read-only API calls (optional; needs the `aws` extra).

Credentials come from the standard AWS chain (environment, shared config,
instance role). KVANT never logs or stores them. Only describe/list calls are
made: load balancer listener policies, CloudFront viewer policies, ACM
certificate key algorithms, KMS key specs and API Gateway domain policies.
"""

from __future__ import annotations

from typing import Any

from kvant.configscan.engine import evaluate
from kvant.findings import from_classification, from_name
from kvant.model import Asset, Context, Evidence, Finding


def available() -> bool:
    try:
        import boto3  # noqa: F401
    except ImportError:
        return False
    return True


def _paginate(client, op: str, key: str, **kw):
    if client.can_paginate(op):
        for page in client.get_paginator(op).paginate(**kw):
            yield from page.get(key, [])
    else:
        yield from getattr(client, op)(**kw).get(key, [])


def scan(session, region: str, log=lambda s: None) -> tuple[list[Asset], list[Finding], list[dict[str, str]]]:
    assets: list[Asset] = []
    findings: list[Finding] = []
    errors: list[dict[str, str]] = []
    ctx = Context(use="security", environment="unknown", exposure="unknown", data_carrying=True,
                  reasons=["cloud TLS or key configuration"])

    def asset(arn: str, name: str, kind: str, exposure: str = "unknown") -> Asset:
        a = Asset(id=f"aws:{arn}", type="cloud-resource", name=name, source=f"aws {kind} ({region})",
                  exposure=exposure, tags={"service": kind, "region": region})
        assets.append(a)
        return a

    def guard(label, fn):
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - one service failing must not stop the others
            errors.append({"target": f"aws:{region}:{label}", "error": f"{type(e).__name__}: {str(e)[:200]}"})

    def elb():
        c = session.client("elbv2", region_name=region)
        for lb in _paginate(c, "describe_load_balancers", "LoadBalancers"):
            exposure = "internet" if lb.get("Scheme") == "internet-facing" else "internal"
            for li in _paginate(c, "describe_listeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"]):
                pol = li.get("SslPolicy")
                if not pol:
                    continue
                a = asset(li["ListenerArn"], f"{lb['LoadBalancerName']}:{li.get('Port')}", "elbv2", exposure)
                cl, items, note = evaluate({"kind": "elb_policy", "role": "kex"}, pol)
                ev = [Evidence(kind="cloud", location=li["ListenerArn"],
                               data={"SslPolicy": pol, "Protocol": li.get("Protocol"), "note": note},
                               excerpt=f"SslPolicy={pol}")]
                findings.append(from_classification(a.id, f"Listener policy {pol}", "key_exchange", cl, ev, ctx,
                                                    agility="config"))
                for t, c2 in items:
                    findings.append(from_classification(a.id, f"Listener policy allows {t}", "protocol_hygiene", c2,
                                                        ev, ctx, agility="config"))

    def cloudfront():
        c = session.client("cloudfront")
        for page in c.get_paginator("list_distributions").paginate():
            for d in (page.get("DistributionList", {}) or {}).get("Items", []) or []:
                vc = d.get("ViewerCertificate", {})
                mpv = vc.get("MinimumProtocolVersion", "")
                a = asset(d["ARN"], d.get("DomainName", d["Id"]), "cloudfront", "internet")
                v = mpv.split("_")[0]
                findings.append(from_name(a.id, f"CloudFront minimum protocol {mpv}", "protocol_hygiene", v, "protocol",
                                          [Evidence(kind="cloud", location=d["ARN"], data={"MinimumProtocolVersion": mpv},
                                                    excerpt=f"MinimumProtocolVersion={mpv}")], ctx, agility="config"))

    def acm():
        c = session.client("acm", region_name=region)
        for s in _paginate(c, "list_certificates", "CertificateSummaryList",
                           Includes={"keyTypes": ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1",
                                                  "EC_secp384r1", "EC_secp521r1"]}):
            arn = s["CertificateArn"]
            kt = s.get("KeyAlgorithm", "")
            a = asset(arn, s.get("DomainName", arn), "acm")
            findings.append(from_name(a.id, f"ACM certificate key {kt}", "authentication", kt.replace("EC_", "ECDSA "),
                                      "signature", [Evidence(kind="cloud", location=arn, data={"KeyAlgorithm": kt},
                                                             excerpt=f"KeyAlgorithm={kt}")], ctx, agility="config"))

    def kms():
        c = session.client("kms", region_name=region)
        for k in _paginate(c, "list_keys", "Keys"):
            md = c.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
            if md.get("KeyManager") != "CUSTOMER":
                continue
            spec = md.get("KeySpec", "")
            a = asset(md["Arn"], md["KeyId"], "kms")
            role = "cipher" if spec.startswith(("SYMMETRIC", "HMAC")) else "signature"
            name = "AES-256" if spec == "SYMMETRIC_DEFAULT" else spec
            findings.append(from_name(a.id, f"KMS key {spec}", "authentication" if role == "signature" else "symmetric_hash",
                                      name, role, [Evidence(kind="cloud", location=md["Arn"],
                                                            data={"KeySpec": spec, "KeyUsage": md.get("KeyUsage")},
                                                            excerpt=f"KeySpec={spec}")], ctx, agility="code"))

    def apigw():
        c = session.client("apigateway", region_name=region)
        for dn in _paginate(c, "get_domain_names", "items"):
            pol = dn.get("securityPolicy", "")
            a = asset(f"apigateway:{region}:{dn['domainName']}", dn["domainName"], "apigateway", "internet")
            v = {"TLS_1_0": "TLSv1.0", "TLS_1_2": "TLSv1.2"}.get(pol, pol)
            findings.append(from_name(a.id, f"API Gateway security policy {pol}", "protocol_hygiene", v, "protocol",
                                      [Evidence(kind="cloud", location=dn["domainName"], data={"securityPolicy": pol},
                                                excerpt=f"securityPolicy={pol}")], ctx, agility="config"))

    for label, fn in (("elbv2", elb), ("cloudfront", cloudfront), ("acm", acm), ("kms", kms), ("apigateway", apigw)):
        log(f"  aws {region} {label}")
        guard(label, fn)
    return assets, findings, errors


def session_from(target: str):
    """`aws:` uses the default chain; `aws:profile` uses a named profile."""
    import boto3

    prof = target.split(":", 1)[1].lstrip("/") if ":" in target else ""
    return boto3.Session(profile_name=prof or None)


def regions(session, wanted: list[str] | None) -> list[str]:
    if wanted:
        return wanted
    r = session.region_name
    if not r:
        raise ValueError("no AWS region configured: set AWS_REGION or add cloud.aws.regions to the scope file")
    return [r]


def describe() -> dict[str, Any]:
    return {"services": ["elbv2", "cloudfront", "acm", "kms", "apigateway"], "calls": "read-only describe/list"}

