"""Read-only key inventories: Azure Key Vault, Google Cloud KMS, HashiCorp Vault transit
and Kubernetes (TLS secrets and cert-manager Certificates).

Opt-in: only run for a target that names the vault, key ring, mount or namespace.
Only list and get calls are made. Credentials come from the environment or the
owner-only config file (kvant.config.secret) and are never logged, stored or put in
a finding. Key material is never requested; Kubernetes TLS secrets are read for
tls.crt only and the rest of the secret is dropped as soon as it arrives.

Targets:
  azure-kv:VAULT                          https://VAULT.vault.azure.net
  gcp-kms:projects/P/locations/L/keyRings/R
  vault:MOUNT                             transit mount at VAULT_ADDR (KVANT_VAULT_ADDR)
  k8s:NAMESPACE  or  k8s:*                API at KVANT_K8S_API, or in-cluster
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any

from kvant import config, datastore
from kvant.findings import from_name
from kvant.model import Asset, Context, Evidence, Finding

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
MAX_ITEMS = 2000


class CloudError(Exception):
    pass


def _client(verify: Any = True, timeout: float = 20.0):
    import httpx

    return httpx.Client(verify=verify, timeout=timeout, follow_redirects=False, headers={"User-Agent": "kvant-scanner"})


def _get(client, url: str, token: str, header: str = "Authorization", scheme: str = "Bearer ") -> dict[str, Any]:
    r = client.get(url, headers={header: f"{scheme}{token}"})
    if r.status_code in (401, 403):
        raise CloudError(f"{r.status_code}: the credentials cannot read {url.split('?')[0]}")
    if r.status_code == 404:
        raise CloudError(f"404: {url.split('?')[0]} not found")
    r.raise_for_status()
    return r.json()


def _ctx(reason: str) -> Context:
    return Context(use="security", environment="unknown", exposure="unknown", data_carrying=True, reasons=[reason])


def key_finding(asset_id: str, location: str, provider: str, spec: str, values: dict[str, Any], title: str,
                ctx: Context) -> Finding:
    m = datastore.load("kms.yaml")[provider].get(spec)
    if m:
        try:
            name = m["algorithm"].format(**{k: v for k, v in values.items() if v is not None})
        except (KeyError, IndexError):
            name = spec
        role = m["role"]
    else:
        name, role = spec, "signature"
    ev = [Evidence(kind="cloud", location=location, data={"provider": provider, "spec": spec, **values},
                   excerpt=f"{provider} key type {spec} {' '.join(f'{k}={v}' for k, v in values.items() if v)}"[:200])]
    return from_name(asset_id, title.format(name=name), "key_exchange" if role == "kex" else
                     "authentication" if role == "signature" else "symmetric_hash", name, role, ev, ctx,
                     agility="config")


# ---------------------------------------------------------------- Azure Key Vault
def azure(target: str, client=None) -> tuple[list[Asset], list[Finding]]:
    token = config.secret("azure_token")
    if not token:
        raise CloudError("set KVANT_AZURE_TOKEN (az account get-access-token --resource https://vault.azure.net)")
    vault = target.removeprefix("https://").split(".")[0]
    base = f"https://{vault}.vault.azure.net"
    api = "api-version=7.4"
    client = client or _client()
    assets, out = [], []
    url = f"{base}/keys?{api}&maxresults=25"
    n = 0
    while url and n < MAX_ITEMS:
        page = _get(client, url, token)
        for item in page.get("value", []):
            kid = item.get("kid", "")
            name = kid.rstrip("/").split("/")[-1]
            k = _get(client, f"{kid}?{api}", token).get("key", {})
            kty = k.get("kty", "")
            size = (len(base64.urlsafe_b64decode(k["n"] + "=" * (-len(k["n"]) % 4))) * 8) if k.get("n") else None
            a = Asset(id=f"azure-kv:{vault}/{name}", type="cloud-resource", name=f"Azure Key Vault {vault}/{name}",
                      source=f"azure-kv:{vault}", tags={"provider": "azure", "kty": kty})
            assets.append(a)
            out.append(key_finding(a.id, f"{base}/keys/{name}", "azure", kty,
                                   {"key_size": size or k.get("key_size"), "crv": k.get("crv")},
                                   "Key Vault key {name}", _ctx("Azure Key Vault key")))
            n += 1
        url = page.get("nextLink")
    return assets, out


# ---------------------------------------------------------------- Google Cloud KMS
def gcp(target: str, client=None) -> tuple[list[Asset], list[Finding]]:
    token = config.secret("gcp_token")
    if not token:
        raise CloudError("set KVANT_GCP_TOKEN (gcloud auth print-access-token)")
    parent = target.strip("/")
    if "/keyRings/" not in parent:
        raise CloudError("give a key ring: gcp-kms:projects/P/locations/L/keyRings/R")
    client = client or _client()
    assets, out = [], []
    url = f"https://cloudkms.googleapis.com/v1/{parent}/cryptoKeys?pageSize=100"
    n = 0
    while url and n < MAX_ITEMS:
        page = _get(client, url, token)
        for ck in page.get("cryptoKeys", []):
            name = ck.get("name", "")
            alg = (ck.get("versionTemplate") or {}).get("algorithm", "")
            prim = (ck.get("primary") or {}).get("algorithm", "")
            a = Asset(id=f"gcp-kms:{name}", type="cloud-resource", name=f"Cloud KMS {name.split('/')[-1]}",
                      source=f"gcp-kms:{parent}", tags={"provider": "gcp", "purpose": ck.get("purpose", "")})
            assets.append(a)
            out.append(key_finding(a.id, name, "gcp", prim or alg, {"purpose": ck.get("purpose"),
                                                                     "template": alg or None},
                                   "Cloud KMS key {name}", _ctx("Google Cloud KMS key")))
            n += 1
        tok = page.get("nextPageToken")
        url = f"https://cloudkms.googleapis.com/v1/{parent}/cryptoKeys?pageSize=100&pageToken={tok}" if tok else None
    return assets, out


# ---------------------------------------------------------------- Vault transit
def vault(target: str, client=None) -> tuple[list[Asset], list[Finding]]:
    token = config.secret("vault_token")
    addr = os.environ.get("KVANT_VAULT_ADDR") or os.environ.get("VAULT_ADDR")
    if not token or not addr:
        raise CloudError("set VAULT_ADDR and VAULT_TOKEN (or KVANT_VAULT_ADDR and KVANT_VAULT_TOKEN)")
    mount = target.strip("/") or "transit"
    addr = addr.rstrip("/")
    client = client or _client(verify=os.environ.get("VAULT_CACERT") or True)
    r = client.request("LIST", f"{addr}/v1/{mount}/keys", headers={"X-Vault-Token": token})
    if r.status_code in (401, 403):
        raise CloudError(f"{r.status_code}: the token cannot list {mount}/keys")
    if r.status_code == 404:
        return [], []
    r.raise_for_status()
    names = (r.json().get("data") or {}).get("keys", [])[:MAX_ITEMS]
    assets, out = [], []
    for name in names:
        d = _get(client, f"{addr}/v1/{mount}/keys/{name}", token, header="X-Vault-Token", scheme="").get("data", {})
        t = d.get("type", "")
        a = Asset(id=f"vault:{mount}/{name}", type="cloud-resource", name=f"Vault {mount}/{name}",
                  source=f"vault:{mount}", tags={"provider": "vault", "type": t})
        assets.append(a)
        out.append(key_finding(a.id, f"{addr}/v1/{mount}/keys/{name}", "vault", t,
                               {"parameter_set": d.get("parameter_set"), "hybrid_key_type_ec":
                                (d.get("hybrid_key_type_ec") or "").replace("ecdsa-p", "ECDSA P-") or None,
                                "latest_version": d.get("latest_version")},
                               "Vault transit key {name}", _ctx("Vault transit key")))
    return assets, out


# ---------------------------------------------------------------- Kubernetes
def k8s(target: str, client=None) -> tuple[list[Asset], list[Finding]]:
    api = os.environ.get("KVANT_K8S_API")
    token = config.secret("k8s_token")
    ca: Any = os.environ.get("KVANT_K8S_CA") or True
    if not api and (SA / "token").is_file():
        api = "https://kubernetes.default.svc"
        token = token or (SA / "token").read_text().strip()
        ca = str(SA / "ca.crt")
    if not api or not token:
        raise CloudError("set KVANT_K8S_API and KVANT_K8S_TOKEN (and KVANT_K8S_CA), or run in a cluster")
    ns = target.strip("/") or "*"
    path = "" if ns == "*" else f"/namespaces/{ns}"
    client = client or _client(verify=ca)
    assets, out = [], []
    from cryptography import x509

    from kvant.net.findings import certificate_findings

    secrets = _get(client, f"{api}/api/v1{path}/secrets?fieldSelector=type%3Dkubernetes.io%2Ftls&limit=500", token)
    for s in secrets.get("items", [])[:MAX_ITEMS]:
        meta = s.get("metadata", {})
        crt = (s.get("data") or {}).get("tls.crt", "")
        s.clear()  # drop tls.key and everything else straight away
        name = f"{meta.get('namespace')}/{meta.get('name')}"
        a = Asset(id=f"k8s:secret/{name}", type="cloud-resource", name=f"Kubernetes TLS secret {name}",
                  source=f"k8s:{ns}", tags={"provider": "kubernetes"})
        assets.append(a)
        try:
            pem = base64.b64decode(crt)
            ders = [c.public_bytes(_der()) for c in x509.load_pem_x509_certificates(pem)][:10]
        except Exception:  # noqa: BLE001 - malformed secret data is noted
            a.scan_notes.append("tls.crt not readable")
            continue
        out.extend(certificate_findings(a.id, f"secret {name} tls.crt", ders, "Kubernetes secret", _ctx("TLS secret"),
                                        kind="cloud", public_tls=False))
    try:
        certs = _get(client, f"{api}/apis/cert-manager.io/v1{path}/certificates?limit=500", token)
    except CloudError:
        certs = {}
    m = datastore.load("kms.yaml")["cert_manager"]
    for c in certs.get("items", [])[:MAX_ITEMS]:
        meta, spec = c.get("metadata", {}), c.get("spec", {})
        pk = spec.get("privateKey") or {}
        alg = pk.get("algorithm") or "RSA"
        size = pk.get("size") or (m.get(alg) or {}).get("default_size")
        name = f"{meta.get('namespace')}/{meta.get('name')}"
        a = Asset(id=f"k8s:certificate/{name}", type="cloud-resource", name=f"cert-manager Certificate {name}",
                  source=f"k8s:{ns}", tags={"provider": "kubernetes", "secret": spec.get("secretName", "")})
        assets.append(a)
        out.append(key_finding(a.id, f"certificates.cert-manager.io {name}", "cert_manager", alg, {"size": size},
                               "cert-manager private key {name}", _ctx("cert-manager Certificate")))
    return assets, out


def _der():
    from cryptography.hazmat.primitives.serialization import Encoding

    return Encoding.DER


PROVIDERS = {"azure-kv": azure, "gcp-kms": gcp, "vault": vault, "k8s": k8s}
