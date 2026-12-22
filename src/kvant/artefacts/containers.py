"""Container images: a `docker save` archive, an OCI layout (directory or
tar), or an image pulled from a registry (anonymous or with a token from the
environment). Layers are read as streams with size caps and nothing in the
image is executed. Package databases, binaries, configuration files and keys
found in the final filesystem are analysed.
"""

from __future__ import annotations

import gzip
import json
import os
import posixpath
import re
import tarfile
import tempfile
from pathlib import Path
from typing import Any

import httpx

from kvant import __version__, datastore
from kvant.artefacts import binaries, deps, keys
from kvant.artefacts.archive import iter_regular
from kvant.configscan import engine as configscan
from kvant.model import Finding

MEDIA_INDEX = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
MEDIA_MANIFEST = ("application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json")


class ImageError(Exception):
    pass


def _cfg() -> dict:
    return datastore.load("containers.yaml")


def parse_ref(ref: str) -> tuple[str, str, str]:
    """image reference -> (registry api host, repository, tag or digest)."""
    reg = _cfg()["registry"]["default"]
    name, digest = (ref.split("@", 1) + [""])[:2]
    tag = ""
    if not digest:
        last = name.rsplit("/", 1)[-1]
        if ":" in last:
            name, tag = name.rsplit(":", 1)
    first = name.split("/", 1)[0]
    if "/" in name and ("." in first or ":" in first or first == "localhost"):
        host, repo = name.split("/", 1)
        if host == reg["name"]:
            host = reg["api_host"]
    else:
        host, repo = reg["api_host"], name
        if "/" not in repo:
            repo = f"{reg['library_namespace']}/{repo}"
    return host, repo, digest or tag or "latest"


def _auth(client: httpx.Client, resp: httpx.Response, repo: str) -> dict[str, str]:
    h = resp.headers.get("www-authenticate", "")
    m = re.match(r"Bearer\s+(.*)", h, re.I)
    if not m:
        raise ImageError(f"registry requires authentication: {h[:80]}")
    params = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
    realm = params.pop("realm", "")
    if not realm.startswith("https://"):
        raise ImageError("token realm is not https")
    params.setdefault("scope", f"repository:{repo}:pull")
    auth = None
    user, pw = os.environ.get("KVANT_REGISTRY_USER"), os.environ.get("KVANT_REGISTRY_TOKEN")
    if user and pw:
        auth = (user, pw)
    r = client.get(realm, params=params, auth=auth)
    r.raise_for_status()
    tok = r.json().get("token") or r.json().get("access_token")
    if not tok:
        raise ImageError("no token from registry")
    return {"Authorization": f"Bearer {tok}"}


def pull(ref: str, dest: Path, log=lambda s: None) -> tuple[list[Path], dict[str, Any]]:
    """Download manifest and layers to dest. Returns (layer files, info)."""
    host, repo, ref_tag = parse_ref(ref)
    lim = _cfg()["limits"]["layers"]
    plat = _cfg()["registry"]["platform"]
    headers = {"User-Agent": f"kvant-scanner/{__version__}",
               "Accept": ", ".join(MEDIA_INDEX + MEDIA_MANIFEST)}
    with httpx.Client(timeout=60, follow_redirects=True, headers=headers) as c:
        url = f"https://{host}/v2/{repo}/manifests/{ref_tag}"
        r = c.get(url)
        auth = {}
        if r.status_code == 401:
            auth = _auth(c, r, repo)
            r = c.get(url, headers=auth)
        r.raise_for_status()
        man = r.json()
        if man.get("mediaType") in MEDIA_INDEX or "manifests" in man:
            pick = next((m for m in man["manifests"] if m.get("platform", {}).get("os") == plat["os"]
                         and m.get("platform", {}).get("architecture") == plat["architecture"]), None)
            if pick is None:
                raise ImageError(f"no {plat['os']}/{plat['architecture']} image in the index")
            r = c.get(f"https://{host}/v2/{repo}/manifests/{pick['digest']}", headers=auth)
            r.raise_for_status()
            man = r.json()
        layers = []
        total = 0
        for i, layer in enumerate(man.get("layers", [])):
            size = int(layer.get("size", 0))
            if size > lim["max_layer_bytes"]:
                raise ImageError(f"layer {i} is {size} bytes, above the limit")
            total += size
            if total > lim["max_total_bytes"]:
                raise ImageError("image larger than the processing limit")
            p = dest / f"layer{i:03d}.tar"
            log(f"  layer {i + 1}/{len(man['layers'])} {size // 1024} KiB")
            with c.stream("GET", f"https://{host}/v2/{repo}/blobs/{layer['digest']}", headers=auth) as br:
                br.raise_for_status()
                n = 0
                with p.open("wb") as fh:
                    for chunk in br.iter_bytes():
                        n += len(chunk)
                        if n > lim["max_layer_bytes"]:
                            raise ImageError("layer exceeded the size limit while downloading")
                        fh.write(chunk)
            layers.append(p)
    return layers, {"registry": host, "repository": repo, "reference": ref_tag, "layers": len(layers)}


def local_layers(path: Path, dest: Path) -> tuple[list[Path], dict[str, Any]]:
    """Layers from a docker save tar or an OCI layout (dir or tar)."""
    lim = _cfg()["limits"]["layers"]
    if path.is_dir():
        root = path
    else:
        with tarfile.open(path) as tf:
            for name, _m, reader in iter_regular(tf, lim["max_layer_bytes"], lim["max_total_bytes"]):
                if reader is None:
                    continue
                t = (dest / name).resolve()
                if not t.is_relative_to(dest.resolve()):
                    continue
                t.parent.mkdir(parents=True, exist_ok=True)
                t.write_bytes(reader.read())
        root = dest
    if (root / "manifest.json").is_file():
        man = json.loads((root / "manifest.json").read_text())
        return [root / x for x in man[0]["Layers"]], {"format": "docker-archive", "layers": len(man[0]["Layers"])}
    if (root / "index.json").is_file():
        idx = json.loads((root / "index.json").read_text())
        d = idx["manifests"][0]["digest"].split(":", 1)
        m = json.loads((root / "blobs" / d[0] / d[1]).read_text())
        if "manifests" in m:
            d = m["manifests"][0]["digest"].split(":", 1)
            m = json.loads((root / "blobs" / d[0] / d[1]).read_text())
        return ([root / "blobs" / x["digest"].split(":")[0] / x["digest"].split(":")[1] for x in m["layers"]],
                {"format": "oci-layout", "layers": len(m["layers"])})
    raise ImageError("not a docker-archive or OCI layout")


def _open_layer(p: Path) -> tarfile.TarFile:
    with p.open("rb") as fh:
        magic = fh.read(2)
    if magic == b"\x1f\x8b":
        return tarfile.open(fileobj=gzip.open(p, "rb"), mode="r|")
    return tarfile.open(p, mode="r|")


def _wanted(name: str) -> bool:
    paths = _cfg()["paths"]
    if any(name.startswith(s) for s in paths["skip"]["prefixes"]):
        return False
    if name in paths["package_dbs"].values():
        return True
    base = posixpath.basename(name)
    if any(name.startswith(b) for b in paths["binaries"]["prefixes"]):
        return True
    if keys.p_suffix(base) in keys.KEY_EXT or base in keys.KEY_NAMES:
        return True
    return any(configscan._file_matches(name, r["files"]) for r, _, _ in configscan.rules())


def flatten(layers: list[Path], dest: Path) -> list[str]:
    lim = _cfg()["limits"]["layers"]
    written: set[str] = set()
    dest = dest.resolve()
    for lp in layers:
        with _open_layer(lp) as tf:
            for name, _m, reader in iter_regular(tf, lim["max_member_bytes"], lim["max_total_bytes"]):
                if reader is None:
                    base = posixpath.basename(name)
                    target = dest / posixpath.dirname(name) / base[4:]
                    if base == ".wh..wh..opq":
                        continue
                    if target.resolve().is_relative_to(dest) and target.is_file():
                        target.unlink()
                        written.discard(posixpath.join(posixpath.dirname(name), base[4:]))
                    continue
                if not _wanted(name):
                    continue
                t = (dest / name).resolve()
                if not t.is_relative_to(dest):
                    continue
                t.parent.mkdir(parents=True, exist_ok=True)
                with t.open("wb") as fh:
                    fh.write(reader.read(lim["max_member_bytes"]))
                written.add(name)
    return sorted(written)


def os_packages(root: Path) -> list[deps.Dep]:
    out: list[deps.Dep] = []
    db = _cfg()["paths"]["package_dbs"]
    p = root / db["dpkg"]
    if p.is_file():
        name = ver = ""
        for line in p.read_text(errors="replace").splitlines() + [""]:
            if line.startswith("Package: "):
                name = line[9:].strip()
            elif line.startswith("Version: "):
                ver = line[9:].strip()
            elif not line.strip() and name:
                v = re.sub(r"^\d+:", "", ver).split("-")[0].split("+")[0]
                out.append(deps.Dep("os", name, v, db["dpkg"]))
                name = ver = ""
    p = root / db["apk"]
    if p.is_file():
        name = ver = ""
        for line in p.read_text(errors="replace").splitlines() + [""]:
            if line.startswith("P:"):
                name = line[2:].strip()
            elif line.startswith("V:"):
                ver = line[2:].strip().split("-r")[0]
            elif not line.strip() and name:
                out.append(deps.Dep("os", name, ver, db["apk"]))
                name = ver = ""
    return out


def scan(ref: str, asset, log=lambda s: None) -> tuple[list[Finding], dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="kvant-img-") as td:
        tdp = Path(td)
        (tdp / "layers").mkdir()
        (tdp / "fs").mkdir()
        local = ref.split(":", 1)[1] if ref.startswith(("docker-archive:", "oci:")) else None
        if local:
            layers, info = local_layers(Path(local), tdp / "layers")
        else:
            layers, info = pull(ref, tdp / "layers", log)
        files = flatten(layers, tdp / "fs")
        info["files_analysed"] = len(files)
        fs = tdp / "fs"
        findings: list[Finding] = []
        pkgs = os_packages(fs)
        info["os_packages"] = len(pkgs)
        findings += deps.findings_for(asset, pkgs)
        findings += binaries.scan(fs, asset)
        cf, _ = configscan.scan(fs, asset)
        findings += cf
        findings += keys.scan(fs, asset)
        for f in findings:
            for e in f.evidence:
                e.location = f"{ref}//{e.location}"
        return findings, info
