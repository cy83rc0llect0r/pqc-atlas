"""Container image inspection from `docker save` / OCI-layout tarballs (no registry pulls, no container execution).

Layers are unpacked into a private temp directory with hard safety limits (path traversal, links, devices and
oversized members are skipped and COUNTED), then the same host collectors used for filesystems analyse the merged root.
Image scanning shows what is *present* in the image; it does not show what runs (see coverage: k8s.runtime).
"""
from __future__ import annotations

import json
import os
import shutil
import tarfile
import tempfile
from pathlib import Path

from ..model import Asset, make_asset
from .base import Ctx
from . import host as H

MAX_TOTAL = 3 * 1024 ** 3
MAX_MEMBERS = 400_000


def _safe_extract(tf: tarfile.TarFile, layer_member: tarfile.TarInfo, root: Path, max_file: int, stats: dict):
    lf = tf.extractfile(layer_member)
    if lf is None:
        return
    with tarfile.open(fileobj=lf, mode="r:*") as lt:
        for m in lt:
            stats["members"] += 1
            if stats["members"] > MAX_MEMBERS or stats["bytes"] > MAX_TOTAL:
                stats["truncated"] = True
                return
            name = os.path.normpath(m.name).lstrip("/")
            if name.startswith("..") or name == ".":
                stats["skipped_unsafe"] += 1
                continue
            base = os.path.basename(name)
            if base.startswith(".wh."):          # whiteout: delete from lower layers
                tgt = root / os.path.dirname(name) / (base[4:] if base != ".wh..wh..opq" else "")
                try:
                    if base == ".wh..wh..opq":
                        shutil.rmtree(root / os.path.dirname(name), ignore_errors=True)
                    elif tgt.is_dir() and not tgt.is_symlink():
                        shutil.rmtree(tgt, ignore_errors=True)
                    elif tgt.exists():
                        tgt.unlink()
                except OSError:
                    pass
                continue
            if m.isdir():
                (root / name).mkdir(parents=True, exist_ok=True)
                continue
            if not m.isreg():
                stats["skipped_links_devices"] += 1
                continue
            if m.size > max_file:
                stats["skipped_large"] += 1
                continue
            dest = root / name
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.is_symlink():
                    dest.unlink()
                src = lt.extractfile(m)
                with open(dest, "wb") as out:
                    shutil.copyfileobj(src, out)
                stats["bytes"] += m.size
            except OSError:
                stats["skipped_unreadable"] += 1


def _layers(tf: tarfile.TarFile) -> tuple[list[str], dict]:
    names = {m.name: m for m in tf.getmembers()}
    if "manifest.json" in names:
        man = json.load(tf.extractfile(names["manifest.json"]))
        ent = man[0]
        cfg = {}
        try:
            cfg = json.load(tf.extractfile(names[ent["Config"]]))
        except Exception:  # noqa: BLE001
            pass
        return ent["Layers"], cfg
    if "index.json" in names:
        idx = json.load(tf.extractfile(names["index.json"]))
        d = idx["manifests"][0]["digest"].replace("sha256:", "")
        man = json.load(tf.extractfile(names[f"blobs/sha256/{d}"]))
        if "manifests" in man:
            d2 = man["manifests"][0]["digest"].replace("sha256:", "")
            man = json.load(tf.extractfile(names[f"blobs/sha256/{d2}"]))
        cfg = {}
        try:
            cfg = json.load(tf.extractfile(names["blobs/sha256/" + man["config"]["digest"].replace("sha256:", "")]))
        except Exception:  # noqa: BLE001
            pass
        return ["blobs/sha256/" + l["digest"].replace("sha256:", "") for l in man["layers"]], cfg
    raise ValueError("not a docker-save or OCI-layout tarball (no manifest.json / index.json)")


def scan_image(ctx: Ctx, ref: str, tar_path: str, parent: Asset | None = None, digest: str | None = None) -> Asset:
    img = make_asset("container_image", ref, parent.id if parent else None, ref=ref, digest=digest or "")
    img = ctx.add_asset(img, "image.scan")
    if not Path(tar_path).is_file():
        ctx.cov.record(img.id, "image.layers", "inaccessible", f"tarball {tar_path} not found", plane="image")
        return img
    if not ctx.scope.in_shard(f"image:{ref}"):
        return img
    tmp = Path(tempfile.mkdtemp(prefix="cs_img_"))
    stats = dict(members=0, bytes=0, truncated=False, skipped_unsafe=0, skipped_links_devices=0, skipped_large=0, skipped_unreadable=0)
    ctx.audit.log("image_scan_start", image=ref, tarball=tar_path)
    try:
        with tarfile.open(tar_path, "r:*") as tf:
            layers, cfg = _layers(tf)
            byname = {m.name: m for m in tf.getmembers()}
            for l in layers:
                _safe_extract(tf, byname[l], tmp, ctx.scope.max_file_bytes, stats)
        img.context["image_config"] = {k: v for k, v in (cfg.get("config") or {}).items() if k in ("Entrypoint", "Cmd", "ExposedPorts", "User")}
        ctx.cov.record(img.id, "image.layers", "partial" if stats["truncated"] or stats["skipped_large"] or stats["skipped_unsafe"] else "success",
                       f"{len(layers)} layers merged ({stats['members']} members); skipped: {stats['skipped_unsafe']} unsafe paths, {stats['skipped_links_devices']} links/devices, {stats['skipped_large']} oversized"
                       + ("; EXTRACTION TRUNCATED at safety limits" if stats["truncated"] else ""), plane="image", **stats)
        H.inventory(ctx, img, tmp)
        H.scan_files(ctx, img, tmp)
        dirs = [tmp / d for d in H.APP_DIRS if (tmp / d).is_dir()]
        for d in dirs:
            H.SRC.scan_tree(ctx, img, d, "src.analysis")
            H.DEPS.scan_deps(ctx, img, d, "deps.manifests")
        if not dirs:
            ctx.cov.record(img.id, "deps.manifests", "success", "no application directories in the image: no manifests to parse", plane="supply_chain")
    except Exception as e:  # noqa: BLE001
        ctx.cov.record(img.id, "image.layers", "failed", f"{type(e).__name__}: {e}", plane="image")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ctx.audit.log("image_scan_done", image=ref)
    return img


def collect(ctx: Ctx):
    for t in ctx.scope.targets.get("images", []):
        scan_image(ctx, t.get("ref") or t["path"], t["path"], None, t.get("digest"))
