#!/usr/bin/env python3
"""Describe a real custom template. This does not sign it or attest device tests."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import stat
import zipfile

CORE = "36c518d82febfc36a2ce65ab5557ab14948e9afa"
CLIENTS = {"android": "f8d872366f15945f2bde7ebd2f8c47079ff36494",
           "ios": "47bb90d8fd129e6872772fc70e9f401ef62f41b4"}
BUNDLE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z][A-Za-z0-9_-]*){2,}\Z")


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def source_tree_digest(root: Path) -> str:
    # Keep identical to nativelink_worker.common.source_tree_digest.
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Source root must be a real directory")
    root = root.absolute()
    rows = []
    for current, dirs, names in os.walk(root, followlinks=False):
        parent = Path(current)
        for name in list(dirs):
            path = parent / name
            if path.is_symlink():
                raise ValueError("Source symlinks are not supported")
            if name in (".git", "__pycache__", ".venv"):
                dirs.remove(name)
        for name in names:
            if name.endswith(".pyc") or name == ".DS_Store":
                continue
            path = parent / name
            if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
                raise ValueError("Source files must be regular files")
            relative = path.relative_to(root).as_posix()
            if "\n" in relative or "\r" in relative:
                raise ValueError("Unsafe source filename")
            rows.append((relative, stat.S_IMODE(path.stat().st_mode), digest(path)))
    if not rows:
        raise ValueError("Source tree is empty")
    return hashlib.sha256(json.dumps(sorted(rows), separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def marker(platform: str) -> dict:
    return {"schema_version": 1, "product": "NativeLink", "platform": platform,
            "template_protocol": "nativelink-bootstrap-v1",
            "bootstrap_resource": "router-bootstrap.json", "supports_router_ca": True,
            "core_commit": CORE, "client_commit": CLIENTS[platform]}


def object_file(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
        raise ValueError("Missing or invalid metadata file")
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict):
        raise ValueError("Metadata must be an object")
    return value


def inspect_archive(archive: Path, platform: str, bundle_id: str) -> dict:
    if not BUNDLE.fullmatch(bundle_id) or bundle_id.startswith("io.nekohasekai."):
        raise ValueError("Use a fixed custom bundle ID")
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size > 1024**3:
        raise ValueError("Missing or oversized template archive")
    with zipfile.ZipFile(archive) as zf:
        entries = zf.infolist()
        if not entries or len(entries) > 50000:
            raise ValueError("Unexpected template archive entry count")
        seen = set()
        total = 0
        for entry in entries:
            p = PurePosixPath(entry.filename)
            if (p.is_absolute() or ".." in p.parts or "\\" in entry.filename
                    or "\x00" in entry.filename or entry.filename in seen
                    or entry.flag_bits & 1 or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError("Unsafe or ambiguous template member")
            seen.add(entry.filename)
            total += entry.file_size
            if entry.file_size > 512 * 1024**2 or total > 2 * 1024**3:
                raise ValueError("Template expanded size is too large")
            if p.name == "router-bootstrap.json":
                raise ValueError("Reusable templates must not contain router activation information")
        if zf.testzip() is not None:
            raise ValueError("Template ZIP integrity failed")

        def read_member(name: str, limit: int = 256 * 1024) -> bytes:
            info = zf.getinfo(name)
            if info.file_size > limit or info.is_dir():
                raise ValueError("Unexpected metadata member")
            return zf.read(info)

        if platform == "android":
            if not {"AndroidManifest.xml", "classes.dex"}.issubset(seen):
                raise ValueError("Template does not contain an Android application")
            marker_member = "assets/nativelink-template.json"
            bootstrap_member = "assets/router-bootstrap.json"
            extra = {}
        else:
            apps = [n.removesuffix("/Info.plist") for n in seen
                    if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)]
            if len(apps) != 1:
                raise ValueError("IPA must contain exactly one main application")
            app = apps[0]
            info = plistlib.loads(read_member(app + "/Info.plist"))
            if info.get("CFBundleIdentifier") != bundle_id:
                raise ValueError("IPA bundle ID differs from requested fixed identity")
            group = info.get("AppGroupIdentifier")
            if group != "group." + bundle_id or info.get("BasePackageIdentifier") != bundle_id:
                raise ValueError("IPA application group does not match its fixed identity")
            executable = info.get("CFBundleExecutable")
            if not isinstance(executable, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", executable):
                raise ValueError("Invalid application executable name")
            if app + "/" + executable not in seen:
                raise ValueError("Application executable missing")
            extensions = []
            pattern = re.compile(re.escape(app) + r"/PlugIns/[^/]+\.appex/Info\.plist")
            for name in sorted(seen):
                if not pattern.fullmatch(name):
                    continue
                ext = plistlib.loads(read_member(name))
                identifier = ext.get("CFBundleIdentifier", "")
                exe = ext.get("CFBundleExecutable", "")
                if (identifier != bundle_id + ".extension" or ext.get("AppGroupIdentifier") != group
                        or ext.get("BasePackageIdentifier") != bundle_id
                        or not re.fullmatch(r"[A-Za-z0-9_.-]+", exe)
                        or name.removesuffix("Info.plist") + exe not in seen
                        or ext.get("NSExtension", {}).get("NSExtensionPointIdentifier") != "com.apple.networkextension.packet-tunnel"):
                    raise ValueError("Unexpected Packet Tunnel extension identity")
                extensions.append({"bundle_id": identifier, "bundle_path": name.removesuffix("/Info.plist"), "executable": exe})
            if len(extensions) != 1:
                raise ValueError("The custom template must contain its single Packet Tunnel extension")
            marker_member = app + "/nativelink-template.json"
            bootstrap_member = app + "/router-bootstrap.json"
            extra = {"ios_app_group": group, "extensions": extensions}
        if json.loads(read_member(marker_member, 8192)) != marker(platform):
            raise ValueError("Custom template marker does not match the pinned protocol and sources")
    return {"marker_member": marker_member, "bootstrap_member": bootstrap_member, **extra}


def describe(source: Path, archive: Path, platform: str, bundle_id: str) -> dict:
    expected_name = "NativeLink-" + platform + "-template." + ("apk" if platform == "android" else "ipa")
    if archive.name != expected_name:
        raise ValueError("Template filename does not match the fixed platform recipe")
    source = source.resolve(strict=True)
    if archive.resolve().is_relative_to(source):
        raise ValueError("Generated templates must stay outside the source tree")
    lock = object_file(source / "upstream.lock.json")
    if lock["core"]["commit"] != CORE or lock[platform]["commit"] != CLIENTS[platform]:
        raise ValueError("Upstream lock changed")
    details = inspect_archive(archive, platform, bundle_id)
    return {"schema_version": 1, "product": "NativeLink", "platform": platform,
            "template_filename": archive.name, "template_sha256": digest(archive),
            "source_sha256": source_tree_digest(source),
            "upstream_lock_sha256": digest(source / "upstream.lock.json"),
            "mobile_patch_sha256": digest(source / "mobile" / (platform + ".patch")),
            "bundle_id": bundle_id, "version": lock["version"], **details}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--template", type=Path, required=True)
    p.add_argument("--platform", choices=tuple(CLIENTS), required=True)
    p.add_argument("--bundle-id", required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    if args.output.resolve().is_relative_to(args.source.resolve()):
        p.error("manifest output must stay outside the source tree")
    value = describe(args.source, args.template, args.platform, args.bundle_id)
    with args.output.open("x", encoding="utf-8") as stream:
        os.chmod(args.output, 0o600)
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print("Created template metadata; signing and device validation are separate steps.")


if __name__ == "__main__":
    main()
