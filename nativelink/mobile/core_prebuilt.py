"""Verified official core inputs for the pinned, unmodified sing-box commit.

These are dependency artifacts, not NativeLink APK/IPA templates. The customized
client must still be compiled with its platform SDK. Ordinary source builds remain
available when these finite-retention upstream Actions artifacts are unavailable.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
from pathlib import Path, PurePosixPath
import plistlib
import shutil
import stat
import tarfile
import zipfile

from template_manifest import CORE, digest


ARTIFACTS = {
    "android": [
        {"arch": "arm", "filename": "libbox-android-arm.zip", "artifact_id": 15485486268,
         "size_bytes": 53157728, "sha256": "488ac5d8d2d1d293dd4a1dfa31025cd79482143d6f4a831b2eb615a596d8763f"},
        {"arch": "arm64", "filename": "libbox-android-arm64.zip", "artifact_id": 15485310832,
         "size_bytes": 52796848, "sha256": "c02c8ae2c4708942061f547d8b887055b94f030abe98ac5e48c8fc3bc3813f6b"},
        {"arch": "386", "filename": "libbox-android-386.zip", "artifact_id": 15485216364,
         "size_bytes": 57895298, "sha256": "8e3652b73a04e70d12dbbf3c32938fe68c0badf1d4840cf105a9c8ed3e95b71b"},
        {"arch": "amd64", "filename": "libbox-android-amd64.zip", "artifact_id": 15485855869,
         "size_bytes": 56196228, "sha256": "7fa29eccdf80900dffc0d1f06dbb7cf68cecb2b8731ff58585e507d950e8e957"},
    ],
    "ios": [
        {"arch": "arm64", "filename": "libbox-apple-ios-arm64.zip", "artifact_id": 15469981970,
         "size_bytes": 42521008, "sha256": "8cb95e92823c5ce616bbaa1629b81b5eb64e9f9e908b208fcfb86ab77d13486f"},
    ],
}
RUNS = {"android": 46639322254, "ios": 46614806242}
IOS_FRAMEWORK = "Libbox.xcframework/ios-arm64/Libbox.framework/"
IOS_LINKS = {IOS_FRAMEWORK + name: target for name, target in {
    "Resources": "Versions/Current/Resources", "Libbox": "Versions/Current/Libbox",
    "Headers": "Versions/Current/Headers", "Modules": "Versions/Current/Modules",
    "Versions/Current": "A",
}.items()}


def provenance(target: str) -> dict:
    return {"mode": "official-prebuilt", "repository": "SagerNet/sing-box", "commit": CORE,
            "workflow_run_id": RUNS[target], "artifacts": ARTIFACTS[target],
            "core_compiled_in_this_build": False}


@contextmanager
def verified_archive(path: Path, record: dict):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != record["size_bytes"]:
        raise ValueError("Missing official core archive or unexpected size: " + path.name)
    # Keep one descriptor for hashing and decoding, so path replacement cannot
    # switch the verified input between the two operations.
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
            raise ValueError("Official core archive SHA-256 mismatch: " + path.name)
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            names = set()
            total = 0
            for entry in archive.infolist():
                name = PurePosixPath(entry.filename)
                if (name.is_absolute() or ".." in name.parts or "\\" in entry.filename
                        or "\x00" in entry.filename or entry.filename in names
                        or entry.flag_bits & 1 or stat.S_ISLNK(entry.external_attr >> 16)):
                    raise ValueError("Unsafe official core archive member")
                names.add(entry.filename)
                total += entry.file_size
                if entry.file_size > 512 * 1024**2 or total > 1024**3 or len(names) > 10000:
                    raise ValueError("Unexpected official core archive expansion")
            yield archive


def unpack_android(inputs: Path, output: Path) -> tuple[list[Path], dict]:
    output.mkdir(mode=0o700)
    libraries = []
    for record in ARTIFACTS["android"]:
        folder = output / record["arch"]
        folder.mkdir(mode=0o700)
        expected = {record["arch"] + "/libbox.aar", record["arch"] + "/libbox-legacy.aar"}
        with verified_archive(inputs / record["filename"], record) as archive:
            actual = {entry.filename for entry in archive.infolist() if not entry.is_dir()}
            if actual != expected:
                raise ValueError("Official Android core archive layout changed")
            for member in sorted(expected):
                destination = folder / PurePosixPath(member).name
                with archive.open(member) as source, destination.open("xb") as target:
                    shutil.copyfileobj(source, target)
                destination.chmod(0o600)
        libraries.append(folder / "libbox.aar")
    report = provenance("android")
    report["aar_sha256"] = {str(p.relative_to(output)): digest(p)
                            for p in sorted(output.rglob("*.aar"))}
    return libraries, report


def unpack_ios(inputs: Path, output: Path) -> tuple[Path, dict]:
    output.mkdir(mode=0o700)
    record = ARTIFACTS["ios"][0]
    tar_path = output / "Libbox-ios-arm64.tar"
    with verified_archive(inputs / record["filename"], record) as archive:
        actual = {entry.filename for entry in archive.infolist() if not entry.is_dir()}
        if actual != {tar_path.name}:
            raise ValueError("Official iOS core archive layout changed")
        with archive.open(tar_path.name) as source, tar_path.open("xb") as target:
            shutil.copyfileobj(source, target)
    with tarfile.open(tar_path, "r:") as archive:
        entries = archive.getmembers()
        seen = set()
        links = {}
        total = 0
        for entry in entries:
            name = PurePosixPath(entry.name)
            if (name.is_absolute() or ".." in name.parts or not name.parts
                    or name.parts[0] != "Libbox.xcframework" or "\\" in entry.name
                    or entry.name in seen or not (entry.isdir() or entry.isfile() or entry.issym())):
                raise ValueError("Unsafe or unexpected iOS framework member")
            if entry.issym():
                if IOS_LINKS.get(entry.name) != entry.linkname:
                    raise ValueError("Unexpected iOS framework link")
                links[entry.name] = entry.linkname
            seen.add(entry.name)
            total += entry.size
            if total > 512 * 1024**2 or len(seen) > 10000:
                raise ValueError("Unexpected iOS framework expansion")
        if links != IOS_LINKS:
            raise ValueError("Official iOS framework link layout changed")
        archive.extractall(output, members=entries, filter="data")
    framework = output / "Libbox.xcframework"
    for name in IOS_LINKS:
        if not (output / name).resolve(strict=True).is_relative_to(framework.resolve()):
            raise ValueError("iOS framework link resolves outside the framework")
    metadata = plistlib.loads((framework / "Info.plist").read_bytes())
    libraries = metadata.get("AvailableLibraries", [])
    if (len(libraries) != 1 or libraries[0].get("SupportedPlatform") != "ios"
            or libraries[0].get("SupportedArchitectures") != ["arm64"]
            or libraries[0].get("SupportedPlatformVariant")):
        raise ValueError("Official core must be the iOS arm64 device framework")
    report = provenance("ios")
    report["framework_files_sha256"] = {str(p.relative_to(framework)): digest(p)
                                         for p in sorted(framework.rglob("*")) if p.is_file() and not p.is_symlink()}
    report["framework_links"] = dict(IOS_LINKS)
    tar_path.unlink()
    return framework, report
