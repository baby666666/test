#!/usr/bin/env python3
"""One-time pinned source build. Per-router packages use the template worker instead."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

from template_manifest import CLIENTS, CORE, describe, marker, source_tree_digest
from core_prebuilt import unpack_android, unpack_ios


def command(argv: list[str], *, cwd: Path | None = None, env: dict | None = None, capture: bool = False) -> str:
    result = subprocess.run(argv, cwd=cwd, env=env, check=True, text=True,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.STDOUT if capture else None)
    return result.stdout.rstrip() if capture else ""


def toolchain_check(target: str) -> dict:
    checks: list[dict] = []
    required = ["git", "go", "make", "java", "javac"] if target == "android" else ["git", "go", "make", "xcodebuild", "xcrun", "ditto"]
    for tool in required:
        checks.append({"check": "tool:" + tool, "passed": shutil.which(tool) is not None})
    if shutil.which("go"):
        try:
            output = command(["go", "version"], capture=True)
            checks.append({"check": "go-1.26.11", "passed": bool(re.match(r"go version go1\.26\.11 ", output)), "observed": output})
        except subprocess.CalledProcessError:
            checks.append({"check": "go-1.26.11", "passed": False})
    if target == "android":
        for tool in ("java", "javac"):
            if shutil.which(tool):
                try:
                    output = command([tool, "-version"], capture=True)
                    checks.append({"check": tool + "-17", "passed": bool(re.search(r'(?:version\s+\"|javac\s+)17(?:[.\"]|$)', output)), "observed": output.splitlines()[0]})
                except subprocess.CalledProcessError:
                    checks.append({"check": tool + "-17", "passed": False})
        sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
        sdk_path = Path(sdk).expanduser() if sdk else None
        checks.append({"check": "android-sdk", "passed": bool(sdk_path and sdk_path.is_dir())})
        ndk = os.environ.get("ANDROID_NDK_HOME") or (str(sdk_path / "ndk/28.0.13004108") if sdk_path else "")
        checks.append({"check": "android-ndk-r28", "passed": bool(ndk and (Path(ndk) / "source.properties").is_file())})
        checks.append({"check": "android-platform-installed", "passed": bool(sdk_path and list(sdk_path.glob("platforms/*/android.jar")))})
    else:
        checks.append({"check": "macos", "passed": platform.system() == "Darwin"})
        if shutil.which("xcodebuild"):
            try:
                output = command(["xcodebuild", "-version"], capture=True)
                checks.append({"check": "xcode-27", "passed": bool(re.match(r"Xcode 27(?:\.|\n|$)", output)), "observed": output})
                sdk = command(["xcrun", "--sdk", "iphoneos", "--show-sdk-version"], capture=True)
                checks.append({"check": "ios-sdk-27", "passed": bool(re.match(r"27(?:\.|$)", sdk)), "observed": sdk})
            except subprocess.CalledProcessError:
                checks.append({"check": "apple-sdk", "passed": False})
    return {"schema_version": 1, "platform": target, "check_only": True,
            "passed": all(v["passed"] for v in checks), "checks": checks,
            "compiled_template": False, "signed_installable_package": False, "device_tested": False}


def validate_checkout(source: Path, core: Path, app: Path, target: str) -> None:
    lock = json.loads((source / "upstream.lock.json").read_bytes())
    if lock["core"]["commit"] != CORE or lock[target]["commit"] != CLIENTS[target]:
        raise ValueError("This builder only accepts the pinned upstream lock")
    for checkout, commit in ((core, CORE), (app, CLIENTS[target])):
        if command(["git", "rev-parse", "HEAD"], cwd=checkout, capture=True) != commit:
            raise ValueError("Upstream checkout commit mismatch")
    command(["git", "diff", "--quiet", "--ignore-submodules=all", "HEAD"], cwd=core)
    # An isolated index describes exactly upstream + the supplied patch. The
    # developer's real index is not changed and unrelated tracked edits fail.
    with tempfile.TemporaryDirectory(prefix="nativelink-template-index-") as scratch:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(scratch) / "index"))
        command(["git", "read-tree", "HEAD"], cwd=app, env=env)
        command(["git", "apply", "--cached", str(source / "mobile" / (target + ".patch"))], cwd=app, env=env)
        command(["git", "update-index", "--refresh"], cwd=app, env=env)
        command(["git", "diff-files", "--quiet", "--ignore-submodules=all"], cwd=app, env=env)
        if command(["git", "ls-files", "--others", "--exclude-standard"], cwd=app, env=env, capture=True):
            raise ValueError("Unexpected untracked files in the patched client checkout")
    resources = app / ("app/src/main/assets" if target == "android" else "SFI")
    if (resources / "router-bootstrap.json").exists():
        raise ValueError("Remove router activation from the reusable template checkout")
    if json.loads((resources / "nativelink-template.json").read_bytes()) != marker(target):
        raise ValueError("Template marker does not match its protocol")


def fresh_checkouts(source: Path, core_input: Path, app_input: Path, output: Path, target: str) -> tuple[Path, Path]:
    """Use commit objects only; caller worktrees and their ignored files are not inputs."""
    lock = json.loads((source / "upstream.lock.json").read_bytes())
    checkouts = output / "checkouts"
    checkouts.mkdir(mode=0o700)
    result = []
    for name, original, commit, repository in (
        ("core", core_input, CORE, lock["core"]["repository"]),
        (target, app_input, CLIENTS[target], lock[target]["repository"]),
    ):
        if command(["git", "rev-parse", "HEAD"], cwd=original, capture=True) != commit:
            raise ValueError("Input repository does not contain the selected pinned HEAD")
        checkout = checkouts / name
        command(["git", "clone", "--no-hardlinks", "--no-checkout", "--quiet", "--", str(original), str(checkout)])
        command(["git", "remote", "set-url", "origin", repository], cwd=checkout)
        command(["git", "checkout", "--quiet", "--detach", commit], cwd=checkout)
        result.append(checkout)
    core, app = result
    command(["git", "apply", str(source / "mobile" / (target + ".patch"))], cwd=app)
    # Any app submodules are initialized in this new directory, never copied
    # from the caller's potentially modified submodule worktrees.
    command(["git", "submodule", "update", "--init", "--recursive"], cwd=app)
    for line in command(["git", "submodule", "status", "--recursive"], cwd=app, capture=True).splitlines():
        if not line.startswith(" ") or not re.match(r" [0-9a-f]{40} ", line):
            raise ValueError("Client submodule did not resolve to its committed revision")
        relative = line[42:].split(" ", 1)[0]
        submodule = (app / relative).resolve(strict=True)
        if not submodule.is_relative_to(app):
            raise ValueError("Unexpected submodule path")
        command(["git", "diff", "--quiet", "HEAD"], cwd=submodule)
        if command(["git", "ls-files", "--others", "--exclude-standard"], cwd=submodule, capture=True):
            raise ValueError("Unexpected files in newly created client submodule")
    validate_checkout(source, core, app, target)
    return core, app


def build(args: argparse.Namespace) -> None:
    source, core, app = (Path(p).resolve(strict=True) for p in (args.source, args.core, args.app))
    output = Path(args.output).resolve(strict=False)
    if output.exists() or any(output.is_relative_to(path) for path in (source, core, app)):
        raise ValueError("Use a new output directory outside all source checkouts")
    initial_source = source_tree_digest(source)
    prebuilt = None
    if args.prebuilt_core_dir is not None:
        if args.prebuilt_core_dir.is_symlink():
            raise ValueError("Prebuilt core inputs must be a real directory")
        prebuilt = args.prebuilt_core_dir.resolve(strict=True)
        if not prebuilt.is_dir() or any(prebuilt == path or prebuilt.is_relative_to(path)
                or path.is_relative_to(prebuilt) for path in (source, core, app, output)):
            raise ValueError("Keep official core inputs separate from sources and build output")
    output.mkdir(parents=True, mode=0o700)
    core, app = fresh_checkouts(source, core, app, output, args.platform)
    env = dict(os.environ, GOTOOLCHAIN="local", PYTHONDONTWRITEBYTECODE="1")
    env["GOPATH"] = str(output / "go-work")
    env["GOMODCACHE"] = str(output / "go-module-cache")
    env["GOCACHE"] = str(output / "go-build-cache")
    env["PATH"] = str(output / "go-work/bin") + os.pathsep + env["PATH"]
    suffix = "apk" if args.platform == "android" else "ipa"
    artifact = output / ("NativeLink-" + args.platform + "-template." + suffix)
    core_report = {"mode": "source", "commit": CORE, "core_compiled_in_this_build": True}
    if args.platform == "android":
        if prebuilt is not None:
            libraries, core_report = unpack_android(prebuilt, output / "official-core")
            command(["go", "run", "./cmd/internal/merge_aar", "-output", str(core / "libbox.aar")]
                    + [str(p) for p in libraries], cwd=core, env=env)
        else:
            command(["make", "lib_install"], cwd=core, env=env)
            command(["go", "run", "./cmd/internal/build_libbox", "-target", "android"], cwd=core, env=env)
        library = core / "libbox.aar"
        if not library.is_file():
            raise ValueError("Core build did not create libbox.aar")
        (app / "app/libs").mkdir(exist_ok=True)
        shutil.copy2(library, app / "app/libs/libbox.aar")
        command(["./gradlew", ":app:clean", ":app:assembleOtherRelease", "--no-daemon",
                 "-PnativeLinkTemplate=true", "-PnativeLinkApplicationId=" + args.bundle_id], cwd=app, env=env)
        built = app / "app/build/outputs/apk/other/release"
        metadata = json.loads((built / "output-metadata.json").read_bytes())
        if metadata.get("applicationId") != args.bundle_id:
            raise ValueError("Gradle application identity mismatch")
        universal = [x for x in metadata.get("elements", []) if not x.get("filters")]
        if len(universal) != 1:
            raise ValueError("Expected exactly one universal APK")
        filename = universal[0]["outputFile"]
        if not isinstance(filename, str) or Path(filename).name != filename:
            raise ValueError("Unsafe Gradle output filename")
        shutil.copy2(built / filename, artifact)
    else:
        env["DISABLE_SWIFTLINT"] = "1"
        if prebuilt is not None:
            library, core_report = unpack_ios(prebuilt, output / "official-core")
        else:
            # The official iOS Go patch is applied only to an isolated toolchain copy.
            go_root = command(["go", "env", "GOROOT"], env=env, capture=True)
            command(["ditto", go_root, str(output / "go-for-ios")])
            env["GOROOT"] = str(output / "go-for-ios")
            env["PATH"] = str(output / "go-for-ios/bin") + os.pathsep + env["PATH"]
            command(["bash", ".github/patch_go_for_ios.sh"], cwd=core, env=env)
            command(["make", "lib_install"], cwd=core, env=env)
            command(["go", "run", "./cmd/internal/build_libbox", "-target", "apple", "-platform", "ios/arm64"], cwd=core, env=env)
            library = core / "Libbox.xcframework"
        if not (library / "Info.plist").is_file():
            raise ValueError("Core build did not create Libbox.xcframework")
        target_library = app / "Libbox.xcframework"
        if target_library.exists():
            raise ValueError("Move the previous Libbox.xcframework aside before building a new template")
        shutil.copytree(library, target_library, symlinks=True)
        archive = output / "NativeLink.xcarchive"
        command(["xcodebuild", "archive", "-project", "sing-box.xcodeproj", "-scheme", "SFI",
                 "-configuration", "Release", "-destination", "generic/platform=iOS",
                 "-archivePath", str(archive), "-derivedDataPath", str(output / "DerivedData"),
                 "BASE_PACKAGE_IDENTIFIER=" + args.bundle_id, "APP_GROUP_IDENTIFIER=group." + args.bundle_id,
                 "AppIdentifierPrefix=NATIVELINKPREFIX.", "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO"],
                cwd=app, env=env)
        apps = list((archive / "Products/Applications").glob("*.app"))
        if len(apps) != 1:
            raise ValueError("Xcode archive must contain exactly one main application")
        payload = output / "package/Payload"
        payload.mkdir(parents=True)
        command(["ditto", str(apps[0]), str(payload / apps[0].name)])
        # Signing belongs to the per-router worker; this IPA is not installable yet.
        command(["ditto", "-c", "-k", "--norsrc", "--keepParent", "Payload", str(artifact)], cwd=payload.parent)
    if source_tree_digest(source) != initial_source:
        raise ValueError("NativeLink sources changed during the build")
    manifest = describe(source, artifact, args.platform, args.bundle_id)
    if manifest["source_sha256"] != initial_source:
        raise ValueError("Template/source binding changed")
    (output / ("NativeLink-" + args.platform + "-template.json")).write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    report = {"schema_version": 1, "platform": args.platform, "compiled_template": True,
              "signed_installable_package": False, "device_tested": False,
              "template_sha256": manifest["template_sha256"], "source_sha256": initial_source,
              "core_dependency": core_report,
              "note": "Template only. Requires configured signing and actual device acceptance before distribution."}
    (output / "TEMPLATE-BUILD.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Created reusable unsigned template: " + str(artifact))


def main() -> None:
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--platform", choices=tuple(CLIENTS), required=True)
    p.add_argument("--preflight-only", action="store_true")
    p.add_argument("--report", type=Path)
    p.add_argument("--source", type=Path)
    p.add_argument("--core", type=Path)
    p.add_argument("--app", type=Path)
    p.add_argument("--output", type=Path)
    p.add_argument("--bundle-id")
    p.add_argument("--prebuilt-core-dir", type=Path,
                   help="Optional directory of the exact official core archives pinned in core_prebuilt.py")
    args = p.parse_args()
    result = toolchain_check(args.platform)
    if args.report:
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    if args.preflight_only:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        raise SystemExit(0 if result["passed"] else 2)
    if not all((args.source, args.core, args.app, args.output, args.bundle_id)):
        p.error("Build requires --source, --core, --app, --output and --bundle-id")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*){2,}", args.bundle_id) or args.bundle_id.startswith("io.nekohasekai."):
        p.error("Use your fixed custom application ID")
    if not result["passed"]:
        raise SystemExit("Toolchain preflight failed: " + ", ".join(v["check"] for v in result["checks"] if not v["passed"]))
    build(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        print("Template build failed: " + str(exc), file=sys.stderr)
        raise SystemExit(1)
