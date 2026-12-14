#!/usr/bin/env python3
"""Create a new firmware source copy containing the NativeLink overlay.

Never edits the frozen input directory, rebuilds firmware, signs a release, or
installs to a router. Follow the original NativeRouting build and validation gates
after staging. Requires a previously built Linux amd64 NativeLink service.
"""
import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]


def compatibility_inputs(source):
    """Pin the exact old fixtures before applying a reviewed execution adapter."""
    folder = ROOT / "firmware/compat"
    manifest = json.loads((folder / "manifest.json").read_text())
    expected_paths = {"materials/tests/native-dns-refusal-unit.py",
                      "materials/tests/native-dns-timeout-unit.py", "tools/run_host_tests.py"}
    if manifest.get("schema_version") != 1 or set(manifest["baseline_files"]) != expected_paths:
        raise SystemExit("Unexpected test compatibility manifest")
    for relative, expected in manifest["baseline_files"].items():
        if hashlib.sha256((source / relative).read_bytes()).hexdigest() != expected:
            raise SystemExit("Review test compatibility against changed baseline: " + relative)
    patch = folder / "fixture-adapter.patch"
    if hashlib.sha256(patch.read_bytes()).hexdigest() != manifest["patch_sha256"]:
        raise SystemExit("Test execution adapter patch changed; review and update its manifest")
    if set(manifest["new_files"]) != {"materials/tests/native_sanitizer_guest.py"}:
        raise SystemExit("Unexpected test execution adapter file set")
    helper = ROOT / "firmware/materials/tests/native_sanitizer_guest.py"
    if hashlib.sha256(helper.read_bytes()).hexdigest() != manifest["new_files"]["materials/tests/native_sanitizer_guest.py"]:
        raise SystemExit("Test execution adapter changed; review and update its manifest")
    if not shutil.which("patch"):
        raise SystemExit("The standard patch utility is required to stage reviewed test compatibility changes")
    return manifest, patch, helper


def verify_test_invariants(source, output):
    refusal = pathlib.Path("materials/tests/native-dns-refusal-unit.py")
    before, after = (root.joinpath(refusal).read_text() for root in (source, output))
    original_run = "    result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=20)"
    adapted_run = "    execution = {'kind': 'host'}"
    if before.count(original_run) != 1 or after.count(adapted_run) != 1:
        raise SystemExit("Unexpected sanitized C execution boundary")
    if before.split(original_run, 1)[0] != after.split(adapted_run, 1)[0]:
        raise SystemExit("Sanitized C fixture, assertions or compilation were changed")
    timeout = pathlib.Path("materials/tests/native-dns-timeout-unit.py")
    before, after = (root.joinpath(timeout).read_text() for root in (source, output))
    after = after.replace("#define _GNU_SOURCE\n", "", 1)
    marker = "# Keep ingress rejection covered by the existing mandatory host/package gate."
    if before.split(marker, 1)[0] != after.split(marker, 1)[0]:
        raise SystemExit("Original timeout C fixture or its 14 cases were changed")
    driver = pathlib.Path("tools/run_host_tests.py")
    before, after = (root.joinpath(driver).read_text() for root in (source, output))
    def commands(text):
        return text.split("        commands = ", 1)[1].split("        env = ", 1)[0]
    if commands(before) != commands(after):
        raise SystemExit("The original mandatory host command list was changed")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", required=True, type=pathlib.Path)
    p.add_argument("--output", required=True, type=pathlib.Path)
    p.add_argument("--binary", required=True, type=pathlib.Path)
    a = p.parse_args()
    source, output, binary = (v.expanduser().resolve() for v in (a.source, a.output, a.binary))
    if output.exists() or output == source or source in output.parents:
        raise SystemExit("Output must be a new directory outside the frozen source")
    runtime = pathlib.Path("materials/firmware/port-3726/files")
    original_init = source / runtime / "usr/ikuai/script/init_plugins.sh"
    if not original_init.is_file() or not (source / "tools/refresh_materials.py").is_file():
        raise SystemExit("Expected NativeRouting rebuild source directory")
    if not binary.is_file():
        raise SystemExit("Build the router service first")
    data = binary.read_bytes()
    if data[:4] != b"\x7fELF" or data[4:6] != b"\x02\x01" or data[18:20] != b"\x3e\x00":
        raise SystemExit("Expected a Linux ELF64 little-endian x86_64 service binary")
    init_text = original_init.read_text()
    anchor = "boot()\n{\n"
    if init_text.count(anchor) != 1 or "nativelink_service" in init_text:
        raise SystemExit("Unexpected init_plugins.sh baseline; review the new source before staging")
    timeout_test = pathlib.Path("materials/tests/native-dns-timeout-unit.py")
    timeout_text = (source / timeout_test).read_text()
    timeout_anchor = "prefix = r'''\n#include <arpa/inet.h>"
    if timeout_text.count(timeout_anchor) != 1:
        raise SystemExit("Unexpected DNS timeout fixture; review portability patch before staging")
    # The real nr_dns.c declares _GNU_SOURCE before its system headers. Its
    # extracted test struct also uses IFNAMSIZ, which strict C11/glibc hides
    # without that feature macro. Match the production compilation environment;
    # leave every fixture case, assertion and sanitizer check unchanged.
    timeout_patched = timeout_text.replace(
        timeout_anchor, "prefix = r'''\n#define _GNU_SOURCE\n#include <arpa/inet.h>", 1)
    compat_manifest, compat_patch, compat_helper = compatibility_inputs(source)
    shutil.copytree(source, output, symlinks=True)
    # Keep the complete corresponding Go/mobile source with the firmware
    # materials so the existing source packager includes it automatically.
    module_dest = output / "materials/nativelink-source"
    shutil.copytree(ROOT, module_dest, ignore=shutil.ignore_patterns(
        ".git", "build", "__pycache__", "*.pyc", ".DS_Store"))
    checks = ROOT / "firmware/tools"
    if checks.is_dir():
        shutil.copytree(checks, output / "tools", dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (output / timeout_test).write_text(timeout_patched)
    subprocess.run(["patch", "--batch", "--fuzz=0", "--forward", "--no-backup-if-mismatch",
                    "-p1", "-i", str(compat_patch)], cwd=output, check=True)
    shutil.copy2(compat_helper, output / "materials/tests/native_sanitizer_guest.py")
    verify_test_invariants(source, output)
    compatibility = {
        "schema_version": 1,
        "changes": [{"path": name, "original_sha256": original,
                     "patched_sha256": hashlib.sha256((output / name).read_bytes()).hexdigest()}
                    for name, original in compat_manifest["baseline_files"].items()],
        "adapter_sha256": hashlib.sha256(compat_helper.read_bytes()).hexdigest(),
        "patch_sha256": compat_manifest["patch_sha256"],
        "reason": "Match nr_dns.c _GNU_SOURCE for strict C11/glibc, and execute the unchanged sanitized C unit inside a disposable local candidate VM with matching runtimes and active sanitizer canaries.",
        "assertions_changed": False,
        "sanitizers_disabled": False,
        "original_host_groups": 42,
        "c_unit_timeout_seconds": 20,
    }
    (module_dest / "firmware/test-compatibility.json").write_text(
        json.dumps(compatibility, indent=2) + "\n")
    dest = output / runtime
    shutil.copytree(ROOT / "router/overlay", dest, dirs_exist_ok=True)
    binary_dest = dest / "usr/ikuai/bin/nativelink"
    binary_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(binary, binary_dest)
    mapping = {
        "schema_version": 1,
        "version": "0.2.0-dev",
        "binary": "materials/firmware/port-3726/files/usr/ikuai/bin/nativelink",
        "binary_sha256": hashlib.sha256(data).hexdigest(),
        "source_directory": "materials/nativelink-source/router",
        "recipe": "materials/nativelink-source/tools/build_router.sh",
        "source_files": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted((ROOT / "router").rglob("*"))
                         if p.is_file() and (p.suffix == ".go" or p.name == "go.mod")},
        "build_flags": ["CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "-trimpath", "-buildvcs=false", "-gcflags=all=-l", "-ldflags=-s -w -X main.version=0.2.0-dev"],
        "purpose": "Static control service; mobile forwarding uses the pinned sing-box core. No private signing material is included.",
    }
    (module_dest / "router-binary.json").write_text(json.dumps(mapping, indent=2) + "\n")
    for path in [binary_dest, dest / "usr/ikuai/function/nativelink", dest / "usr/ikuai/script/nativelink_service.sh"]:
        path.chmod(0o755)
    init = dest / "usr/ikuai/script/init_plugins.sh"
    init.write_text(init_text.replace(anchor, anchor + "    /usr/ikuai/script/nativelink_service.sh start || true\n", 1))
    subprocess.run(["bash", "-n", str(init)], check=True)
    print(f"Staged independent firmware source: {output}")
    print("Next: review changes, refresh material manifests, build with fresh keys, and run the original firmware gates.")
    print("This command did not create or validate a firmware BIN/IMG and did not install anything.")


if __name__ == "__main__":
    main()
