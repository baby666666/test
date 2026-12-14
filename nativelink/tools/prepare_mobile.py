#!/usr/bin/env python3
"""Fetch exact upstream mobile sources and apply the reviewed NativeLink patches.

This prepares source only. It neither signs applications nor installs anything.
Run from any directory with Python 3 and Git. Existing directories are refused.
"""
import argparse
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]


def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True)


def prepare(name, item, destination):
    target = destination / name
    if target.exists():
        raise SystemExit(f"Refusing existing directory: {target}")
    target.mkdir()
    run("git", "init", "--quiet", cwd=target)
    run("git", "remote", "add", "origin", item["repository"], cwd=target)
    run("git", "fetch", "--depth", "1", "origin", item["commit"], cwd=target)
    run("git", "checkout", "--detach", item["commit"], cwd=target)
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()
    if actual != item["commit"]:
        raise SystemExit("Pinned commit verification failed")
    if "patch" in item:
        patch = ROOT / item["patch"]
        run("git", "apply", "--check", str(patch), cwd=target)
        run("git", "apply", str(patch), cwd=target)
        run("git", "diff", "--check", cwd=target)
    print(f"Prepared {name}: {target}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", required=True, type=pathlib.Path)
    parser.add_argument("--platform", choices=["android", "ios", "both"], default="both")
    parser.add_argument("--skip-core", action="store_true", help="core source already available separately")
    args = parser.parse_args()
    lock = json.loads((ROOT / "upstream.lock.json").read_text())
    destination = args.workdir.expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    names = ["android", "ios"] if args.platform == "both" else [args.platform]
    if not args.skip_core:
        names.insert(0, "core")
    for name in names:
        prepare(name, lock[name], destination)
    print("Source prepared. Follow mobile/android-build.md and mobile/ios-build.md for toolchain, branding and signing.")


if __name__ == "__main__":
    main()
