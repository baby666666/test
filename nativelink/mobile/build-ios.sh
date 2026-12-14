#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 3 ]]; then
    printf '%s\n' 'Usage: build-ios.sh CORE_CHECKOUT PATCHED_APPLE_CHECKOUT OUTPUT_DIRECTORY' >&2
    exit 2
fi
[[ "$(uname -s)" == Darwin ]] || { printf '%s\n' 'iOS requires macOS and Xcode.' >&2; exit 1; }
: "${NATIVELINK_TEAM_ID:?Set your own Apple Developer Team ID}"
: "${NATIVELINK_BUNDLE_ID:?Set your own registered bundle ID}"
[[ "$NATIVELINK_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]] || { printf '%s\n' 'Invalid Team ID.' >&2; exit 1; }
[[ "$NATIVELINK_BUNDLE_ID" =~ ^[A-Za-z][A-Za-z0-9-]*(\.[A-Za-z][A-Za-z0-9-]*){2,}$ ]] || { printf '%s\n' 'Invalid bundle ID.' >&2; exit 1; }
[[ "$NATIVELINK_BUNDLE_ID" != *example* && "$NATIVELINK_BUNDLE_ID" != io.nekohasekai.* ]] || {
    printf '%s\n' 'Use your registered NativeLink bundle ID.' >&2; exit 1;
}

nr_core="$(cd "$1" && pwd -P)"
nr_apple="$(cd "$2" && pwd -P)"
mkdir -p "$3"
nr_output="$(cd "$3" && pwd -P)"
[[ "$(git -C "$nr_core" rev-parse HEAD)" == 36c518d82febfc36a2ce65ab5557ab14948e9afa ]] || {
    printf '%s\n' 'Core checkout must be the pinned sing-box v1.14.7 commit.' >&2; exit 1;
}
[[ "$(git -C "$nr_apple" rev-parse HEAD)" == 47bb90d8fd129e6872772fc70e9f401ef62f41b4 ]] || {
    printf '%s\n' 'Apple checkout must be the pinned 1.14.7 submodule commit.' >&2; exit 1;
}
[[ -f "$nr_apple/Library/NativeLink/NativeLinkProtocol.swift" ]] || {
    printf '%s\n' 'Apply ios.patch to the Apple checkout first.' >&2; exit 1;
}
command -v xcodebuild >/dev/null
command -v python3 >/dev/null
export GOTOOLCHAIN=local
case "$(go version)" in
    'go version go1.26.11 darwin/'*) ;;
    *) printf '%s\n' 'Use Go 1.26.11, matching the upstream mobile build.' >&2; exit 1 ;;
esac
xcodebuild -version

# Upstream applies an iOS ARM64 CPU-feature fix to Go. Patch an isolated copy,
# never the developer's system Go installation.
if [[ ! -d "$nr_output/go-for-ios" ]]; then
    ditto "$(go env GOROOT)" "$nr_output/go-for-ios"
fi
export GOROOT="$nr_output/go-for-ios"
export PATH="$GOROOT/bin:$PATH"
export DISABLE_SWIFTLINT=1
(
    cd "$nr_core"
    bash .github/patch_go_for_ios.sh
    make lib_install
    export PATH="$PATH:$(go env GOPATH)/bin"
    go run ./cmd/internal/build_libbox -target apple -platform ios/arm64
)
python3 - "$nr_core/Libbox.xcframework" "$nr_apple/Libbox.xcframework" <<'PY'
from pathlib import Path
import shutil, sys
source, destination = map(Path, sys.argv[1:])
if not (source / 'Info.plist').is_file():
    raise SystemExit('The core did not produce Libbox.xcframework')
if destination.exists():
    shutil.rmtree(destination)
shutil.copytree(source, destination)
PY
git -C "$nr_apple" submodule update --init --recursive

nr_embedded_bootstrap=0
cleanup_bootstrap() {
    if [[ "$nr_embedded_bootstrap" == 1 ]]; then
        rm -f "$nr_apple/SFI/router-bootstrap.json"
    fi
}
trap cleanup_bootstrap EXIT
if [[ -n "${NATIVELINK_BOOTSTRAP:-}" ]]; then
    [[ ! -e "$nr_apple/SFI/router-bootstrap.json" ]] || {
        printf '%s\n' 'An existing embedded bootstrap would be overwritten; move it aside first.' >&2; exit 1;
    }
    python3 - "$NATIVELINK_BOOTSTRAP" "$nr_apple/SFI/router-bootstrap.json" <<'PY'
from pathlib import Path
from urllib.parse import urlsplit
import json, re, sys
source, target = map(Path, sys.argv[1:])
data = source.read_bytes()
if len(data) > 16384:
    raise SystemExit('Bootstrap is too large')
value = json.loads(data)
url = urlsplit(value.get('api_url', ''))
if (value.get('schema_version') != 1 or url.scheme != 'https' or not url.hostname
        or url.username or url.password or url.query or url.fragment or url.path not in ('', '/')
        or not re.fullmatch(r'[A-Za-z0-9_-]{43,128}', value.get('invite', ''))
        or not value.get('display_name')):
    raise SystemExit('Invalid bootstrap; expected a router-generated HTTPS activation document')
target.write_bytes(data)
target.chmod(0o600)
PY
    nr_embedded_bootstrap=1
fi

nr_method="${NATIVELINK_EXPORT_METHOD:-debugging}"
case "$nr_method" in debugging|release-testing) ;; *) printf '%s\n' 'Choose debugging or release-testing export.' >&2; exit 1 ;; esac
python3 - "$nr_output/ExportOptions.plist" "$NATIVELINK_TEAM_ID" "$nr_method" <<'PY'
from pathlib import Path
import plistlib, sys
Path(sys.argv[1]).write_bytes(plistlib.dumps({
    'method': sys.argv[3], 'destination': 'export', 'teamID': sys.argv[2],
    'signingStyle': 'automatic', 'stripSwiftSymbols': True,
}))
PY
nr_provisioning=()
if [[ "${NATIVELINK_ALLOW_PROVISIONING_UPDATES:-0}" == 1 ]]; then
    nr_provisioning=(-allowProvisioningUpdates)
fi
(
    cd "$nr_apple"
    xcodebuild archive -project sing-box.xcodeproj -scheme SFI -configuration Release \
        -destination 'generic/platform=iOS' -archivePath "$nr_output/NativeLink.xcarchive" \
        -derivedDataPath "$nr_output/DerivedData" \
        DEVELOPMENT_TEAM="$NATIVELINK_TEAM_ID" BASE_PACKAGE_IDENTIFIER="$NATIVELINK_BUNDLE_ID" \
        APP_GROUP_IDENTIFIER="group.$NATIVELINK_BUNDLE_ID" CODE_SIGN_STYLE=Automatic \
        "${nr_provisioning[@]}"
    xcodebuild -exportArchive -archivePath "$nr_output/NativeLink.xcarchive" \
        -exportOptionsPlist "$nr_output/ExportOptions.plist" -exportPath "$nr_output/export" \
        "${nr_provisioning[@]}"
)
printf '%s\n' "Export completed: $nr_output/export"
