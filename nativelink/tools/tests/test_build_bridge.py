#!/usr/bin/env python3
"""Isolated native-dispatch fixtures, not a running router or build worker.

The fixture runs the unchanged native func_api.sh dispatch logic against a
copied NativeLink bridge and a bounded, local stub for the Go CLI. It verifies
the argument/JSON boundary and that unavailable phone settings cannot disable
the independent build controls. No real credentials or network are used.
"""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
UUID = "9313706e-d154-408b-8cdd-a9d5ad032ad7"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-source", type=Path, required=True)
    args = parser.parse_args()
    dispatcher = args.native_source / "materials/firmware/port-3726/files/usr/ikuai/function/func_api.sh"
    original = ROOT / "router/overlay/usr/ikuai/function/nativelink"
    tests = []

    def check(name, value):
        if not value:
            raise AssertionError(name)
        tests.append(name)

    with tempfile.TemporaryDirectory(prefix="nativelink-bridge-") as tmp:
        tmp = Path(tmp)
        functions = tmp / "functions"
        functions.mkdir()
        capture = tmp / "capture.json"
        binary = tmp / "nativelink-stub"
        binary.write_text("#!/usr/bin/env python3\n" + "\n".join([
            "import json, pathlib, sys",
            "actual = sys.argv[1:]",
            "args = [actual[0]] + actual[3:] if actual[:2] == ['build','-target'] else actual",
            "body = json.loads(sys.stdin.read()) if args in [['build','configure'],['build','start'],['setup','configure']] else None",
            f"pathlib.Path({str(capture)!r}).write_text(json.dumps({{'argv':actual,'stdin':body}}))",
            "if args == ['build','config']:",
            " print(json.dumps({'configured':False,'url':'','token_configured':False,'ca_configured':False,'recipe_id':'fixture'}))",
            "elif args == ['setup','show']:",
            " print(json.dumps({'configured':False,'api_url':'','wireguard_endpoint_ipv4':''}))",
            "elif args == ['build','jobs']:",
            " print(json.dumps({'jobs':[]}))",
            "elif args[:2] == ['build','status']:",
            " print(json.dumps({'job':{'id':args[2]}}))",
            "elif args[:2] == ['build','log']:",
            " print(json.dumps({'job_id':args[2],'offset':int(args[3]),'next_offset':int(args[3]),'text':'','eof':True,'truncated':False}))",
            "elif args[:2] == ['build','download']:",
            " print(json.dumps({'url':'https://build.invalid/downloads/'+'a'*43,'expires_at':4102444800}))",
            "else: print(json.dumps({'ok':True}))",
        ]) + "\n")
        binary.chmod(0o755)
        service = tmp / "service-stub"
        service_marker = tmp / "service-invocation"
        service.write_text("#!/bin/bash\n[ \"$#\" = 1 ] && [ \"$1\" = start ] || exit 1\nprintf '%s' start > " + str(service_marker) + "\n")
        service.chmod(0o755)
        # Test copying only: all filesystem constants stay inside this fixture.
        # The shipped bridge and frozen native dispatcher are never changed.
        settings = tmp / "malformed-settings.json"
        settings.write_text("{ not valid json")
        bridge = original.read_text().replace("NL_BIN=/usr/ikuai/bin/nativelink", "NL_BIN=" + str(binary))
        bridge = bridge.replace("NL_SERVICE=/usr/ikuai/script/nativelink_service.sh", "NL_SERVICE=" + str(service))
        bridge = bridge.replace("/etc/mnt/ikuai/nativelink/settings.json", str(settings))
        (functions / "nativelink").write_text(bridge)
        (functions / "nativelink").chmod(0o755)
        copied_dispatcher = tmp / "func_api.sh"
        copied_dispatcher.write_text(dispatcher.read_text()
            .replace("IK_DIR_FUNCAPI=/usr/ikuai/function", "IK_DIR_FUNCAPI=" + str(functions))
            .replace("/tmp/iktmp/vrrp", str(tmp / "no-vrrp")))
        copied_dispatcher.chmod(0o755)

        def run(*argv, native=False):
            capture.unlink(missing_ok=True)
            cmd = [str(copied_dispatcher), "nativelink"] if native else [str(functions / "nativelink")]
            result = subprocess.run(cmd + list(argv), text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            invocation = json.loads(capture.read_text()) if capture.exists() else None
            return result, invocation

        result, call = run("show", "TYPE=builder", native=True)
        value = json.loads(result.stdout)
        check("native_show_has_single_Data_wrapper", result.returncode == 0 and value["Result"] == 30000 and value["Data"]["configured"] is False and "Data" not in value["Data"])
        check("builder_ignores_malformed_phone_settings", call["argv"] == ["build", "config"])

        result, call = run("show", "TYPE=setup", native=True)
        check("setup_show_uses_fixed_CLI", json.loads(result.stdout)["Result"] == 30000 and call["argv"] == ["setup", "show"])
        initial = {"api_url":"https://router.invalid:19443","wireguard_endpoint_ipv4":"192.0.2.1"}
        initial_payload = base64.b64encode(json.dumps(initial).encode()).decode()
        result, call = run("setup", "payload_b64=" + initial_payload, native=True)
        check("setup_JSON_stdin_and_fixed_service_start", json.loads(result.stdout)["Result"] == 30000 and call["argv"] == ["setup", "configure"] and call["stdin"] == initial and service_marker.read_text() == "start")

        request = {"url": "https://build.invalid:9444", "token": "0" * 64, "ca_pem": "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"}
        payload = base64.b64encode(json.dumps(request).encode()).decode()
        result, call = run("build_config", "payload_b64=" + payload, native=True)
        value = json.loads(result.stdout)
        check("native_mutation_returns_Result_without_Data", value["Result"] == 30000 and "Data" not in value)
        check("configure_JSON_and_PEM_roundtrip", call["stdin"] == request)
        check("Go_child_receives_secrets_on_stdin_only", call["argv"] == ["build", "configure"])

        request = {"request_id": UUID, "kind": "router", "label": "V1_1-NativeLink-fixture"}
        payload = base64.b64encode(json.dumps(request).encode()).decode()
        result, call = run("build_start", "payload_b64=" + payload, native=True)
        check("native_start_JSON_roundtrip", json.loads(result.stdout)["Result"] == 30000 and call["stdin"] == request)

        for kind, extra, expected in [
            ("build_jobs", [], ["build", "jobs"]),
            ("build_status", ["job_id=" + UUID], ["build", "status", UUID]),
            ("build_log", ["job_id=" + UUID, "offset=65536"], ["build", "log", UUID, "65536"]),
            ("build_download", ["job_id=" + UUID, "artifact=firmware.bin"], ["build", "download", UUID, "firmware.bin"]),
        ]:
            result, call = run("show", "TYPE=" + kind, *extra, native=True)
            check("native_" + kind + "_dispatch", json.loads(result.stdout)["Result"] == 30000 and call["argv"] == expected)

        for target in ["android", "ios"]:
            result, call = run("show", "TYPE=builder", "target=" + target, native=True)
            check(target + "_has_fixed_target_config", json.loads(result.stdout)["Result"] == 30000 and call["argv"] == ["build", "-target", target, "config"])
            request = {"request_id": UUID, "kind": target, "label": "mobile-test", "activation": "router", "mode": "lend"}
            encoded = base64.b64encode(json.dumps(request).encode()).decode()
            result, call = run("build_start", "target=" + target, "payload_b64=" + encoded, native=True)
            check(target + "_activation_stays_in_JSON_stdin", json.loads(result.stdout)["Result"] == 30000 and call["argv"] == ["build", "-target", target, "start"] and call["stdin"] == request)

        forbidden = [
            ("unknown_action", ["arbitrary", "payload_b64=" + payload]),
            ("unknown_parameter", ["show", "TYPE=builder", "shell=id"]),
            ("duplicate_parameter", ["show", "TYPE=builder", "TYPE=build_jobs"]),
            ("extra_parameter", ["show", "TYPE=builder", "job_id=" + UUID]),
            ("invalid_job_UUID", ["show", "TYPE=build_status", "job_id=../state"]),
            ("non_v4_job_UUID", ["show", "TYPE=build_status", "job_id=" + UUID.replace("-408b-", "-108b-")]),
            ("invalid_UUID_variant", ["show", "TYPE=build_status", "job_id=" + UUID.replace("-8cdd-", "-4cdd-")]),
            ("negative_log_offset", ["show", "TYPE=build_log", "job_id=" + UUID, "offset=-1"]),
            ("leading_zero_log_offset", ["show", "TYPE=build_log", "job_id=" + UUID, "offset=01"]),
            ("artifact_path", ["show", "TYPE=build_download", "job_id=" + UUID, "artifact=../server.key"]),
            ("artifact_shell_text", ["show", "TYPE=build_download", "job_id=" + UUID, "artifact=firmware.bin;id"]),
            ("invalid_base64", ["build_config", "payload_b64=$(id)"]),
            ("base64_padding", ["build_config", "payload_b64=e30==="]),
            ("base64_whitespace", ["build_config", "payload_b64=e3 0="]),
            ("oversized_payload", ["build_config", "payload_b64=" + "A" * 65540]),
            ("missing_payload", ["build_start"]),
            ("unused_payload", ["show", "TYPE=builder", "payload_b64=" + payload]),
            ("arbitrary_build_target", ["show", "TYPE=builder", "target=shell"]),
            ("duplicate_build_target", ["show", "TYPE=builder", "target=android", "target=ios"]),
            ("target_on_phone_action", ["show", "TYPE=devices", "target=android"]),
            ("target_on_setup", ["setup", "target=android", "payload_b64=" + initial_payload]),
            ("arbitrary_setup_command", ["setup", "command=restart", "payload_b64=" + initial_payload]),
            ("invalid_setup_payload", ["setup", "payload_b64=$(id)"]),
        ]
        for name, arguments in forbidden:
            result, call = run(*arguments)
            check("reject_" + name, result.returncode != 0 and call is None)

        result, call = run("show", "TYPE=devices")
        check("malformed_phone_settings_fail_closed_for_devices", result.returncode != 0 and call is None)
    print(json.dumps({"passed": True, "scope": "isolated original native-dispatch/CLI-boundary fixtures", "tests": tests, "count": len(tests)}, indent=2))


if __name__ == "__main__":
    main()
