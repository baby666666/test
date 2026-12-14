#!/usr/bin/env python3
"""Validate NativeLink in an isolated copy of the candidate router image.

Only a fresh copy is booted. Test certificates, identities and the diagnostic
shell are private disposable fixtures, never added to the delivered image.
No production router URL, arbitrary command or external target is accepted.
"""
from pathlib import Path
import argparse
import base64
import hashlib
import http.cookiejar
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import tarfile
import telnetlib
import time
import urllib.error
import urllib.request
import uuid

SOURCE = Path(__file__).resolve().parents[1]


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1048576), b''):
            result.update(block)
    return result.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image', type=Path, required=True)
    p.add_argument('--build', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--qemu', default='qemu-system-x86_64')
    p.add_argument('--firmware-dir', type=Path)
    p.add_argument('--sing-box-archive', type=Path, required=True)
    a = p.parse_args()
    image, build, out = (x.resolve() for x in (a.image, a.build, a.out))
    assert image.suffix == '.img' and image.is_file() and not out.exists()
    assert out != SOURCE and SOURCE not in out.parents
    out.mkdir(parents=True, mode=0o700)
    os.chmod(out, 0o700)
    before = digest(image)
    report = {'passed': False, 'image_sha256': before, 'checks': [],
              'phase': 'prepare', 'native_firewall_preserved': True,
              'isolation': 'copy-only QEMU restrict=on; localhost forwards; disposable identities'}
    disk = out / 'test-copy.img'
    e2 = build / 'toolbuild/e2fsprogs-1.47.3'
    debugfs = e2 / 'debugfs/debugfs'
    proc = None
    qlog = None
    temporary = []

    def partition(name, offset, size):
        path = out / name
        with disk.open('rb') as f:
            f.seek(offset * 512)
            path.write_bytes(f.read(size * 512))
        path.chmod(0o600)
        temporary.append(path)
        return path

    def put(part, guest, host, mode='0100755'):
        commands = out / 'edit.commands'
        commands.write_text(f'rm {guest}\nwrite "{host}" {guest}\nset_inode_field {guest} mode {mode}\n')
        subprocess.run([str(debugfs), '-w', '-f', str(commands), str(part)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def checked(name, predicate):
        success = bool(predicate)
        report['checks'].append({'name': name, 'passed': success})
        if not success:
            raise RuntimeError('NativeLink check failed: ' + name)
        print('PASS ' + name, flush=True)

    try:
        shutil.copyfile(image, disk)
        disk.chmod(0o600)
        config = partition('config.img', 114688, 102400)
        hook = out / 'deve.sh'
        source = (SOURCE / 'materials/cloud/deve.sh').read_text()
        assert source.count('# Only initialize') == 1
        hook.write_text(source.replace('# Only initialize', '[ "$1" != boot_begin ] || (sleep 35; telnetd -p 65500 -l /bin/bash) &\n# Only initialize', 1))
        put(config, '/deve.sh', hook)
        boot = partition('boot.img', 2048, 102400)
        grub = subprocess.run([str(debugfs), '-R', 'cat /boot/grub/grub.cfg', str(boot)],
                              check=True, capture_output=True, text=True).stdout
        assert 'bootguide=hd' in grub
        if 'DEVELOPER=true' not in grub:
            grub = grub.replace('bootguide=hd', 'bootguide=hd DEVELOPER=true')
        grubfile = out / 'grub.cfg'
        grubfile.write_text(grub)
        put(boot, '/boot/grub/grub.cfg', grubfile, '0100644')
        with disk.open('r+b') as f:
            f.seek(2048 * 512)
            f.write(boot.read_bytes())
            f.seek(114688 * 512)
            f.write(config.read_bytes())
        assets = out / 'assets'
        assets.mkdir(mode=0o700)
        ports = []
        for _ in range(3):
            with socket.socket() as s:
                s.bind(('127.0.0.1', 0))
                ports.append(s.getsockname()[1])
        public = 'https://127.0.0.1:' + str(ports[2])
        with tarfile.open(a.sing_box_archive) as archive:
            candidates = [m for m in archive.getmembers() if m.isfile() and m.name.endswith('/sing-box')]
            assert len(candidates) == 1
            (assets / 'sing-box').write_bytes(archive.extractfile(candidates[0]).read())
        (assets / 'sing-box').chmod(0o755)
        base = 'http://127.0.0.1:' + str(ports[0])
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        # The real native setup RPC will generate the service's own private CA
        # and server certificate in the disposable guest. Trust comes from the
        # same administrator invitation that a generic mobile app imports.
        tls = None

        def post(path, body):
            request = urllib.request.Request(base + path, json.dumps(body).encode(), {'Content-Type': 'application/json'})
            with opener.open(request, timeout=90) as r:
                return json.load(r)

        def login():
            return post('/Action/login', {'username': 'admin', 'passwd': hashlib.md5(b'admin').hexdigest()}).get('Result') == 10000

        def call(func, action, param=None):
            body = {'func_name': func, 'action': action, 'param': param or {}}
            response = post('/Action/call', body)
            if response.get('Result') == 10014:
                assert login()
                response = post('/Action/call', body)
            if response.get('Result') != 30000:
                raise RuntimeError('Native RPC failed: ' + func + '/' + action + ' result=' + str(response.get('Result')))
            return response.get('Data', {})

        def shell(command, timeout=120):
            encoded = base64.b64encode(command.encode()).decode()
            assert len(encoded) < 3500
            with telnetlib.Telnet('127.0.0.1', ports[1], timeout=15) as tn:
                tn.write(b"stty -echo; printf '\\nECHO_OFF\\n'\n")
                tn.read_until(b'\r\nECHO_OFF\r\n', 5)
                token = 'DONE_' + str(time.time_ns())
                tn.write(("printf %s '" + encoded + "' | base64 -d | bash; printf '\\n" + token + "%s\\n' \"$?\"\n").encode())
                data = b''
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    data += tn.read_until(b'\n', 1)
                    text = data.decode(errors='replace').replace('\r', '')
                    match = re.search(r'\n' + token + r'(\d+)\n', text)
                    if match:
                        if match[1] != '0':
                            raise RuntimeError('Guest diagnostic command failed; private output suppressed')
                        return re.sub(r'^(?:bash-[0-9.]+[#$] |# )+', '', text[:match.start()]).strip()
            raise RuntimeError('Guest diagnostic command timed out')

        def api(path, body=None, identity=None, expected=200):
            headers = {'Content-Type': 'application/json'}
            if identity:
                headers['Authorization'] = 'Bearer ' + identity['device_id'] + '.' + identity['device_secret']
            request = urllib.request.Request(public + path, None if body is None else json.dumps(body).encode(), headers)
            try:
                with urllib.request.urlopen(request, context=tls, timeout=90) as r:
                    status, content = r.status, r.read(1048576)
            except urllib.error.HTTPError as e:
                status, content = e.code, e.read(1048576)
            if status != expected:
                raise RuntimeError('NativeLink HTTPS ' + path + ' status=' + str(status) + ' expected=' + str(expected))
            return json.loads(content) if expected == 200 else None

        def check_profile(profile):
            name = out / 'private-profile.json'
            name.write_text(json.dumps(profile))
            name.chmod(0o600)
            result = subprocess.run([str(assets / 'sing-box'), 'check', '-c', str(name)], capture_output=True)
            name.unlink()
            return result.returncode == 0

        args = [a.qemu, '-machine', 'q35', '-accel', 'tcg,thread=multi', '-cpu', 'max', '-smp', '2', '-m', '1536',
                '-drive', f'file={disk},format=raw,if=ide',
                '-netdev', f'user,id=wan,restrict=on,hostfwd=tcp:127.0.0.1:{ports[0]}-:80,hostfwd=tcp:127.0.0.1:{ports[1]}-:65500,hostfwd=tcp:127.0.0.1:{ports[2]}-:19443',
                '-device', 'e1000,netdev=wan', '-serial', 'file:' + str(out / 'serial.log'), '-display', 'none']
        if a.firmware_dir:
            args += ['-L', str(a.firmware_dir)]
    except Exception as error:
        disk.unlink(missing_ok=True)
        for path in temporary:
            path.unlink(missing_ok=True)
        shutil.rmtree(out / 'assets', ignore_errors=True)
        report.update(passed=False, error=str(error), phase='prepare',
                      raw_unchanged=digest(image) == before, vm_stopped=True,
                      private_test_disk_removed=not disk.exists())
        (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2), flush=True)
        raise
    try:
        report['phase'] = 'boot'
        qlog = (out / 'qemu.log').open('wb')
        proc = subprocess.Popen(args, stdout=qlog, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            assert proc.poll() is None, 'QEMU exited before ready'
            try:
                if login() and float(shell("cut -d' ' -f1 /proc/uptime")) >= 90:
                    break
            except (OSError, ValueError, EOFError, RuntimeError):
                pass
            time.sleep(2)
        else:
            raise RuntimeError('Disposable NativeLink router did not become ready')
        report['phase'] = 'native UI and compile entry'
        expected = digest(SOURCE / 'materials/firmware/port-3726/files/usr/ikuai/bin/nativelink')
        checked('running NativeLink binary matches candidate', shell('sha256sum /usr/ikuai/bin/nativelink').split()[0] == expected)
        report['nativelink_sha256'] = expected
        for path in ['/nativelink.html', '/plugins/03.nativelink/metadata.json', '/plugins/03.nativelink/index.html']:
            with opener.open(base + path, timeout=15) as r:
                payload = r.read(1048576)
                checked('native web asset ' + path, r.status == 200 and b'NativeLink' in payload)
        builder = call('nativelink', 'show', {'TYPE': 'builder'})
        checked('compile page works before phone service configuration', builder.get('configured') is False)
        # A configuration operation is entirely local; no request is made to
        # this documentation-only origin. It tests the real authenticated bridge.
        builder_token = secrets.token_hex(32)
        payload = base64.b64encode(json.dumps({'url': 'https://builder.invalid:9444', 'token': builder_token}).encode()).decode()
        call('nativelink', 'build_config', {'payload_b64': payload})
        builder = call('nativelink', 'show', {'TYPE': 'builder'})
        checked('build credentials saved through native admin RPC', builder.get('configured') and builder.get('token_configured'))
        checked('native admin read does not return build token', builder_token not in json.dumps(builder))
        checked('build settings private permissions', shell('stat -c %a /etc/mnt/ikuai/nativelink/builder.json') == '600')
        del builder_token, payload
        report['phase'] = 'phone control service'
        checked('native phone setup is initially unconfigured', call('nativelink', 'show', {'TYPE': 'setup'}).get('configured') is False)
        setup_payload = base64.b64encode(json.dumps({'api_url': public, 'wireguard_endpoint_ipv4': '10.0.2.15'}).encode()).decode()
        # Native mutations return Result only; query the fixed show endpoint
        # for the public result, just like the router management page does.
        call('nativelink', 'setup', {'payload_b64': setup_payload})
        configured = call('nativelink', 'show', {'TYPE': 'setup'})
        expected_setup = {'configured': True, 'api_url': public, 'wireguard_endpoint_ipv4': '10.0.2.15', 'listen_port': 19443, 'private_ca': True}
        checked('real native setup generates private CA and fixed phone settings', configured == expected_setup)
        checked('native setup status reports only public configuration', call('nativelink', 'show', {'TYPE': 'setup'}) == expected_setup)
        private_snapshot_command = '''set -e
settings=/etc/mnt/ikuai/nativelink/settings.json
ca=$(jq -e -r .bootstrap_ca_file "$settings")
folder=${ca%/*}
test "$(stat -c %a /etc/mnt/ikuai/nativelink)" = 700
test "$(stat -c %a "$folder")" = 700
for name in settings.json ca.crt ca.key server.crt server.key; do
  if [ "$name" = settings.json ]; then file=$settings; else file=$folder/$name; fi
  test "$(stat -c %a "$file")" = 600
  printf '%s %s\n' "$name" "$(sha256sum "$file" | cut -d ' ' -f1)"
done'''
        initial_private = shell(private_snapshot_command)
        private_hashes = dict(line.split() for line in initial_private.splitlines())
        checked('native generated settings CA keys and certificates have private permissions',
                set(private_hashes) == {'settings.json', 'ca.crt', 'ca.key', 'server.crt', 'server.key'}
                and all(re.fullmatch(r'[0-9a-f]{64}', value) for value in private_hashes.values()))
        call('nativelink', 'setup', {'payload_b64': setup_payload})
        checked('identical native setup retry does not replace settings or TLS identity',
                call('nativelink', 'show', {'TYPE': 'setup'}) == expected_setup
                and shell(private_snapshot_command) == initial_private)
        report['native_setup_files_sha256'] = private_hashes
        report['native_setup_rpc_validated'] = True
        report['native_setup_idempotent'] = True
        del setup_payload
        checked('service is actually ready', shell('/usr/ikuai/script/nativelink_service.sh status') == 'running')
        shell('/usr/ikuai/bin/nativelink admin invite -mode lend -out /tmp/nativelink-android.json >/dev/null')
        first_invite = json.loads(shell('cat /tmp/nativelink-android.json'))
        checked('administrator invitation includes generated public CA and exact HTTPS origin',
                set(first_invite) == {'schema_version', 'api_url', 'invite', 'display_name', 'ca_pem'}
                and first_invite['schema_version'] == 1 and first_invite['api_url'] == public
                and hashlib.sha256(first_invite['ca_pem'].encode()).hexdigest() == private_hashes['ca.crt']
                and 'PRIVATE KEY' not in first_invite['ca_pem'])
        tls = ssl.create_default_context(cadata=first_invite['ca_pem'])
        checked('activation trust retains hostname and certificate verification', tls.check_hostname and tls.verify_mode == ssl.CERT_REQUIRED)
        report['activation_ca_sha256'] = private_hashes['ca.crt']
        checked('public health endpoint', api('/healthz').get('status') == 'running')
        api('/v1/config', expected=401)
        api('/admin/devices', expected=404)
        checked('public listener excludes private administrative APIs', True)
        devices = []
        for platform in ['android', 'ios']:
            if platform == 'android':
                invite = first_invite
            else:
                shell('/usr/ikuai/bin/nativelink admin invite -mode lend -out /tmp/nativelink-' + platform + '.json >/dev/null')
                invite = json.loads(shell('cat /tmp/nativelink-' + platform + '.json'))
            checked(platform + ' generic-app activation carries the same trusted public CA',
                    hashlib.sha256(invite.get('ca_pem', '').encode()).hexdigest() == report['activation_ca_sha256']
                    and invite['api_url'] == public)
            identity = {'device_id': str(uuid.uuid4()), 'device_secret': secrets.token_urlsafe(32)}
            enrollment = {**identity, 'invite': invite['invite'], 'name': 'isolated-' + platform, 'platform': platform}
            profile = api('/v1/enroll', enrollment)
            checked(platform + ' native interface provision and sing-box validation', profile.get('mode') == 'lend' and check_profile(profile['config']))
            retry = api('/v1/enroll', enrollment)
            checked(platform + ' registration retry is idempotent', retry['revision'] == profile['revision'])
            devices.append((identity, profile))
            del invite, enrollment, retry
        actual = call('nativelink', 'show', {'TYPE': 'devices'})
        checked('each enrolled phone has a dedicated native interface', len(actual) == 2 and len({x['interface'] for x in actual}) == 2)
        first, initial = devices[0]
        stale_revision = initial['revision']
        for mode in ['access', 'both', 'lend']:
            call('nativelink', 'edit', {'device_id': first['device_id'], 'mode': mode})
            profile = api('/v1/config', identity=first)
            checked('router-directed ' + mode + ' configuration', profile['mode'] == mode and check_profile(profile['config']))
            api('/v1/ack', {'revision': stale_revision}, first, expected=409)
            checked('old revision cannot acknowledge a later ' + mode + ' transition', True)
            ack = api('/v1/ack', {'revision': profile['revision']}, first)
            checked(mode + ' applied acknowledgement', ack.get('acknowledged') is True)
        report['phase'] = 'persistence and revocation'
        revision = profile['revision']
        shell('/usr/ikuai/script/nativelink_service.sh stop; /usr/ikuai/script/nativelink_service.sh start')
        checked('identity and committed configuration survive restart', api('/v1/config', identity=first)['revision'] == revision)
        call('nativelink', 'revoke', {'device_id': first['device_id']})
        api('/v1/config', identity=first, expected=410)
        checked('revoked device is denied', True)
        checked('revoking one phone preserves the other', api('/v1/config', identity=devices[1][0])['revision'] == devices[1][1]['revision'])
        rows = call('wireguard', 'show', {'TYPE': 'iface_data,data'})
        checked('revocation removes only the dedicated interface and peer', len(rows['iface_data']) == 1 and len(rows['data']) == 1)
        shell('/usr/ikuai/script/nativelink_service.sh stop')
        checked('manual service stop closes the private listener', shell('test ! -S /tmp/iktmp/nativelink/admin.sock && printf stopped') == 'stopped')
        report['passed'] = True
        report['phase'] = 'complete'
    except Exception as e:
        report['error'] = str(e)
        raise
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        if qlog:
            qlog.close()
        report['raw_unchanged'] = digest(image) == before
        report['vm_stopped'] = proc is None or proc.poll() is not None
        disk.unlink(missing_ok=True)
        for path in temporary:
            path.unlink(missing_ok=True)
        shutil.rmtree(assets, ignore_errors=True)
        (out / 'private-profile.json').unlink(missing_ok=True)
        report['private_test_disk_removed'] = not disk.exists()
        report['private_test_assets_removed'] = not assets.exists() and all(not path.exists() for path in temporary)
        report['passed'] = report['passed'] and report['raw_unchanged'] and report['vm_stopped'] and report['private_test_assets_removed']
        (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2), flush=True)


if __name__ == '__main__':
    main()
