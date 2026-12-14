#!/usr/bin/env python3
"""Execute the compiled DNS unit, unchanged, in a disposable local Linux VM.

This adapter changes the execution environment only. All production C, compile
flags, assertions, ASan, UBSan and leak detection remain in use. Four controlled
canaries independently prove clean execution and active ASan/UBSan/LSan checks.
It accepts no remote address or shell command. The fixed build recipe supplies
the local candidate image/build paths in a private context file.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import time

CONTEXT_ENV = 'NR_DNS_SANITIZER_GUEST_JSON'
CONTEXT_KEYS = {'schema_version', 'image', 'image_sha256', 'build', 'source', 'out', 'qemu', 'firmware_dir'}
CASE_NAMES = ('clean', 'leak', 'asan', 'ubsan', 'unit')
FLAGS = ['-std=c11', '-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-Wall', '-Wextra']
ASAN = 'detect_leaks=1:halt_on_error=1:color=never'
LSAN = 'exitcode=23'
UBSAN = 'halt_on_error=1:print_stacktrace=1:color=never'
CANARIES = {
    'clean': '#include <stdlib.h>\nint main(void){volatile char *p=malloc(37);if(!p)return 2;p[0]=1;free((void*)p);return 0;}\n',
    'leak': '#include <stdlib.h>\nstatic void *volatile ptr;\n__attribute__((noinline)) static void owned_leak(void){ptr=malloc(37);if(!ptr)exit(2);((volatile char*)ptr)[0]=1;ptr=0;}\nint main(void){owned_leak();return 0;}\n',
    'asan': '#include <stdlib.h>\n__attribute__((noinline)) static void touch(volatile char *p){p[0]=1;}\nint main(void){char *p=malloc(8);if(!p)return 2;free(p);touch(p);return 0;}\n',
    'ubsan': '#include <limits.h>\nstatic volatile int maximum=INT_MAX;\nint main(void){volatile int n=maximum+1;return n==0;}\n',
}


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1048576), b''):
            h.update(block)
    return h.hexdigest()


def _context() -> dict:
    raw = os.environ.get(CONTEXT_ENV)
    if not raw:
        raise RuntimeError('No explicit local sanitizer guest context was supplied')
    path = Path(raw)
    if not path.is_absolute() or path.is_symlink() or not path.is_file() or path.stat().st_size > 16384:
        raise RuntimeError('Invalid local sanitizer guest context file')
    value = json.loads(path.read_text())
    if not isinstance(value, dict) or set(value) != CONTEXT_KEYS or value['schema_version'] != 1:
        raise RuntimeError('Unsupported sanitizer guest context')
    if not re.fullmatch(r'[a-f0-9]{64}', value['image_sha256']):
        raise RuntimeError('Candidate image digest is required')
    for key in CONTEXT_KEYS - {'schema_version', 'image_sha256'}:
        if not isinstance(value[key], str) or not Path(value[key]).is_absolute() or any(c in value[key] for c in '\r\n\0,'):
            raise RuntimeError('Sanitizer guest paths must be absolute local paths')
        value[key] = Path(value[key]).resolve()
    if value['image'].suffix != '.img' or not value['image'].is_file() or digest(value['image']) != value['image_sha256']:
        raise RuntimeError('Sanitizer guest candidate image hash mismatch')
    if value['out'].exists() or value['source'] == value['out'] or value['source'] in value['out'].parents:
        raise RuntimeError('Sanitizer evidence must use a new directory outside source')
    return value


def _libraries(program: Path, assets: Path, records: dict) -> None:
    # program is compiled locally by the same fixture invocation, never a
    # downloaded or user-selected executable. ldd records its complete runtime.
    result = subprocess.run(['ldd', str(program)], capture_output=True, text=True, check=True, timeout=20)
    if 'not found' in result.stdout:
        raise RuntimeError('A sanitizer runtime library is unavailable')
    for line in result.stdout.splitlines():
        match = re.search(r'(?:=>\s+)?(/[^\s]+)\s+\(', line)
        if not match:
            continue
        original = Path(match[1])
        if not original.is_file():
            raise RuntimeError('Sanitizer runtime must be a regular local file')
        name = original.name
        if not re.fullmatch(r'[A-Za-z0-9_.+-]+', name):
            raise RuntimeError('Unexpected runtime library name')
        destination = assets / 'lib/x86_64-linux-gnu' / name
        source_hash = digest(original)
        if destination.exists() and digest(destination) != source_hash:
            raise RuntimeError('Conflicting sanitizer runtime library versions')
        if not destination.exists():
            shutil.copyfile(original, destination)
            destination.chmod(0o755)
        records[name] = {'source': str(original.resolve()), 'sha256': source_hash,
                         'guest_path': '/' + destination.relative_to(assets).as_posix()}


def _script(nonce: str) -> str:
    # All names, commands and arguments below are fixed by this module.
    return '''#!/bin/bash
set -eu
cd /tmp/nl-sanitizer
sha256sum -c SHA256SUMS >/tmp/nl-sanitizer-checks.log 2>&1 || { cat /tmp/nl-sanitizer-checks.log; exit 1; }
mount -t proc -o ro,nosuid,nodev,noexec proc /tmp/nl-sanitizer/proc
trap 'umount /tmp/nl-sanitizer/proc || true' EXIT
unset LD_PRELOAD LD_LIBRARY_PATH ASAN_OPTIONS LSAN_OPTIONS UBSAN_OPTIONS
export ASAN_OPTIONS=''' + ASAN + '''
export LSAN_OPTIONS=''' + LSAN + '''
export UBSAN_OPTIONS=''' + UBSAN + '''
export LANG=C LC_ALL=C
printf '\\nNL_GUEST_''' + nonce + '''_BEGIN\\n'
uname -r
for name in clean leak asan ubsan unit; do
    result=0
    # Preserve the unit's original 20-second execution limit. VM startup and
    # transport are separately bounded by the host adapter.
    /usr/sbin/chroot /tmp/nl-sanitizer /bin/timeout --signal=KILL 20 /bin/"$name" >/tmp/nl-case.stdout 2>/tmp/nl-case.stderr || result=$?
    printf '\\nNL_CASE_''' + nonce + '''_%s_RC_%s\\n' "$name" "$result"
    printf 'NL_STDOUT_''' + nonce + '''_%s_' "$name"
    base64 /tmp/nl-case.stdout | tr -d '\\n'
    printf '\\nNL_STDERR_''' + nonce + '''_%s_' "$name"
    base64 /tmp/nl-case.stderr | tr -d '\\n'
    printf '\\n'
done
printf '\\nNL_GUEST_''' + nonce + '''_DONE\\n'
'''


def execute(binary: Path, unit_source: Path, compiler: list[str], production_hashes: dict) -> tuple[subprocess.CompletedProcess, dict]:
    cfg = _context()
    out = cfg['out']
    out.mkdir(parents=True, mode=0o700)
    os.chmod(out, 0o700)
    assets = out / 'assets'
    disk = out / 'test-copy.img'
    assetdisk = out / 'readonly-assets.img'
    partitions = []
    proc = None
    qlog = None
    started = time.monotonic()
    report = {'schema_version': 1, 'passed': False, 'phase': 'prepare',
              'scope': 'Unchanged host-compiled DNS C unit executed in isolated Linux QEMU; ASan/UBSan/LSan enabled; controlled DNS I/O; no physical client reproduction',
              'execution_environment': 'isolated-local-qemu', 'image_sha256': cfg['image_sha256'],
              'production_hashes': production_hashes, 'unit_source_sha256': digest(unit_source),
              'unit_binary_sha256': digest(binary), 'compile_flags': FLAGS,
              'sanitizer_environment': {'ASAN_OPTIONS': ASAN, 'LSAN_OPTIONS': LSAN, 'UBSAN_OPTIONS': UBSAN},
              'runtime_libraries': {}, 'canary_binaries': {}, 'cases': {},
              'unit_execution_timeout_seconds': 20, 'boot_and_transport_timeout_seconds': 600,
              'host_permissions_changed': False, 'remote_target': False}
    result = None
    try:
        elf = binary.read_bytes()[:64]
        if elf[:6] != b'\x7fELF\x02\x01' or elf[18:20] != b'\x3e\x00':
            raise RuntimeError('The sanitizer guest requires a Linux x86_64 fixture executable')
        symbols = subprocess.run(['readelf', '-Ws', str(binary)], capture_output=True, text=True, check=True, timeout=20).stdout
        if '__asan_init' not in symbols or '__ubsan_handle_' not in symbols:
            raise RuntimeError('Both ASan and UBSan instrumentation are required')
        assets.mkdir(mode=0o700)
        for directory in ['bin', 'lib/x86_64-linux-gnu', 'lib64', 'proc', 'dev']:
            (assets / directory).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(binary, out / 'original-unit')
        (out / 'original-unit').chmod(0o600)
        shutil.copyfile(unit_source, out / 'original-unit.c')
        (out / 'original-unit.c').chmod(0o600)
        shutil.copyfile(binary, assets / 'bin/unit')
        (assets / 'bin/unit').chmod(0o755)
        if digest(assets / 'bin/unit') != report['unit_binary_sha256']:
            raise RuntimeError('Sanitizer executable changed while copying')
        _libraries(assets / 'bin/unit', assets, report['runtime_libraries'])
        if not {'libasan.so.8', 'libubsan.so.1', 'libc.so.6', 'ld-linux-x86-64.so.2'}.issubset(report['runtime_libraries']):
            # These are the GCC runtime ABI used by the fixed Debian/Ubuntu
            # build recipe, not a silently substituted firmware libc.
            raise RuntimeError('Required matching sanitizer/runtime libraries are missing')
        for name, source in CANARIES.items():
            path = out / (name + '.c')
            path.write_text(source)
            argv = list(compiler) + FLAGS + [str(path), '-o', str(assets / 'bin' / name)]
            compiled = subprocess.run(argv, capture_output=True, text=True, timeout=60)
            (out / (name + '-compile.log')).write_text(compiled.stdout + compiled.stderr)
            if compiled.returncode:
                raise RuntimeError('Sanitizer canary compilation failed: ' + name)
            _libraries(assets / 'bin' / name, assets, report['runtime_libraries'])
            report['canary_binaries'][name] = {'source_sha256': digest(path), 'binary_sha256': digest(assets / 'bin' / name)}
        timeout = shutil.which('timeout')
        if not timeout:
            raise RuntimeError('GNU timeout is required to retain the original unit execution limit')
        shutil.copyfile(timeout, assets / 'bin/timeout')
        (assets / 'bin/timeout').chmod(0o755)
        report['timeout_tool_sha256'] = digest(assets / 'bin/timeout')
        _libraries(assets / 'bin/timeout', assets, report['runtime_libraries'])
        # The binary's original ELF interpreter path is retained. Chroot only
        # occurs inside the disposable guest and provides its matching loader.
        interp = subprocess.run(['readelf', '-l', str(binary)], capture_output=True, text=True, check=True).stdout
        if '[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]' not in interp:
            raise RuntimeError('Unsupported fixture ELF interpreter')
        (assets / 'lib64/ld-linux-x86-64.so.2').symlink_to('../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2')
        nonce = secrets.token_hex(16)
        script = assets / 'run.sh'
        script.write_text(_script(nonce))
        script.chmod(0o755)
        report['guest_script_sha256'] = digest(script)
        manifest = ''.join(digest(p) + '  ' + p.relative_to(assets).as_posix() + '\n'
                           for p in sorted(assets.rglob('*')) if p.is_file() and not p.is_symlink())
        (assets / 'SHA256SUMS').write_text(manifest)
        report['asset_manifest_sha256'] = digest(assets / 'SHA256SUMS')
        e2 = cfg['build'] / 'toolbuild/e2fsprogs-1.47.3'
        debugfs = e2 / 'debugfs/debugfs'
        with assetdisk.open('wb') as f:
            f.truncate(96 * 1024 * 1024)
        assetdisk.chmod(0o600)
        subprocess.run([str(e2 / 'misc/mke2fs'), '-q', '-F', '-t', 'ext2', '-d', str(assets), str(assetdisk)], check=True, capture_output=True, timeout=60)
        shutil.copyfile(cfg['image'], disk)
        disk.chmod(0o600)

        def partition(name, offset, size):
            path = out / name
            partitions.append(path)
            with disk.open('rb') as f:
                f.seek(offset * 512)
                path.write_bytes(f.read(size * 512))
            path.chmod(0o600)
            return path

        def put(part, guest, host, mode):
            commands = out / 'edit.commands'
            commands.write_text(f'rm {guest}\nwrite "{host}" {guest}\nset_inode_field {guest} mode {mode}\n')
            subprocess.run([str(debugfs), '-w', '-f', str(commands), str(part)], check=True, capture_output=True, timeout=30)

        config = partition('config.img', 114688, 102400)
        hook = (cfg['source'] / 'materials/cloud/deve.sh').read_text()
        if hook.count('# Only initialize') != 1:
            raise RuntimeError('Unexpected candidate boot fixture template')
        injection = '''if [ "$1" = boot_begin ]; then
    [ -c /dev/ttyS1 ] || { rm -f /dev/ttyS1; mknod /dev/ttyS1 c 4 65; }
    stty -F /dev/ttyS1 115200 raw -echo clocal
    ( sleep 35; mkdir -p /tmp/nl-sanitizer; mount -o ro /dev/vda /tmp/nl-sanitizer && /bin/bash /tmp/nl-sanitizer/run.sh ) >/dev/ttyS1 2>&1 &
fi
'''
        hookfile = out / 'deve.sh'
        hookfile.write_text(hook.replace('# Only initialize', injection + '# Only initialize', 1))
        put(config, '/deve.sh', hookfile, '0100755')
        boot = partition('boot.img', 2048, 102400)
        grub = subprocess.run([str(debugfs), '-R', 'cat /boot/grub/grub.cfg', str(boot)], check=True, capture_output=True, text=True).stdout
        if 'bootguide=hd' not in grub:
            raise RuntimeError('Unexpected candidate boot configuration')
        if 'DEVELOPER=true' not in grub:
            grub = grub.replace('bootguide=hd', 'bootguide=hd DEVELOPER=true')
        grubfile = out / 'grub.cfg'
        grubfile.write_text(grub)
        put(boot, '/boot/grub/grub.cfg', grubfile, '0100644')
        with disk.open('r+b') as f:
            f.seek(2048 * 512); f.write(boot.read_bytes())
            f.seek(114688 * 512); f.write(config.read_bytes())
        report['phase'] = 'guest-execution'
        command = [str(cfg['qemu']), '-L', str(cfg['firmware_dir']), '-machine', 'q35', '-accel', 'tcg,thread=multi',
                   '-cpu', 'max', '-smp', '2', '-m', '1024',
                   '-drive', f'file={disk},format=raw,if=ide',
                   '-drive', f'file={assetdisk},format=raw,if=virtio,readonly=on',
                   '-netdev', 'user,id=wan,restrict=on', '-device', 'e1000,netdev=wan',
                   '-serial', 'file:' + str(out / 'boot.log'), '-serial', 'file:' + str(out / 'serial-results.log'), '-display', 'none']
        report['qemu_argv'] = command
        qlog = (out / 'qemu.log').open('wb')
        proc = subprocess.Popen(command, stdout=qlog, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 600
        text = ''
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError('Sanitizer QEMU exited before completing the unit')
            serial = out / 'serial-results.log'
            if serial.exists():
                if serial.stat().st_size > 2 * 1024 * 1024:
                    raise RuntimeError('Sanitizer guest output exceeded its bound')
                text = serial.read_text(errors='replace').replace('\r', '')
                if 'NL_GUEST_' + nonce + '_DONE' in text:
                    break
            time.sleep(0.5)
        else:
            raise RuntimeError('Sanitizer VM boot or transport timed out')
        for name in CASE_NAMES:
            prefix = re.escape(nonce + '_' + name)
            rc = re.search(r'^NL_CASE_' + prefix + r'_RC_(\d+)$', text, re.M)
            stdout = re.search(r'^NL_STDOUT_' + prefix + r'_([A-Za-z0-9+/=]*)$', text, re.M)
            stderr = re.search(r'^NL_STDERR_' + prefix + r'_([A-Za-z0-9+/=]*)$', text, re.M)
            if not rc or not stdout or not stderr:
                raise RuntimeError('Missing sanitizer guest result: ' + name)
            row = {'returncode': int(rc[1]),
                   'stdout': base64.b64decode(stdout[1], validate=True).decode('utf-8', errors='replace'),
                   'stderr': base64.b64decode(stderr[1], validate=True).decode('utf-8', errors='replace')}
            report['cases'][name] = row
            (out / (name + '.stdout')).write_text(row['stdout'])
            (out / (name + '.stderr')).write_text(row['stderr'])
        rows = report['cases']
        report['checks'] = {
            'clean_exit_zero': rows['clean']['returncode'] == 0 and not rows['clean']['stderr'],
            'known_leak_detected': rows['leak']['returncode'] != 0 and 'ERROR: LeakSanitizer: detected memory leaks' in rows['leak']['stderr'] and '37 byte(s)' in rows['leak']['stderr'],
            'asan_use_after_free_detected': rows['asan']['returncode'] != 0 and 'ERROR: AddressSanitizer: heap-use-after-free' in rows['asan']['stderr'],
            'ubsan_integer_overflow_detected': rows['ubsan']['returncode'] != 0 and 'runtime error: signed integer overflow' in rows['ubsan']['stderr'],
            'no_sanitizer_environment_fatal': not any('LeakSanitizer has encountered a fatal error' in row['stderr'] for row in rows.values()),
            'original_unit_passed': rows['unit']['returncode'] == 0,
            'same_unit_binary': digest(assets / 'bin/unit') == report['unit_binary_sha256'],
        }
        report['passed'] = all(report['checks'].values())
        report['phase'] = 'complete'
        unit = rows['unit']
        result = subprocess.CompletedProcess([str(binary)], unit['returncode'], unit['stdout'], unit['stderr'])
    except Exception as error:
        report['error'] = str(error)
        raise
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait(timeout=10)
        if qlog:
            qlog.close()
        report['raw_unchanged'] = digest(cfg['image']) == cfg['image_sha256']
        report['vm_stopped'] = proc is None or proc.poll() is not None
        for path in [disk, assetdisk] + partitions:
            path.unlink(missing_ok=True)
        shutil.rmtree(assets, ignore_errors=True)
        report['private_test_disks_removed'] = not any(path.exists() for path in [disk, assetdisk, *partitions, assets])
        report['elapsed_seconds'] = round(time.monotonic() - started, 3)
        report['passed'] = report['passed'] and report['raw_unchanged'] and report['vm_stopped'] and report['private_test_disks_removed']
        report_file = out / 'report.json'
        report_file.write_text(json.dumps(report, indent=2) + '\n')
    if not report['passed'] or result is None:
        raise RuntimeError('Required sanitizer guest unit/canary validation failed; inspect ' + str(out / 'report.json'))
    return result, {'kind': 'isolated-local-qemu', 'report': str(report_file), 'report_sha256': digest(report_file),
                    'image_sha256': cfg['image_sha256'], 'unit_binary_sha256': report['unit_binary_sha256'],
                    'canaries_passed': True, 'all_sanitizers_enabled': True}
