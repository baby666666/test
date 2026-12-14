#!/usr/bin/env python3
"""Exercise lifecycle boundaries with a real ELF, /proc and flock.

The small C executable is an explicitly synthetic readiness fixture. It uses
local marker files, never a Unix socket, and does not replace the mandatory
NativeLink service validation in a real firmware VM. No deployed keys or token
values are read or printed. Test copies change only fixed paths and, in the
race case, insert a controlled delay before exec; production has no test hook.
"""

from pathlib import Path
import json
import os
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


HERE = Path(__file__).resolve()
OVERLAYS = [HERE.parents[2] / 'materials/firmware/port-3726/files', HERE.parents[3] / 'router/overlay']
OVERLAY = next((p for p in OVERLAYS if (p / 'usr/ikuai/script/nativelink_service.sh').is_file()), None)

FIXTURE_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopped = 0;
static void terminate(int value) { (void)value; stopped = 1; }
static const char *setting(const char *name) {
    const char *value = getenv(name);
    if (!value) { fputs("fixture environment missing\n", stderr); exit(90); }
    return value;
}
static void pause_ms(int milliseconds) {
    struct timespec remaining = { milliseconds / 1000, (milliseconds % 1000) * 1000000L };
    while (nanosleep(&remaining, &remaining) < 0 && errno == EINTR && !stopped) {}
}
static void record_start(const char *path) {
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0) exit(91);
    char line[48]; int n = snprintf(line, sizeof(line), "%ld\n", (long)getpid());
    if (write(fd, line, (size_t)n) != n) exit(92);
    close(fd);
}
int main(int argc, char **argv) {
    const char *ready = setting("NL_FIXTURE_READY");
    if (argc >= 2 && strcmp(argv[1], "admin") == 0) {
        const char *socket_name = NULL;
        for (int i = 2; i + 1 < argc; i++) if (strcmp(argv[i], "-socket") == 0) socket_name = argv[i+1];
        if (!socket_name || strcmp(socket_name, setting("NL_FIXTURE_SOCKET")) != 0) return 3;
        FILE *f = fopen(ready, "r"); long pid = 0;
        if (!f) return 1;
        int ok = fscanf(f, "%ld", &pid) == 1; fclose(f);
        if (!ok || pid <= 0 || kill((pid_t)pid, 0) < 0) return 1;
        puts("{\"devices\":[]}"); return 0;
    }
    if (argc != 4 || strcmp(argv[1], "serve") != 0 || strcmp(argv[2], "-config") != 0) return 4;
    record_start(setting("NL_FIXTURE_STARTS"));
    const char *mode = setting("NL_FIXTURE_MODE");
    if (strcmp(mode, "failure") == 0) { fputs("fixture deliberate startup failure\n", stderr); return 23; }
    struct sigaction action; memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_handler = strcmp(mode, "ignore-term") == 0 ? SIG_IGN : terminate;
    sigaction(SIGTERM, &action, NULL);
    action.sa_handler = terminate; sigaction(SIGINT, &action, NULL);
    pause_ms(120);
    if (stopped) return 0;
    if (strcmp(mode, "unready") != 0) {
        FILE *f = fopen(ready, "w"); if (!f) return 5;
        fprintf(f, "%ld\n", (long)getpid()); fclose(f);
    }
    while (!stopped) pause_ms(50);
    unlink(ready);
    return 0;
}
'''


def process_start(pid):
    try:
        rest = (Path('/proc') / str(pid) / 'stat').read_text().rsplit(') ', 1)[1].split()
        return None if rest[0] in ('Z', 'X') else int(rest[19])
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return None


class NativeLinkServiceLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if OVERLAY is None or not Path('/proc/self/stat').is_file():
            raise RuntimeError('Lifecycle regression requires the runtime overlay and Linux /proc')
        for name in ('cc', 'bash', 'jq', 'flock', 'sleep'):
            if not shutil.which(name):
                raise RuntimeError('Required lifecycle test tool is missing: ' + name)
        cls.compiled = tempfile.TemporaryDirectory(prefix='nativelink-service-elf-')
        cls.compiled_root = Path(cls.compiled.name)
        c_source = cls.compiled_root / 'lifecycle-fixture.c'
        c_source.write_text(FIXTURE_C)
        cls.fixture = cls.compiled_root / 'nativelink-fixture'
        subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror', '-o', str(cls.fixture), str(c_source)],
                       check=True, capture_output=True, timeout=30)
        cls.real_jq = shutil.which('jq')
        cls.real_flock = shutil.which('flock')

    @classmethod
    def tearDownClass(cls):
        cls.compiled.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='nativelink-service-case-')
        self.root = Path(self.temporary.name)
        self.run_dir = self.root / 'run'
        self.settings = self.root / 'settings.json'
        self.socket_path = self.root / 'fixture-admin-path'
        self.ready = self.root / 'ready'
        self.starts = self.root / 'starts'
        self.settings.write_text(json.dumps({'admin_socket': str(self.socket_path)}))
        self.bin_dir = self.root / 'bin'
        self.bin_dir.mkdir()
        # Emulate the real jq 1.4 option boundary, then use real JSON parsing.
        jq = self.bin_dir / 'jq'
        jq.write_text('#!/bin/bash\n[ "${1:-}" = -e ] && [ "${2:-}" = -r ] || exit 64\nexec '
                      + shlex.quote(self.real_jq) + ' "$@"\n')
        jq.chmod(0o755)
        # The target firmware does not provide nohup. Any accidental reliance
        # on it must fail this host fixture even if the host has GNU nohup.
        nohup = self.bin_dir / 'nohup'
        nohup.write_text('#!/bin/bash\nexit 88\n')
        nohup.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.bin_dir) + ':' + os.environ['PATH'],
                        NL_FIXTURE_READY=str(self.ready), NL_FIXTURE_STARTS=str(self.starts),
                        NL_FIXTURE_SOCKET=str(self.socket_path), NL_FIXTURE_MODE='normal')
        self.service_text = (OVERLAY / 'usr/ikuai/script/nativelink_service.sh').read_text()
        self.service_text = self.service_text.replace('NL_RUN=/tmp/iktmp/nativelink', 'NL_RUN=' + shlex.quote(str(self.run_dir)), 1)
        self.service_text = self.service_text.replace('NL_BIN=/usr/ikuai/bin/nativelink', 'NL_BIN=' + shlex.quote(str(self.fixture)), 1)
        self.service_text = self.service_text.replace('NL_SETTINGS=/etc/mnt/ikuai/nativelink/settings.json',
                                                      'NL_SETTINGS=' + shlex.quote(str(self.settings)), 1)
        self.service = self.root / 'service.sh'
        self.service.write_text(self.service_text)
        self.service.chmod(0o755)
        self.controllers = []
        self.extra_processes = []
        self.preexec_pid = self.root / 'preexec.pid'

    def tearDown(self):
        # Release a controlled pre-exec gate if an assertion failed early.
        (self.root / 'exec.release').touch()
        for process in self.controllers:
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.communicate(timeout=3)
        candidates = set()
        for path in (self.starts, self.preexec_pid, self.run_dir / 'service.pid'):
            if path.exists():
                for line in path.read_text().splitlines():
                    field = line.split()[0]
                    if field.isdigit():
                        candidates.add(int(field))
        # These PIDs were generated by this fixture, never by a target scan.
        for pid in candidates:
            before = process_start(pid)
            if before is None:
                continue
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                continue
            deadline = time.monotonic() + 0.4
            while process_start(pid) == before and time.monotonic() < deadline:
                time.sleep(0.02)
            if process_start(pid) == before:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        for process in self.extra_processes:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=3)
        self.temporary.cleanup()

    def call(self, action, timeout=15):
        return subprocess.run(['bash', str(self.service), action], capture_output=True, text=True,
                              env=self.env, timeout=timeout)

    def start_controller(self):
        process = subprocess.Popen(['bash', str(self.service), 'start'], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, env=self.env)
        self.controllers.append(process)
        return process

    def wait_for_file(self, path, seconds=3):
        deadline = time.monotonic() + seconds
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(path.exists(), 'Fixture did not reach expected boundary: ' + path.name)

    def saved_pid(self):
        fields = (self.run_dir / 'service.pid').read_text().split()
        self.assertEqual(len(fields), 2)
        return int(fields[0]), int(fields[1])

    def install_preexec_gate(self):
        anchor = '        exec "$NL_BIN" serve -config "$NL_SETTINGS"'
        self.assertEqual(self.service_text.count(anchor), 1)
        injected = ('        printf \'%s\\n\' "$BASHPID" > ' + shlex.quote(str(self.preexec_pid)) + '\n'
                    '        while [ ! -e ' + shlex.quote(str(self.root / 'exec.release')) + ' ]; do sleep 0.02; done\n'
                    '        sleep 0.12\n' + anchor)
        self.service.write_text(self.service_text.replace(anchor, injected, 1))

    def test_delayed_exec_waits_for_same_pid_then_readiness_without_nohup(self):
        self.install_preexec_gate()
        process = self.start_controller()
        self.wait_for_file(self.preexec_pid)
        self.wait_for_file(self.run_dir / 'service.pid')
        pid, identity = self.saved_pid()
        self.assertEqual(pid, int(self.preexec_pid.read_text()))
        self.assertEqual(process_start(pid), identity)
        self.assertNotEqual(os.readlink('/proc/' + str(pid) + '/exe'), str(self.fixture))
        time.sleep(0.12)
        self.assertIsNone(process.poll(), 'A live pre-exec child was incorrectly treated as failed startup')
        (self.root / 'exec.release').touch()
        stdout, stderr = process.communicate(timeout=12)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(self.call('status').stdout.strip(), 'running')
        self.assertTrue(self.ready.exists())
        self.assertEqual(self.saved_pid(), (pid, identity))
        self.assertEqual(self.call('stop').returncode, 0)
        self.assertFalse((self.run_dir / 'service.pid').exists())

    def test_daemon_releases_flock_and_ignores_hup(self):
        result = self.call('start')
        self.assertEqual(result.returncode, 0, result.stderr)
        pid, identity = self.saved_pid()
        locked = subprocess.run([self.real_flock, '-n', str(self.run_dir / 'service.lock'), 'true'],
                                capture_output=True, timeout=3)
        self.assertEqual(locked.returncode, 0, 'Daemon inherited the controller lifecycle lock')
        os.kill(pid, signal.SIGHUP)
        time.sleep(0.1)
        self.assertEqual(process_start(pid), identity)
        self.assertEqual(self.call('status').returncode, 0)
        self.assertEqual(self.call('stop').returncode, 0)
        self.assertEqual(self.call('status').stdout.strip(), 'stopped')

    def test_concurrent_start_cannot_launch_a_second_daemon(self):
        self.install_preexec_gate()
        first = self.start_controller()
        self.wait_for_file(self.preexec_pid)
        self.wait_for_file(self.run_dir / 'service.pid')
        second = self.call('start', timeout=3)
        self.assertNotEqual(second.returncode, 0)
        self.assertIn('busy', second.stderr)
        (self.root / 'exec.release').touch()
        _, error = first.communicate(timeout=12)
        self.assertEqual(first.returncode, 0, error)
        self.assertEqual(len(self.starts.read_text().splitlines()), 1)
        self.assertEqual(self.call('start').returncode, 0)
        self.assertEqual(len(self.starts.read_text().splitlines()), 1)

    def test_corrupted_settings_do_not_block_status_or_stop(self):
        result = self.call('start')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.settings.write_text('{ definitely not valid JSON')
        self.assertEqual(self.call('status').stdout.strip(), 'running')
        result = self.call('stop')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.run_dir / 'service.pid').exists())
        self.assertNotEqual(self.call('start').returncode, 0)
        self.assertEqual(len(self.starts.read_text().splitlines()), 1)

    def test_fast_exit_is_not_ready_and_does_not_leave_a_pid(self):
        self.env['NL_FIXTURE_MODE'] = 'failure'
        result = self.call('start')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.ready.exists())
        self.assertFalse((self.run_dir / 'service.pid').exists())
        self.assertEqual(self.call('status').returncode, 1)

    def test_live_but_unready_process_times_out_and_is_cleaned(self):
        self.env['NL_FIXTURE_MODE'] = 'unready'
        result = self.call('start', timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.ready.exists())
        self.assertFalse((self.run_dir / 'service.pid').exists())
        for line in self.starts.read_text().splitlines():
            self.assertIsNone(process_start(int(line)))

    def test_stop_retains_pid_when_the_own_process_has_not_exited(self):
        self.env['NL_FIXTURE_MODE'] = 'ignore-term'
        result = self.call('start')
        self.assertEqual(result.returncode, 0, result.stderr)
        pid, identity = self.saved_pid()
        result = self.call('stop', timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('retained', result.stderr)
        self.assertEqual(self.saved_pid(), (pid, identity))
        self.assertEqual(process_start(pid), identity)

    def test_unrelated_pid_and_reused_pid_are_never_signalled(self):
        process = subprocess.Popen(['sleep', '30'])
        self.extra_processes.append(process)
        identity = process_start(process.pid)
        self.run_dir.mkdir(mode=0o700)
        record = self.run_dir / 'service.pid'
        record.write_text(str(process.pid) + ' ' + str(identity) + '\n')
        self.assertNotEqual(self.call('stop').returncode, 0)
        self.assertIsNone(process.poll())
        self.assertTrue(record.exists())
        record.write_text(str(process.pid) + ' ' + str(identity + 1) + '\n')
        self.assertEqual(self.call('stop').returncode, 0)
        self.assertIsNone(process.poll())
        self.assertFalse(record.exists())

    def test_native_admin_bridge_uses_split_jq_flags(self):
        result = self.call('start')
        self.assertEqual(result.returncode, 0, result.stderr)
        text = (OVERLAY / 'usr/ikuai/function/nativelink').read_text()
        text = text.replace('NL_BIN=/usr/ikuai/bin/nativelink', 'NL_BIN=' + shlex.quote(str(self.fixture)), 1)
        text = text.replace('/etc/mnt/ikuai/nativelink/settings.json', str(self.settings))
        bridge = self.root / 'bridge.sh'
        bridge.write_text(text)
        result = subprocess.run(['bash', str(bridge), 'show', 'TYPE=devices'], env=self.env,
                                capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {'devices': []})


if __name__ == '__main__':
    unittest.main(verbosity=2)
