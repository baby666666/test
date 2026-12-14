#!/usr/bin/env python3
"""Candidate-specific host checks, separate from the original 42 host groups.

Real registration and native UI permission checks run in smoke_nativelink.py.
This test verifies the packaged binary, source correspondence, CLI secret-file
handling, build command validation, and firmware boot/plugin integration.
"""
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / 'materials/firmware/port-3726/files'
MODULE = ROOT / 'materials/nativelink-source'
BIN = RUNTIME / 'usr/ikuai/bin/nativelink'


class NativeLinkIntegration(unittest.TestCase):
    def test_service_lifecycle_host_fixture(self):
        import sys
        subprocess.run([sys.executable, str(Path(__file__).with_name('test_nativelink_service.py'))],
                       check=True, timeout=120)

    def run_cli(self, *args, input_data=None):
        return subprocess.run([str(BIN), *args], input=input_data, capture_output=True, text=True, timeout=15)

    def test_corresponding_source_and_binary(self):
        mapping = json.loads((MODULE / 'router-binary.json').read_text())
        self.assertEqual(hashlib.sha256(BIN.read_bytes()).hexdigest(), mapping['binary_sha256'])
        self.assertGreater(len(mapping['source_files']), 10)
        for relative, expected in mapping['source_files'].items():
            path = (MODULE / relative).resolve()
            self.assertTrue(path.is_relative_to(MODULE.resolve()))
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)
        self.assertEqual(BIN.read_bytes()[:6], b'\x7fELF\x02\x01')
        self.assertEqual(BIN.read_bytes()[18:20], b'\x3e\x00')
        result = self.run_cli('version')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), 'NativeLink ' + mapping['version'])
        self.assertIn('-gcflags=all=-l', mapping['build_flags'])

    def test_unconfigured_build_page_and_private_settings(self):
        with tempfile.TemporaryDirectory(prefix='nativelink-host-') as tmp:
            config = Path(tmp) / 'builder.json'
            prefix = ['build', '-config', str(config)]
            result = self.run_cli(*prefix, 'config')
            self.assertEqual(result.returncode, 0)
            self.assertFalse(json.loads(result.stdout)['configured'])
            token = 'a' * 64
            result = self.run_cli(*prefix, 'configure', input_data=json.dumps({'url': 'https://builder.invalid:9444', 'token': token}))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(token, result.stdout + result.stderr)
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.assertTrue(json.loads(result.stdout)['token_configured'])
            previous = config.read_bytes()
            result = self.run_cli(*prefix, 'configure', input_data=json.dumps({'url': 'https://changed.invalid'}))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(previous, config.read_bytes())
            result = self.run_cli(*prefix, 'start', input_data=json.dumps({'request_id': 'bad', 'kind': 'shell', 'label': '../../bad'}))
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(token, result.stderr)

    def test_plugin_page_and_boot_hook(self):
        metadata = json.loads((RUNTIME / 'usr/ikuai/www/plugins/03.nativelink/metadata.json').read_text())
        self.assertEqual(metadata['name'], '03.nativelink')
        self.assertEqual(metadata['type'], 'internal')
        redirect = (RUNTIME / 'usr/ikuai/www/plugins/03.nativelink/index.html').read_text()
        self.assertIn('/nativelink.html', redirect)
        page = (RUNTIME / 'usr/ikuai/www/nativelink.html').read_text()
        self.assertIn('id="build-start"', page)
        self.assertIn('id="builder-token" type="password"', page)
        init = (RUNTIME / 'usr/ikuai/script/init_plugins.sh').read_text()
        self.assertEqual(init.count('/usr/ikuai/script/nativelink_service.sh start || true'), 1)
        for path in ['usr/ikuai/function/nativelink', 'usr/ikuai/script/nativelink_service.sh']:
            f = RUNTIME / path
            self.assertTrue(os.access(f, os.X_OK))
            subprocess.run(['bash', '-n', str(f)], check=True)

    def test_registration_port_preserves_cloud_guard(self):
        example = json.loads((MODULE / 'router/settings.example.json').read_text())
        port = int(example['listen'].rsplit(':', 1)[1])
        self.assertEqual(port, 19443)
        self.assertIn('Listen: ":19443"', (MODULE / 'router/cmd/nativelink/main.go').read_text())
        guard = (RUNTIME / 'usr/ikuai/script/cloud_remote_guard.sh').read_text()
        blocked = re.findall(r'--dport (\d+(?::\d+)?) -j DROP', guard)
        self.assertIn('9443', blocked)
        for expression in blocked:
            bounds = [int(x) for x in expression.split(':')]
            if len(bounds) == 1:
                self.assertNotEqual(port, bounds[0])
            else:
                self.assertFalse(bounds[0] <= port <= bounds[1])


if __name__ == '__main__':
    unittest.main()
