"""Offline package checks and real shell transaction tests with mocked supervisors."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / 'scripts/kcp-lab'
spec = importlib.util.spec_from_file_location('package_hubs', SCRIPTS / 'package-fixed-hubs.py')
package_hubs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package_hubs)


class Packages(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / 'key'
        self.key.write_text('a-private-key-with-$()-and-quotes\'"')
        self.key.chmod(0o600)
        mac = bytearray(64); mac[:4] = b'\xcf\xfa\xed\xfe'; struct.pack_into('<I', mac, 4, 0x0100000c)
        linux = bytearray(64); linux[:6] = b'\x7fELF\x02\x01'; struct.pack_into('<H', linux, 18, 183)
        self.config = {'schema': 1, 'mode': 'arq', 'conv': 99, 'nodes': []}
        for name, data in [('macos', mac), ('linux', linux)]:
            path = self.root / (name + '-binary'); path.write_bytes(data)
            self.config['nodes'].append({'name': name, 'os': name, 'arch': 'arm64', 'user': 'polar',
                'ip': '192.168.65.5' if name == 'macos' else '192.168.65.6',
                'listen_port': 46001, 'kcp_port': 46101, 'wg_port': 51820,
                'binary': str(path), 'sha256': hashlib.sha256(data).hexdigest()})

    def build(self, release='r1', config=None):
        path = self.root / (release + '.json'); path.write_text(json.dumps(config or self.config))
        output = self.root / release
        package_hubs.build(path, self.key, output, release)
        return output

    def test_pair_is_fixed_and_key_is_not_in_service_or_plan(self):
        output = self.build()
        plan = json.loads((output / 'plan.json').read_text())
        for node in plan['nodes']:
            args = node['args_without_key']
            self.assertNotIn('--server', args); self.assertNotIn('--legacy-session', args)
            self.assertIn('--send-queue-bytes', args)
            self.assertNotIn(self.key.read_text(), json.dumps(node))
            directory = output / node['name']
            self.assertNotIn(self.key.read_bytes(), (directory / 'service').read_bytes())
            self.assertNotIn(self.key.read_bytes(), (directory / 'run').read_bytes())
            for path in [output, directory, directory / 'key', output / (node['name'] + '.tar.gz')]:
                self.assertEqual(path.stat().st_mode & 0o077, 0)
        plist = plistlib.loads((output / 'macos/service').read_bytes())
        self.assertEqual(plist['UserName'], 'polar')
        self.assertEqual(plist['ProgramArguments'], ['/opt/polar-kcp/releases/r1/run'])
        self.assertIn('--peer 192.168.65.6:46101', (output / 'macos/run').read_text())

    def test_checksum_failure_has_no_output(self):
        self.config['nodes'][1]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'SHA256 mismatch'): self.build()
        self.assertFalse((self.root / 'r1').exists())

    def test_x86_linux_and_nat_advertised_port_in_zip(self):
        import zipfile
        node = self.config['nodes'][1]
        path = Path(node['binary'])
        data = bytearray(path.read_bytes()); struct.pack_into('<H', data, 18, 62)
        path.write_bytes(data)
        node.update(arch='x86_64', sha256=hashlib.sha256(data).hexdigest())
        self.config['nodes'][0]['advertised_kcp_port'] = 42062
        output = self.build()
        with zipfile.ZipFile(output / 'linux.zip') as package:
            self.assertIn('--peer 192.168.65.5:42062', package.read('linux/run').decode())
            self.assertEqual(package.read('linux/kcpfwd'), data)
        node['arch'] = 'arm64'
        with self.assertRaisesRegex(ValueError, 'ELF64/arm64'): self.build(release='bad-arch')

    def test_existing_output_is_preserved(self):
        output = self.build(); before = (output / 'plan.json').read_bytes()
        with self.assertRaisesRegex(ValueError, 'preserve existing'): self.build()
        self.assertEqual(before, (output / 'plan.json').read_bytes())

    def test_archive_member_is_read_without_extraction(self):
        archive = self.root / 'native.tar.gz'
        with tarfile.open(archive, 'w:gz') as tar:
            tar.add(self.config['nodes'][1]['binary'], arcname='bin/kcpfwd')
        node = self.config['nodes'][1]; del node['binary']
        node.update(binary_archive=str(archive), binary_member='bin/kcpfwd')
        self.assertTrue((self.build() / 'linux/kcpfwd').is_file())

    def test_rejects_unsafe_key_permissions_and_multiline_key(self):
        self.key.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'chmod600'): self.build()
        self.key.chmod(0o600); self.key.write_text('first-line-secret\nsecond-line-secret')
        with self.assertRaisesRegex(ValueError, 'printable'): self.build()

    def test_rejects_invalid_peer_ports_user_and_release(self):
        for field, value in [('ip', 'peer;touch /tmp/oops'), ('kcp_port', 46001), ('user', 'root')]:
            config = copy.deepcopy(self.config); config['nodes'][0][field] = value
            with self.assertRaises(ValueError): self.build(config=config)
        with self.assertRaises(ValueError): self.build(release='../escape')

    def test_fec_is_symmetric(self):
        self.config['mode'] = 'fec'
        for node in json.loads((self.build() / 'plan.json').read_text())['nodes']:
            args = node['args_without_key']
            self.assertEqual(args[args.index('--datashard') + 1], '10')
            self.assertEqual(args[args.index('--parityshard') + 1], '3')


class Installer(unittest.TestCase):
    build = Packages.build
    NODE = 'linux'

    def setUp(self):
        Packages.setUp(self)
        self.state_root = self.root / 'installation'
        self.service = self.root / 'system/polar-kcpfwd.service'; self.service.parent.mkdir()
        self.bin = self.root / 'mock-bin'; self.bin.mkdir()
        self.supervisor = self.root / 'supervisor.json'
        self.supervisor.write_text(json.dumps({'active': False, 'enabled': False, 'calls': []}))
        script = (SCRIPTS / 'manage-fixed-hub.sh').read_text()
        for old, new in [('ROOT=/opt/polar-kcp', 'ROOT=' + str(self.state_root)),
                         ('OWNER_UID=0', 'OWNER_UID=' + str(os.getuid())),
                         ('SERVICE=/Library/LaunchDaemons/ai.polar.kcpfwd.plist', 'SERVICE=' + str(self.service)),
                         ('SERVICE=/etc/systemd/system/polar-kcpfwd.service', 'SERVICE=' + str(self.service))]:
            self.assertEqual(script.count(old), 1); script = script.replace(old, new)
        self.installer = self.root / 'installer.sh'; self.installer.write_text(script)
        # Redirect only path/ownership constants in the test copy. No real services or sudo.
        programs = {'id': '#!/bin/sh\nif [ "$1" = -u ]; then echo 0; fi\nexit 0\n',
                    'chown': '#!/bin/sh\nexit 0\n', 'sleep': '#!/bin/sh\nexit 0\n',
                    'ss': '#!/bin/sh\nif [ -n "${MOCK_PORT_COUNTER:-}" ]; then n=$(cat "$MOCK_PORT_COUNTER"); if [ "$n" -gt 0 ]; then echo $((n-1)) > "$MOCK_PORT_COUNTER"; echo "UNCONN 0 0 0.0.0.0:46101 0.0.0.0:*"; fi; elif [ -n "${MOCK_BUSY_PORT:-}" ]; then echo "UNCONN 0 0 0.0.0.0:$MOCK_BUSY_PORT 0.0.0.0:*"; fi\n',
                    'uname': '#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo aarch64;; *) echo test-host;; esac\n'}
        for name, body in programs.items():
            p = self.bin / name; p.write_text(body); p.chmod(0o755)
        body = '''import json,os,sys
from pathlib import Path
p=Path(os.environ['MOCK_STATE']);s=json.loads(p.read_text());args=sys.argv[1:];s['calls'].append(args)
service=Path(os.environ['MOCK_SERVICE']);code=0
if args[0]=='show':
 print(('loaded' if service.exists() else 'not-found') if 'LoadState' in args else (str(service) if service.exists() else ''))
elif args[0]=='is-active':code=0 if s['active'] else 3
elif args[0]=='is-enabled':code=0 if s['enabled'] else 1
elif args[0]=='stop':s['active']=False
elif args[0]=='enable':s['enabled']=True
elif args[0]=='disable':s['enabled']=False
elif args[0]=='start':
 fail=os.environ.get('MOCK_FAIL_RELEASE')
 if fail and fail in service.read_text():code=1
 else:s['active']=True
p.write_text(json.dumps(s));sys.exit(code)
'''
        p = self.bin / 'systemctl'; p.write_text('#!' + sys.executable + '\n' + body); p.chmod(0o755)
        self.env = {**os.environ, 'PATH': str(self.bin) + ':' + os.environ['PATH'],
                    'MOCK_STATE': str(self.supervisor), 'MOCK_SERVICE': str(self.service)}

    def run_installer(self, *args, fail_release=None):
        env = dict(self.env)
        if fail_release: env['MOCK_FAIL_RELEASE'] = fail_release
        return subprocess.run(['sh', str(self.installer), *map(str, args)], env=env,
                              capture_output=True, text=True, timeout=10)

    def install(self, release, fail=False):
        bundle = self.build(release) / self.NODE
        result = self.run_installer('install', bundle, fail_release=release if fail else None)
        if not fail: self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def backup(self, release):
        paths = list((self.state_root / 'backups').glob('*-' + release)); self.assertEqual(len(paths), 1)
        return paths[0]

    def test_first_install_and_rollback(self):
        self.install('first')
        self.assertTrue(json.loads(self.supervisor.read_text())['active'])
        p = self.run_installer('rollback', self.backup('first')); self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(self.service.exists())
        self.assertFalse(json.loads(self.supervisor.read_text())['active'])

    def test_failed_upgrade_restores_exact_service_and_state(self):
        self.install('old'); before = self.service.read_bytes()
        p = self.install('new', fail=True); self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.service.read_bytes(), before)
        state = json.loads(self.supervisor.read_text()); self.assertTrue(state['active']); self.assertTrue(state['enabled'])
        self.assertTrue((self.backup('new') / 'service.previous').exists())
        self.assertFalse((self.state_root / '.operation-lock').exists())

    def test_rollback_preserves_disabled_inactive_previous_state(self):
        self.install('old'); state = json.loads(self.supervisor.read_text()); state.update(active=False, enabled=False)
        self.supervisor.write_text(json.dumps(state)); self.install('new')
        p = self.run_installer('rollback', self.backup('new')); self.assertEqual(p.returncode, 0, p.stderr)
        state = json.loads(self.supervisor.read_text()); self.assertFalse(state['active']); self.assertFalse(state['enabled'])

    def test_rollback_refuses_external_service_edits(self):
        self.install('old'); self.install('new'); self.service.write_text(self.service.read_text() + '# external\n')
        before = self.service.read_bytes(); p = self.run_installer('rollback', self.backup('new'))
        self.assertNotEqual(p.returncode, 0); self.assertEqual(self.service.read_bytes(), before)
        self.assertIn('service changed since installation', p.stderr)
        self.assertTrue(json.loads(self.supervisor.read_text())['active'])

    def test_unmanaged_service_is_preserved(self):
        self.service.write_text('foreign-service\n'); bundle = self.build() / self.NODE
        p = self.run_installer('install', bundle)
        self.assertNotEqual(p.returncode, 0); self.assertEqual(self.service.read_text(), 'foreign-service\n')
        self.assertIn('unmanaged service', p.stderr)
        self.assertFalse(self.state_root.exists())

    def test_tampered_bundle_does_not_touch_installation(self):
        bundle = self.build() / self.NODE; (bundle / 'kcpfwd').write_bytes(b'bad')
        p = self.run_installer('install', bundle)
        self.assertNotEqual(p.returncode, 0); self.assertFalse(self.state_root.exists())

    def test_concurrent_or_stale_lock_is_not_removed(self):
        self.install('old'); lock = self.state_root / '.operation-lock'; lock.mkdir(); (lock / 'owner').write_text('other operation')
        before = self.service.read_bytes(); bundle = self.build('new') / self.NODE
        p = self.run_installer('install', bundle)
        self.assertNotEqual(p.returncode, 0); self.assertTrue(lock.exists()); self.assertEqual(before, self.service.read_bytes())

    def test_occupied_udp_port_is_rejected_before_installation(self):
        self.env['MOCK_BUSY_PORT'] = '46101'
        bundle = self.build() / self.NODE; p = self.run_installer('install', bundle)
        self.assertNotEqual(p.returncode, 0); self.assertIn('port is occupied', p.stderr)
        self.assertFalse(self.state_root.exists())

    def test_upgrade_waits_for_old_ports_to_drain(self):
        self.install('old'); counter = self.root / 'port-drain'; counter.write_text('2')
        self.env['MOCK_PORT_COUNTER'] = str(counter); self.install('new')
        self.assertEqual(counter.read_text().strip(), '0')
        self.assertTrue(json.loads(self.supervisor.read_text())['active'])


class MacInstaller(Installer):
    NODE = 'macos'

    def setUp(self):
        super().setUp()
        (self.bin / 'uname').write_text('#!/bin/sh\ncase "$1" in -s) echo Darwin;; -m) echo arm64;; *) echo test-host;; esac\n')
        programs = {
            'lsof': '#!/bin/sh\nif [ -n "${MOCK_PORT_COUNTER:-}" ]; then n=$(cat "$MOCK_PORT_COUNTER"); if [ "$n" -gt 0 ]; then echo $((n-1)) > "$MOCK_PORT_COUNTER"; echo busy; exit 0; fi; elif [ -n "${MOCK_BUSY_PORT:-}" ]; then echo busy; exit 0; fi\nexit 1\n',
            'plutil': '#!' + sys.executable + '\nimport plistlib,sys\nplistlib.load(open(sys.argv[-1],"rb"))\n',
            'launchctl': '#!' + sys.executable + '\n' + '''import json,os,sys
from pathlib import Path
p=Path(os.environ['MOCK_STATE']);s=json.loads(p.read_text());args=sys.argv[1:];s['calls'].append(args);code=0
if args[0]=='print':
 if s['active']:print('pid = 123\\nstate = running')
 else:code=113
elif args[0]=='print-disabled':
 if not s['enabled']:print('"ai.polar.kcpfwd" => true')
elif args[0]=='bootout':s['active']=False
elif args[0]=='enable':s['enabled']=True
elif args[0]=='disable':s['enabled']=False
elif args[0]=='bootstrap':
 fail=os.environ.get('MOCK_FAIL_RELEASE')
 if not s['enabled'] or (fail and fail in Path(os.environ['MOCK_SERVICE']).read_text()):code=1
 else:s['active']=True
p.write_text(json.dumps(s));sys.exit(code)
'''}
        for name, body in programs.items():
            p = self.bin / name; p.write_text(body); p.chmod(0o755)

    def test_rollback_restores_loaded_but_disabled_launchd_job(self):
        self.install('old'); state = json.loads(self.supervisor.read_text()); state.update(active=True, enabled=False)
        self.supervisor.write_text(json.dumps(state)); self.install('new')
        p = self.run_installer('rollback', self.backup('new')); self.assertEqual(p.returncode, 0, p.stderr)
        state = json.loads(self.supervisor.read_text()); self.assertTrue(state['active']); self.assertFalse(state['enabled'])


if __name__ == '__main__':
    unittest.main()
