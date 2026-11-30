"""Exercise native macOS peer refresh with mocked HTTP and launchd, no live routes."""
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(platform.system() == 'Darwin', 'uses native macOS plutil')
class RouteMetadataRefresh(unittest.TestCase):
    def test_mtu_only_change_restarts_once_and_legacy_server_clears_metadata(self):
        source = (ROOT / 'scripts/wgctl-agent.sh').read_text()
        helpers = source[source.index('jget() {'):source.index('json_esc() {')]
        refresh = source[source.index('peer_refresh_once() {'):source.index('# Persist the rev cursor')]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'wgc0.conf').write_text('[Interface]\nPrivateKey = fixture\nAddress = 10.88.0.24/24\nListenPort = 1632\n')
            response = {'device_ip': '10.88.0.24', 'keepalive_sec': 25,
                        'peers': [{'pubkey': 'gateway', 'wg_ip': '10.88.0.1',
                                   'allowed_extra': ['8.8.8.8/32'], 'allow_related_icmp': True}],
                        'route_settings': [{'cidr': '8.8.8.8/32', 'mtu': 1280}]}
            (root / 'response.json').write_text(json.dumps(response))
            response['route_settings'][0]['mtu'] = 1200
            (root / 'changed.json').write_text(json.dumps(response))
            del response['route_settings']
            (root / 'legacy.json').write_text(json.dumps(response))
            harness = r'''
set -e
RUNDIR="$TEST_ROOT"; LOG="$TEST_ROOT/log"
log() { :; }
launchctl() { echo restart >> "$TEST_ROOT/restarts"; }
curl() {
    while [[ "$#" -gt 0 ]]; do
        if [[ "$1" == -o ]]; then cp "$TEST_ROOT/response.json" "$2"; shift; fi
        shift
    done
    printf 200
}
'''+ helpers + refresh.replace('/etc/wireguard', tmp) + r'''
refresh() { peer_refresh_once wgc0 https://invalid.example token device device 0 ''; }
refresh; [[ "$PR_OUTCOME" == applied ]]
grep -q 'AllowRelatedICMP = true' "$TEST_ROOT/wgc0.conf"
refresh; [[ "$PR_OUTCOME" == unchanged ]]
cp "$TEST_ROOT/changed.json" "$TEST_ROOT/response.json"
refresh; [[ "$PR_OUTCOME" == applied ]]
[[ "$(plutil -extract 0.mtu raw -o - -- "$TEST_ROOT/wgc0.route-settings.json")" == 1200 ]]
refresh; [[ "$PR_OUTCOME" == unchanged ]]
cp "$TEST_ROOT/legacy.json" "$TEST_ROOT/response.json"
refresh; [[ "$PR_OUTCOME" == applied ]]
refresh; [[ "$PR_OUTCOME" == unchanged ]]
[[ "$(wc -l < "$TEST_ROOT/restarts" | tr -d ' ')" == 3 ]]
'''
            result = subprocess.run(['/bin/bash', '-c', harness], env={**os.environ, 'TEST_ROOT': tmp},
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
