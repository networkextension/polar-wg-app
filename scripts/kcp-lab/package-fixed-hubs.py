#!/usr/bin/env python3
"""Build two offline fixed-hub deployment packages; never contact or modify hosts."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import struct
import tarfile
import zipfile

ROOT = '/opt/polar-kcp'
LABEL = 'ai.polar.kcpfwd'
MARKER = 'polar-kcp-managed-v1'
MAX_BINARY_BYTES = 256 * 1024**2


def require(ok, message):
    if not ok:
        raise ValueError(message)


def integer(value, low, high, name):
    require(type(value) is int and low <= value <= high, f'{name}: expected {low}...{high}')
    return value


def endpoint(host, port):
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def artifact(node, base):
    require(('binary' in node) != ('binary_archive' in node), 'set binary OR binary_archive')
    if 'binary' in node:
        path = base / node['binary']
        require(path.stat().st_size <= MAX_BINARY_BYTES, 'binary exceeds256MiB')
        data = path.read_bytes()
    else:
        with tarfile.open(base / node['binary_archive'], 'r:*') as archive:
            members = [m for m in archive.getmembers() if m.name == node['binary_member']]
            require(len(members) == 1 and members[0].isfile() and members[0].size <= MAX_BINARY_BYTES,
                    'binary archive member must be one regular file, at most256MiB')
            data = archive.extractfile(members[0]).read()
    expected = node['sha256']
    require(re.fullmatch('[0-9a-f]{64}', expected) is not None, 'invalid SHA256')
    require(hashlib.sha256(data).hexdigest() == expected, 'binary SHA256 mismatch')
    require(0 < len(data) <= MAX_BINARY_BYTES, 'invalid binary size')
    magic = b'\xcf\xfa\xed\xfe' if node['os'] == 'macos' else b'\x7fELF'
    require(len(data) >= 32 and data.startswith(magic), 'binary format does not match target OS')
    if node['os'] == 'macos':
        require(struct.unpack_from('<I', data, 4)[0] == 0x0100000c, 'macOS binary must be arm64')
    else:
        machine = {'arm64': 183, 'x86_64': 62}[node['arch']]
        require(data[4:6] == b'\x02\x01' and struct.unpack_from('<H', data, 18)[0] == machine,
                'Linux binary must be little-endian ELF64/' + node['arch'])
    return data


def build(config_path, key_path, output, release):
    require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', release) is not None,
            'release must be a safe, nonempty filename (max64 characters)')
    config = json.loads(config_path.read_text())
    require(config.get('schema') == 1, 'unsupported config schema')
    nodes = config['nodes']
    require(len(nodes) == 2, 'exactly two fixed hubs are required')
    require(config['mode'] in ('arq', 'fec'), 'mode must be arq or fec')
    conv = integer(config['conv'], 1, 2**32 - 1, 'conv')
    mtu = integer(config.get('mtu', 1350), 50, 1350, 'mtu')
    window = integer(config.get('window', 1024), 1, 65535, 'window')
    budget = integer(config.get('send_queue_bytes', 1048576), mtu, 64 * 1024**2, 'send_queue_bytes')
    key = key_path.read_bytes().removesuffix(b'\n')
    require(16 <= len(key) <= 4096 and all(x >= 32 and x != 127 for x in key),
            'key must contain16...4096 printable UTF-8 bytes (one trailing newline allowed)')
    key.decode('utf-8')
    require(key_path.stat().st_mode & 0o077 == 0, 'key file must not be group/world accessible; chmod600')
    prepared = []
    for node in nodes:
        require(re.fullmatch('[a-z][a-z0-9-]{0,31}', node['name']) is not None, 'invalid node name')
        require((node['os'], node['arch']) in (('macos', 'arm64'), ('linux', 'arm64'), ('linux', 'x86_64')),
                'unsupported native OS/architecture')
        require(re.fullmatch('[a-z_][a-z0-9_-]{0,31}', node['user']) is not None and node['user'] != 'root',
                'use an existing non-root runtime user')
        node = dict(node)
        node['ip'] = str(ipaddress.ip_address(node['ip']))
        for field in ('listen_port', 'kcp_port'):
            integer(node[field], 1024, 65535, field)
        integer(node.get('advertised_kcp_port', node['kcp_port']), 1024, 65535, 'advertised_kcp_port')
        integer(node['wg_port'], 1, 65535, 'wg_port')
        require(len({node['listen_port'], node['kcp_port'], node['wg_port']}) == 3, 'local ports must be distinct')
        prepared.append((node, artifact(node, Path.cwd())))
    require(prepared[0][0]['name'] != prepared[1][0]['name'], 'duplicate node names')
    require(prepared[0][0]['ip'] != prepared[1][0]['ip'], 'hub IPs must differ')
    require(ipaddress.ip_address(prepared[0][0]['ip']).version == ipaddress.ip_address(prepared[1][0]['ip']).version,
            'both peers must use the same outer address family')
    require(not output.exists(), 'preserve existing output; choose a new directory')
    installer = Path(__file__).with_name('manage-fixed-hub.sh').read_bytes()
    output.mkdir(parents=True, mode=0o700)
    os.chmod(output, 0o700)
    plan = {'schema': 1, 'release': release, 'topology': 'fixed-peer-hubs', 'mode': config['mode'],
            'conv': conv, 'mtu': mtu, 'window': window, 'send_queue_bytes': budget,
            'state': 'packaged-not-deployed', 'nodes': []}
    try:
        for index, (node, binary) in enumerate(prepared):
            peer = prepared[1-index][0]
            directory = output / node['name']
            directory.mkdir(mode=0o700)
            installed = ROOT + '/releases/' + release
            data, parity = (10, 3) if config['mode'] == 'fec' else (0, 0)
            args = ['--listen-host', '127.0.0.1', '--listen', str(node['listen_port']),
                    '--wg', endpoint('127.0.0.1', node['wg_port']), '--kcp-port', str(node['kcp_port']),
                    '--peer', endpoint(peer['ip'], peer.get('advertised_kcp_port', peer['kcp_port'])), '--conv', str(conv), '--crypt', 'aes',
                    '--datashard', str(data), '--parityshard', str(parity), '--mtu', str(mtu),
                    '--sndwnd', str(window), '--rcvwnd', str(window), '--send-queue-bytes', str(budget)]
            wrapper = '#!/bin/sh\nset -eu\nkey=$(cat ' + shlex.quote(installed + '/key') + ')\nexec ' + \
                      shlex.quote(installed + '/kcpfwd') + ' ' + shlex.join(args) + ' --key "$key"\n'
            if node['os'] == 'linux':
                service = (f'# {MARKER}\n[Unit]\nDescription=Polar fixed KCP hub\nWants=network-online.target\n'
                           f'After=network-online.target\n\n[Service]\nType=simple\nUser={node["user"]}\n'
                           f'ExecStart={installed}/run\nRestart=always\nRestartSec=1s\nKillMode=control-group\n'
                           'TimeoutStopSec=10s\nUMask=0077\nNoNewPrivileges=true\n'
                           'StandardOutput=journal\nStandardError=journal\n\n[Install]\nWantedBy=multi-user.target\n').encode()
            else:
                service = plistlib.dumps({'Label': LABEL, 'ProgramArguments': [installed + '/run'],
                    'UserName': node['user'], 'RunAtLoad': True, 'KeepAlive': True, 'ThrottleInterval': 1,
                    'Umask': 0o077, 'StandardOutPath': ROOT + '/logs/forwarder.log',
                    'StandardErrorPath': ROOT + '/logs/forwarder.log'}, sort_keys=True)
                service = service.replace(b'<plist version=', ('<!-- ' + MARKER + ' -->\n<plist version=').encode(), 1)
            settings = '\n'.join([node['os'], node['arch'], node['user'], release,
                                  str(node['listen_port']), str(node['kcp_port'])]) + '\n'
            contents = {'kcpfwd': binary, 'run': wrapper.encode(), 'key': key + b'\n',
                        'service': service, 'settings': settings.encode(), 'manage-fixed-hub.sh': installer}
            for name, body in contents.items():
                path = directory / name
                path.write_bytes(body)
                path.chmod(0o700 if name in ('kcpfwd', 'run', 'manage-fixed-hub.sh') else 0o600)
            sums = ''.join(hashlib.sha256(body).hexdigest() + '  ' + name + '\n' for name, body in contents.items())
            (directory / 'SHA256SUMS').write_text(sums)
            (directory / 'SHA256SUMS').chmod(0o600)
            archive = output / (node['name'] + '.tar.gz')
            with tarfile.open(archive, 'w:gz') as tar:
                for path in sorted(directory.iterdir()):
                    tar.add(path, arcname=node['name'] + '/' + path.name, recursive=False)
            archive.chmod(0o600)
            archive = output / (node['name'] + '.zip')
            with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as zipped:
                for path in sorted(directory.iterdir()):
                    zipped.write(path, arcname=node['name'] + '/' + path.name)
            archive.chmod(0o600)
            plan['nodes'].append({'name': node['name'], 'os': node['os'], 'ip': node['ip'], 'user': node['user'],
                'binary_sha256': node['sha256'], 'args_without_key': args, 'package': str(archive),
                'package_sha256': hashlib.sha256(archive.read_bytes()).hexdigest()})
        (output / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
        (output / 'plan.json').chmod(0o600)
    except BaseException:
        # All mutation is confined to this newly-created output directory.
        shutil.rmtree(output)
        raise
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True, help='paths inside config are relative to current working directory')
    parser.add_argument('--key-file', type=Path, required=True)
    parser.add_argument('--release', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        plan = build(args.config, args.key_file, args.output, args.release)
    except (ValueError, KeyError, OSError, tarfile.TarError, UnicodeError) as error:
        parser.exit(2, str(error) + '\n')
    print(json.dumps({'state': plan['state'], 'release': plan['release'], 'plan': str(args.output / 'plan.json')}))


if __name__ == '__main__':
    main()
