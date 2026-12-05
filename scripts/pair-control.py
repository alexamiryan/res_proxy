#!/usr/bin/env python3
"""Pair public client certificates using an authorized ADB connection. No private key leaves the server."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--serial', required=True, help='ADB transport serial')
s = p.add_subparsers(dest='action', required=True)
pair = s.add_parser('pair')
pair.add_argument('certificate', type=Path)
pair.add_argument('--role', choices=['read', 'control'], default='read')
unpair = s.add_parser('unpair')
unpair.add_argument('fingerprint')
export = s.add_parser('export-server')
export.add_argument('destination', type=Path)
a = p.parse_args()
adb = ['adb', '-s', a.serial]
user = subprocess.check_output(adb + ['shell', 'am get-current-user'], text=True).strip()
if not user.isdigit():
    raise SystemExit('Cannot identify foreground Android user')

def run(*args, data=None, check=True):
    command = shlex.join(['run-as', 'dev.resproxy', '--user', user, *args])
    return subprocess.run(adb + ['exec-out', command], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=check)

if a.action == 'export-server':
    raw = run('cat', 'files/tailnet/control-server.pem').stdout
    if b'BEGIN CERTIFICATE' not in raw:
        raise SystemExit('No server certificate: pair a client, enable Tailnet, then turn on Enable RPC at the bottom of Settings')
    a.destination.write_bytes(raw)
    print(f'Public device certificate written to {a.destination}')
else:
    existing = run('cat', 'files/tailnet/control-clients.json', check=False)
    if existing.returncode and b'No such file' not in existing.stderr + existing.stdout:
        raise SystemExit('Cannot read policy; verify debug build, foreground user and ADB authorization')
    policy = json.loads(existing.stdout) if existing.returncode == 0 else {'clients': []}
    if a.action == 'pair':
        der = subprocess.check_output(['openssl', 'x509', '-in', str(a.certificate), '-outform', 'DER'])
        fingerprint = hashlib.sha256(der).hexdigest()
    else:
        fingerprint = a.fingerprint
        if len(fingerprint) != 64 or any(c not in '0123456789abcdef' for c in fingerprint):
            raise SystemExit('Expected lowercase certificate DER SHA-256 fingerprint')
    clients = [c for c in policy['clients'] if c['sha256'] != fingerprint]
    if a.action == 'pair':
        clients.append({'sha256': fingerprint, 'role': a.role})
    payload = json.dumps({'clients': clients}).encode()
    run('sh', '-c', 'umask 077; mkdir -p files/tailnet && cat > files/tailnet/control-clients.json.tmp && mv files/tailnet/control-clients.json.tmp files/tailnet/control-clients.json', data=payload)
    print(f'{a.action}: {fingerprint} (Android user {user})')
    print('Turn on Enable RPC at the bottom of Settings with Tailnet enabled to start the listener. Pairing alone never enables RPC. Existing listeners reload policy immediately.')
