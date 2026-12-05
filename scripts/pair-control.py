#!/usr/bin/env python3
"""Pair public client certificates using an authorized ADB connection. No private key leaves the server."""
import argparse
import base64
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

# `adb exec-out` exits 0 whatever the device command does, puts its stderr into stdout, and never closes the
# command's stdin. So every command here prints an end marker, the policy goes in the command line as base64,
# and the written policy is read back.
POLICY = 'files/tailnet/control-clients.json'
NO_POLICY = 'NO_POLICY_FILE'

def run(script):
    command = shlex.join(['run-as', 'dev.resproxy', '--user', user, 'sh', '-c', script])
    out = subprocess.run(adb + ['exec-out', command], stdout=subprocess.PIPE, check=True).stdout.decode(errors='replace')
    if out.startswith('run-as:'):
        raise SystemExit('run-as failed: verify the debug build, the foreground user and ADB authorization')
    return out

def read_policy():
    out = run(f'cat {POLICY} 2>/dev/null || echo {NO_POLICY}').strip()
    if out == NO_POLICY:
        return {'clients': []}
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        raise SystemExit('Cannot read the policy on the phone')

if a.action == 'export-server':
    raw = run('cat files/tailnet/control-server.pem 2>/dev/null').encode()
    if b'BEGIN CERTIFICATE' not in raw:
        raise SystemExit('No server certificate: pair a client, enable Tailnet, then turn on Enable RPC at the bottom of Settings')
    a.destination.write_bytes(raw)
    print(f'Public device certificate written to {a.destination}')
else:
    policy = read_policy()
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
    if clients:
        data = base64.b64encode(json.dumps({'clients': clients}).encode()).decode()
        script = f'umask 077; mkdir -p files/tailnet && echo {data} | base64 -d > {POLICY}.tmp && mv {POLICY}.tmp {POLICY} && echo POLICY_WRITTEN'
    else:
        # No policy means no listener at the next node start; an empty client list would be an invalid policy.
        script = f'rm -f {POLICY} && echo POLICY_WRITTEN'
    if run(script).strip() != 'POLICY_WRITTEN' or read_policy() != {'clients': clients}:
        raise SystemExit('The policy on the phone was not written')
    print(f'{a.action}: {fingerprint} (Android user {user})')
    print('Turn on Enable RPC at the bottom of Settings with Tailnet enabled to start the listener. Pairing alone never enables RPC. Existing listeners reload policy immediately.')
