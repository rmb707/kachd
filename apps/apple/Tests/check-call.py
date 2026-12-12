"""Create a disposable DM call and exercise the built Swift client on loopback only."""

import argparse
import json
import secrets
import subprocess
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / 'rust/target/apple-call-check'
API = 'http://127.0.0.1:18665/api/v1/'


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError('Unexpected redirect from disposable service')


http = build_opener(ProxyHandler({}), NoRedirect())


def post(path, body, session=None):
    headers = {'Content-Type': 'application/json'}
    if session:
        headers['Authorization'] = 'Bearer ' + session
    with http.open(Request(API + path, json.dumps(body).encode(), headers), timeout=8) as response:
        return json.load(response)['data']


def register():
    name = 'qa' + secrets.token_hex(6)
    return post('auth/register', {'username': name, 'email': name + '@example.invalid',
                                  'password': secrets.token_urlsafe(24)})


def reject(request, session, status):
    try:
        post('livekit/token', request, session)
    except HTTPError as exc:
        if exc.code == status:
            print(f'PASS access denied ({status})', flush=True)
            return
        raise
    raise RuntimeError('An unauthorized media join succeeded')


def run(relay):
    binary = TARGET / 'KachdMediaCheck'
    if not binary.is_file():
        raise RuntimeError('Build the Apple call check first')
    output = Path(tempfile.mkdtemp(prefix='frames-', dir=TARGET))
    caller, peer, other = register(), register(), register()
    conversation = post('conversations', {'peerUserId': peer['user']['id']}, caller['token'])
    call = post('dm-calls', {'conversationId': conversation['id'], 'video': True}, caller['token'])
    path = 'dm-calls/' + call['id']
    request = {'roomKind': 'dm_call', 'targetId': call['id']}
    try:
        if not call['video'] or call['status'] != 'ringing' or post(path + '/accept', {}, peer['token'])['status'] != 'active':
            raise RuntimeError('Expected a video invitation and acceptance')
        print('PASS video call accepted', flush=True)
        reject(request, other['token'], 404)
        grants = [post('livekit/token', request, account['token']) for account in (caller, peer)]
        if any(item['url'] != 'ws://127.0.0.1:18780' or item['roomName'] != call['roomName'] for item in grants):
            raise RuntimeError('Unexpected media origin or room')
        inputs = [item['token'] for item in grants]
        if relay:
            import sys
            password = sys.stdin.readline().strip()
            if not password:
                raise RuntimeError('Relay mode needs a disposable local TURN password on stdin')
            inputs.append(password)
        mode = 'relay' if relay else 'direct'
        result = subprocess.run([binary, mode, output], text=True, input=json.dumps(inputs),
                                capture_output=True, timeout=100, check=False)
        # Do not print SDK diagnostics, grant strings or response bodies.
        for line in result.stdout.splitlines():
            if line.startswith(('PASS ', 'FAIL ')):
                print(line, flush=True)
        result.check_returncode()
        for name in ('camera', 'window'):
            if not (output / f'{mode}-{name}.png').stat().st_size:
                raise RuntimeError('Missing decoded remote frame')
        print(f'Decoded frames: {output}', flush=True)
    finally:
        post(path + '/end', {}, caller['token'])
        reject(request, peer['token'], 409)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable', action='store_true', required=True,
                        help='confirm this local stack is disposable; test accounts remain until teardown')
    parser.add_argument('--relay', action='store_true')
    run(parser.parse_args().relay)
