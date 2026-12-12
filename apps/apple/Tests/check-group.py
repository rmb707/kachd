"""Exercise five independent native clients against a disposable loopback Kachd server."""

import argparse
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import tempfile

APPLE = Path(__file__).resolve().parents[1]
ORIGIN = 'http://127.0.0.1:18665'


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def build(work):
    lib = APPLE / 'Frameworks/KachdCore.xcframework/macos-arm64'
    binary = work / 'GroupDevice'
    subprocess.run(['xcrun', 'clang', '-Wall', '-Wextra', '-Werror', '-I', lib / 'Headers',
                    APPLE / 'Tests/GroupDevice.c', lib / 'libkachd_ffi.a', '-lresolv', '-lsqlite3',
                    '-framework', 'Security', '-framework', 'SystemConfiguration',
                    '-framework', 'CoreFoundation', '-o', binary], check=True)
    return binary


class Device:
    def __init__(self, stack, binary, name, account=None):
        self.binary = binary
        self.name = name
        self.key = base64.b64encode(secrets.token_bytes(32)).decode()
        self.directory = binary.parent / name
        self.directory.mkdir()
        self.start(stack)
        request = {'deviceName': name, 'platform': 'macos'}
        if account is None:
            self.username = 'qa' + secrets.token_hex(6)
            self.password = secrets.token_urlsafe(24)
            session = self.call('register', request=dict(request, username=self.username,
                                email=self.username + '@example.invalid', displayName=name, password=self.password))
        else:
            session = self.call('login', request=dict(request, identifier=account.username, password=account.password))
            require(session['user']['id'] == account.user, 'sibling account mismatch')
        self.user = session['user']['id']
        self.token = session['token']
        self.call('mls_enroll_device', device_name=name, platform='macos')
        self.code = self.call('mls_device_code')

    def start(self, stack):
        self.process = subprocess.Popen([self.binary], cwd=self.directory, env={'HOME': str(self.directory)},
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        stack.callback(self.stop, self.process)
        self.call('configure_instance', base_url=ORIGIN, storage_dir=str(self.directory), storage_key_b64=self.key)

    @staticmethod
    def stop(process):
        if process.stdin.closed:
            return
        process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stdout.close()
        require(process.returncode == 0, 'device did not exit cleanly')

    def restart(self, stack):
        self.stop(self.process)
        self.start(stack)
        user = self.call('restore_session', base_url=ORIGIN, token=self.token)['user']
        require(user['id'] == self.user and self.call('mls_device_code') == self.code, 'lost device after restart')

    def call(self, op, reject=False, **fields):
        # No account secrets, device codes, plaintext, or transfer words in argv or logs.
        self.process.stdin.write(json.dumps(dict(fields, op=op)).encode() + b'\n')
        self.process.stdin.flush()
        require(select.select([self.process.stdout], [], [], 30)[0], op + ' timed out')
        result = json.loads(self.process.stdout.readline())
        code = (result.get('error') or {}).get('code')
        if reject:
            require(result['ok'] is False and code == 'invalid_input', op + ' did not reject invalid input')
            return
        require(result['ok'] is True, f'{self.name}: {op} failed ({code})')
        return result.get('data')

    def send(self, chat, text, **options):
        return self.call('send_dm_message', conversation_id=chat, content=text, **options)

    def check(self, chat, state, texts, hidden=0):
        self.call('mls_sync_inbox')
        page = self.call('list_dm_messages', conversation_id=chat)
        require(page['mlsState'] == state, self.name + ': unexpected membership')
        items = page['items']
        readable = [row['content'] for row in items if row['content']]
        opaque = [row for row in items if not row['content'] and row.get('ciphertextB64')]
        require(len(items) == len(texts) + hidden and len(opaque) == hidden and sorted(readable) == sorted(texts),
                self.name + ': unexpected history or duplicate message')


def group(stack, binary):
    alice, bob, carol = [Device(stack, binary, name) for name in ('Alice', 'Bob', 'Carol')]
    dm = alice.call('create_dm', request={'peerUserId': bob.user})['id']
    alice.send(dm, 'Other conversation')
    chat = alice.call('create_group_dm', request={'name': 'Weekend plans', 'memberUserIds': [bob.user, carol.user]})
    require(chat['kind'] == 'group' and chat['encryptionMode'] == 'openmls-v1', 'expected an encrypted group')
    chat = chat['id']
    first = alice.send(chat, 'Meet by the lake')
    carol.send(chat, 'See you there', reply_to_id=first['id'])
    bob.check(chat, 'ready', ['Meet by the lake', 'See you there'])
    return alice, bob, carol, chat, dm


def check_pages(stack, writer, reader, peer, sibling, chat, dm, expected):
    # The timeline uses pages of 50; export and import walk pages of 100.
    # A new arrival must not shift a previously issued continuation.
    for index in range(103 - len(expected)):
        text = f'Page row {index}'
        writer.send(chat, text)
        expected.append(text)

    def page(device, cursor=None):
        return device.call('list_dm_messages', conversation_id=chat, cursor=cursor)

    def timeline(device, first, messages, membership):
        rows = []
        batch = first
        for offset in range(0, len(messages), 50):
            size = min(50, len(messages) - offset)
            require(batch['mlsState'] == membership and len(batch['items']) == size, 'unexpected page')
            rows.extend(batch['items'])
            more = len(rows) < len(messages)
            require(batch['has_more'] == more == bool(batch.get('next_cursor')), 'bad continuation')
            if more:
                batch = page(device, batch['next_cursor'])
        require(len({row['id'] for row in rows}) == len(messages), 'duplicate timeline row')
        require([row['content'] for row in rows] == messages[::-1], 'gap or wrong message order')
        require(rows[-2]['replyToId'] == rows[-1]['id'], 'lost reply relationship')
        return rows

    first = page(reader)
    peer.send(chat, 'Arrived during pagination')
    timeline(reader, first, expected, 'ready')
    expected.append('Arrived during pagination')
    reader.restart(stack)
    rows = timeline(reader, page(reader), expected, 'ready')
    print('PASS stable three-page cursor during arrival; 104 messages and reply intact after restart')

    def mark(row):
        reader.call('mark_conversation_read', conversation_id=chat, last_read_message_id=row['id'])

    def unread(count):
        chats = reader.call('list_conversations')
        counts = {item['id']: item['unreadCount'] for item in chats}
        require(counts[chat] == count and counts[dm] == 1, 'read state crossed chat or cursor boundary')

    mark(rows[1])
    unread(1)
    mark(rows[-1])
    unread(1)
    mark(rows[0])
    unread(0)
    print('PASS partial and stale reads preserve the newest message and unrelated direct chat')

    export = reader.call('mls_export_history', conversation_id=chat)
    require(export['count'] == len(expected), 'truncated multi-page export')
    fields = dict(conversation_id=chat, file_b64=export['fileB64'], words=export['words'])
    require(sibling.call('mls_import_history', **fields)['inserted'] == len(expected), 'partial import')
    sibling.restart(stack)
    require(sibling.call('mls_import_history', **fields)['inserted'] == 0, 'duplicate multi-page restore')
    timeline(sibling, page(sibling), expected, 'not_member')
    sibling.send(chat, 'Not admitted by restore', reject=True)
    sibling.check(dm, 'not_member', [], hidden=1)
    print('PASS two-page transfer, read-only after retry and restart; other DM remains sealed')


def run(stack, binary):
    alice, bob, carol, chat, dm = group(stack, binary)
    new = Device(stack, binary, 'Phone', bob)
    other = Device(stack, binary, 'Tablet', bob)
    new.check(chat, 'not_member', [], hidden=2)
    new.send(chat, 'Not approved', reject=True)
    print('PASS existing encrypted group; new device cannot read or send')
    approve = 'mls_approve_device'
    bad = new.code[:-1] + ('0' if new.code[-1] != '0' else '1')
    for code in (alice.code, bob.code, bad, new.code[:-1]):
        bob.call(approve, conversation_id=chat, device_code=code, reject=True)
    new.call(approve, conversation_id=chat, device_code=other.code, reject=True)
    new.check(chat, 'not_member', [], hidden=2)
    print('PASS wrong account, self, incorrect fingerprint, truncated code and nonmember approval rejected')
    export = bob.call('mls_export_history', conversation_id=chat)
    history = ['Meet by the lake', 'See you there']
    words = export['words']
    raw = base64.b64decode(export['fileB64'], validate=True)
    require(export['count'] == 2 and len(words.split()) == 24 and raw, 'invalid transfer')
    require(not any(value.encode() in raw for value in [*history, words, bob.token]), 'transfer leaked private data')
    restore = 'mls_import_history'
    fields = dict(conversation_id=chat, file_b64=export['fileB64'], words=words)
    alternate = bob.call('mls_export_history', conversation_id=chat)
    new.call(restore, **dict(fields, words=alternate['words']), reject=True)
    new.call(restore, **dict(fields, file_b64=base64.b64encode(raw[:-1]).decode()), reject=True)
    new.call(restore, **dict(fields, conversation_id=dm), reject=True)
    alice.call(restore, **fields, reject=True)
    new.check(chat, 'not_member', [], hidden=2)
    print('PASS wrong words, truncated file, wrong conversation and wrong account rejected without partial import')
    require(new.call(restore, **fields)['inserted'] == 2, 'expected two restored rows')
    new.restart(stack)
    require(new.call(restore, **fields)['inserted'] == 0, 'duplicate import after restart')
    new.check(chat, 'not_member', history)
    new.send(chat, 'Still not approved', reject=True)
    print('PASS history survives process restart and retry, without granting send access')
    alice.send(chat, 'Before admission')
    new.check(chat, 'not_member', history, hidden=1)
    for _ in range(2):
        require(bob.call(approve, conversation_id=chat, device_code=new.code)['approved'], 'approval failed')
        bob.restart(stack)
    new.check(chat, 'ready', history, hidden=1)
    new.restart(stack)
    new.check(chat, 'ready', history, hidden=1)
    new.send(chat, 'From phone')
    carol.send(chat, 'Welcome back')
    future = ['From phone', 'Welcome back']
    full_history = history + ['Before admission'] + future
    for member in (alice, bob, carol):
        member.check(chat, 'ready', full_history)
    new.check(chat, 'ready', history + future, hidden=1)
    print('PASS repeated approval, process restarts, two-way future traffic and pre-approval ciphertext boundary')
    other.check(chat, 'not_member', [], hidden=5)
    other.send(chat, 'Not the chosen device', reject=True)
    new.check(dm, 'not_member', [], hidden=1)
    new.send(dm, 'Not the chosen chat', reject=True)
    print('PASS unchosen sibling and separate direct chat remain excluded')
    check_pages(stack, alice, bob, carol, other, chat, dm, full_history.copy())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable', required=True, action='store_true',
                        help='confirm loopback port 18665 is disposable; discard its database after the run')
    parser.parse_args()
    os.umask(0o077)
    target = APPLE.parents[1] / 'rust/target'
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target) as scratch, ExitStack() as clients:
        run(clients, build(Path(scratch)))
