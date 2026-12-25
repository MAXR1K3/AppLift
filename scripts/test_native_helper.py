#!/usr/bin/env python3
"""Real non-root integration/fault tests; never authorize or edit /Applications."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = Path(os.environ.get('APPLIFT_TEST_TMPDIR', ROOT/'.build/native-tests'))
BUILD = SCRATCH/'applift-native-helper-tests-04'
TEST = BUILD/'AppLiftPrivileged.testing'
PRODUCTION = BUILD/'AppLiftPrivileged.production'

def command(*args, check=True):
    return subprocess.run([str(x) for x in args], text=True, capture_output=True, check=check)

def build():
    if os.geteuid() == 0:
        raise RuntimeError('These tests must not run as root')
    BUILD.mkdir(parents=True, exist_ok=True)
    for binary, flags in [(TEST, ['-DAPPLIFT_TESTING=1']), (PRODUCTION, [])]:
        command('xcrun', 'clang', '-fobjc-arc', '-O2', '-Wall', '-Wextra', '-Werror',
                '-mmacosx-version-min=14.0', *flags, '-framework', 'Foundation', ROOT/'NativeHelper/main.m', '-o', binary)

class NativeHelperTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.root = Path(self.temp.name)
        (self.root/'Applications').mkdir()
        (self.root/'Shared').mkdir()
        (self.root/'Shared').chmod(0o1777)
        self.app = self.root/'Applications'/"Sample 'quoted'.app"
        (self.app/'Contents/MacOS').mkdir(parents=True)
        (self.app/'Contents/Resources').mkdir()
        (self.app/'Contents/Info.plist').write_bytes(plistlib.dumps({
            'CFBundleIdentifier': 'local.applift.native-test', 'CFBundleExecutable': 'Demo', 'CFBundlePackageType': 'APPL'}))
        self.exe = self.app/'Contents/MacOS/Demo'
        shutil.copyfile('/usr/bin/true', self.exe)
        self.exe.chmod(0o755)
        self.initial = self.exe.read_bytes()
        command('/usr/bin/xattr', '-w', 'com.apple.quarantine', '0083;00000000;Test;', self.app)
        self.original_inode = self.app.stat().st_ino

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, operation='bypass', target=None, fault=None, extra=(), expect=0):
        target = target or self.app
        s, p = self.app.stat(), self.app.parent.stat()
        args = [TEST, '--operation', operation, '--target', target, '--sandbox-root', self.root,
                '--expected-device', s.st_dev, '--expected-inode', s.st_ino,
                '--expected-parent-device', p.st_dev, '--expected-parent-inode', p.st_ino,
                '--request-id', str(uuid.uuid4())]
        if fault:
            args += ['--fault', fault]
        for index in range(0, len(extra), 2):
            key, value = extra[index:index+2]
            if key in args:
                args[args.index(key)+1] = value
            else:
                args += [key, value]
        out = command(*args, check=False)
        self.assertEqual(out.returncode, expect, out.stdout+'\n'+out.stderr)
        records = [json.loads(line) for line in out.stdout.splitlines() if line.startswith('{')]
        self.assertTrue(records, out.stdout+out.stderr)
        return records, out

    def verify_receipts(self, result, out):
        private = Path(result['session'])
        self.assertEqual(private.stat().st_mode & 0o777, 0o700)
        self.assertEqual(json.loads((private/'receipt.json').read_text()), result)
        public = Path(result['receipt_path'])
        self.assertEqual(public.parent.stat().st_mode & 0o777, 0o755)
        self.assertEqual(public.stat().st_mode & 0o777, 0o644)
        self.assertEqual(public.stat().st_nlink, 1)
        receipt = json.loads(public.read_text())
        raw = out.stdout.splitlines()[-1].encode()
        self.assertEqual(receipt['result_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertNotIn('target', receipt)
        self.assertNotIn('backup', receipt)
        self.assertNotIn('message', receipt)

    def test_bypass_copies_quarantine_then_removes_only_prepared(self):
        records, out = self.invoke()
        r = records[-1]
        self.assertEqual(r['status'], 'applied')
        self.assertTrue(r['committed'] and r['quarantine_verified'] and r['original_identity_match'])
        self.assertFalse(r['signature_verified'])
        self.assertNotEqual(self.app.stat().st_ino, self.original_inode)
        self.assertEqual(self.app.stat().st_ino, r['published_inode'])
        self.assertEqual(self.exe.read_bytes(), self.initial)
        self.assertEqual(command('/usr/bin/xattr', '-p', 'com.apple.quarantine', self.app, check=False).returncode, 1)
        for name in ['Backup.app', 'Prepared.app']:
            self.assertEqual(command('/usr/bin/xattr', '-p', 'com.apple.quarantine', Path(r['session'])/name, check=False).returncode, 0)
        self.assertEqual((Path(r['displaced'])).stat().st_ino, self.original_inode)
        self.verify_receipts(r, out)

    def test_resign_is_adhoc_and_preserves_quarantine(self):
        records, out = self.invoke('resign')
        r = records[-1]
        self.assertTrue(r['signature_verified'])
        self.assertFalse(r['quarantine_verified'])
        command('/usr/bin/codesign', '--verify', '--deep', '--strict', self.app)
        self.assertIn('Signature=adhoc', command('/usr/bin/codesign', '-d', '--verbose=2', self.app).stderr)
        self.assertEqual(command('/usr/bin/xattr', '-p', 'com.apple.quarantine', self.app, check=False).returncode, 0)
        self.verify_receipts(r, out)

    def test_external_link_never_touches_sentinel(self):
        sentinel = self.root/'outside'
        sentinel.write_text('untouched')
        command('/usr/bin/xattr', '-w', 'com.apple.quarantine', '0083;00000000;Test;', sentinel)
        (self.app/'Contents/Resources/out').symlink_to(sentinel)
        records, _ = self.invoke(expect=1)
        self.assertFalse(records[-1]['committed'])
        self.assertEqual(sentinel.read_text(), 'untouched')
        self.assertEqual(command('/usr/bin/xattr', '-p', 'com.apple.quarantine', sentinel, check=False).returncode, 0)
        self.assertEqual(self.app.stat().st_ino, self.original_inode)

    def test_relative_internal_link_is_supported(self):
        resource = self.app/'Contents/Resources/data'
        resource.write_text('data')
        (self.app/'Contents/Resources/link').symlink_to('data')
        r, _ = self.invoke()
        self.assertEqual(r[-1]['status'], 'applied')
        self.assertTrue((self.app/'Contents/Resources/link').is_symlink())
        self.assertEqual((self.app/'Contents/Resources/link').read_text(), 'data')

    def test_parent_symlink_is_rejected(self):
        (self.root/'Applications/Alias').symlink_to(self.app.parent, target_is_directory=True)
        r, _ = self.invoke(target=self.root/'Applications/Alias'/self.app.name, expect=1)
        self.assertFalse(r[-1]['committed'])

    def test_top_symlink_is_rejected(self):
        link = self.root/'Applications/Alias.app'
        link.symlink_to(self.app, target_is_directory=True)
        r, _ = self.invoke(target=link, expect=1)
        self.assertFalse(r[-1]['committed'])

    def test_fifo_is_rejected_without_blocking(self):
        os.mkfifo(self.app/'Contents/Resources/pipe')
        r, _ = self.invoke(expect=1)
        self.assertFalse(r[-1]['committed'])
        self.assertIn('FIFO', r[-1]['message'])

    def test_setuid_is_rejected(self):
        self.exe.chmod(0o4755)
        r, _ = self.invoke(expect=1)
        self.assertFalse(r[-1]['committed'])
        self.assertEqual(self.app.stat().st_ino, self.original_inode)

    def test_unknown_metadata_is_not_minted_as_root(self):
        command('/usr/bin/xattr', '-w', 'local.unreviewed.policy', 'not-copied', self.exe)
        r, _ = self.invoke(expect=1)
        self.assertFalse(r[-1]['committed'])
        self.assertIn('unsupported extended attribute', r[-1]['message'])

    def test_hardlinks_become_independent_files(self):
        outside = self.root/'shared-data'
        outside.write_text('original')
        linked = self.app/'Contents/Resources/data'
        os.link(outside, linked)
        r, _ = self.invoke()
        self.assertEqual(r[-1]['status'], 'applied')
        new = self.app/'Contents/Resources/data'
        self.assertNotEqual(new.stat().st_ino, outside.stat().st_ino)
        new.write_text('new')
        self.assertEqual(outside.read_text(), 'original')

    def test_nested_mutation_is_detected(self):
        r, _ = self.invoke(fault='nested-mutation', expect=1)
        self.assertFalse(r[-1]['committed'])
        self.assertEqual(self.app.stat().st_ino, self.original_inode)
        self.assertIn('changed before commit', r[-1]['message'])

    def test_source_replacement_preserves_both(self):
        r, _ = self.invoke(fault='replace-source', expect=1)
        self.assertFalse(r[-1]['committed'])
        self.assertTrue(self.app.with_name(self.app.name+'.raced').exists())
        self.assertTrue(Path(r[-1]['backup']).exists())

    def test_identity_mismatch_fails_before_workspace(self):
        r, _ = self.invoke(extra=['--expected-inode', '1'], expect=1)
        self.assertFalse(r[-1]['committed'])
        self.assertEqual(self.app.stat().st_ino, self.original_inode)

    def test_rename_failure_does_not_modify_target(self):
        r, _ = self.invoke(fault='rename-failure', expect=1)
        self.assertFalse(r[-1]['committed'])
        self.assertEqual(self.app.stat().st_ino, self.original_inode)
        self.assertTrue(Path(r[-1]['backup']).exists())

    def test_postcheck_conflict_preserves_unknown_displaced_object(self):
        r, _ = self.invoke(fault='postcheck-race', expect=1)
        final = r[-1]
        self.assertEqual(final['status'], 'conflict')
        self.assertTrue(final['committed'])
        self.assertFalse(final['original_identity_match'])
        self.assertTrue(Path(final['displaced']).is_dir())
        self.assertTrue(self.app.with_name(self.app.name+'.raced').exists())
        self.assertEqual((Path(final['backup'])/'Contents/MacOS/Demo').read_bytes(), self.initial)

    def test_crash_before_swap_retains_intent_and_original(self):
        r, _ = self.invoke(fault='before-swap', expect=77)
        session = Path(r[-1]['session'])
        self.assertEqual(self.app.stat().st_ino, self.original_inode)
        self.assertEqual(json.loads((session/'journal.json').read_text())['phase'], 'commit-intent')
        self.assertTrue((session/'Prepared.app').exists() and (session/'Backup.app').exists())

    def test_crash_after_swap_retains_displaced_original(self):
        r, _ = self.invoke(fault='after-swap', expect=77)
        session = Path(r[-1]['session'])
        self.assertNotEqual(self.app.stat().st_ino, self.original_inode)
        self.assertEqual((session/'Prepared.app').stat().st_ino, self.original_inode)
        self.assertEqual(json.loads((session/'journal.json').read_text())['phase'], 'commit-intent')
        self.assertTrue((session/'Backup.app').exists())

    def test_production_has_no_testing_authority(self):
        self.assertNotIn(b'--sandbox-root', PRODUCTION.read_bytes())
        self.assertNotIn(b'--fault', PRODUCTION.read_bytes())
        p = command(PRODUCTION, '--operation', 'bypass', '--target', self.app, '--sandbox-root', self.root,
                    '--request-id', str(uuid.uuid4()), check=False)
        self.assertEqual(p.returncode, 1)
        self.assertFalse(json.loads(p.stdout.splitlines()[-1])['committed'])

    def test_selftest_rejects_external_target_arguments(self):
        p = command(PRODUCTION, '--self-test', '--target', self.app, '--request-id', str(uuid.uuid4()), check=False)
        self.assertEqual(p.returncode, 1)
        self.assertFalse(json.loads(p.stdout.splitlines()[-1])['committed'])

if __name__ == '__main__':
    build()
    unittest.main(verbosity=2)
