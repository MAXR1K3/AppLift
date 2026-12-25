# Privileged helper protocol v1 (implementation contract)

## Scope

The user must trust the running, locally built AppLift main executable; compromise of that running process is outside this contract. The GUI remains an ordinary user process. Its only elevated entry point is a fixed bootstrap generated in memory from typed operation arguments and an embedded compressed helper with compile-time SHA-256. No user-supplied script, runtime helper path or shell fragment is accepted. A memory pipe carries the script to osascript. The root shell uses env -i, fixed absolute system utilities, LC_ALL=C, cwd /, a file-size limit, ACL-cleared root-only temporary directory, exact decompressed size and SHA verification before executing the helper. It never executes a helper by a user-writable path, and never runs xattr/codesign on a user-writable source path.

Helper binary: `AppLiftPrivileged`, Objective-C/C, Foundation + Darwin only, no third-party dependencies. Production source: `NativeHelper/main.m`.

## Production CLI

```
AppLiftPrivileged --operation bypass|resign --target /Applications/.../Name.app --expected-device D --expected-inode I --expected-parent-device D --expected-parent-inode I --request-id UUID
AppLiftPrivileged --self-test --request-id UUID
```

- effective UID must be 0 in production. Unknown/missing/duplicate options are rejected before modifications.
- Only two operations. Target must be a direct or nested child under `/Applications/`, end in `.app`, and contain no empty, dot, dotdot, NUL or symlinked directory components. `/System`, arbitrary scripts, arbitrary executables and arbitrary output destinations are not accepted.
- Open root and /Applications with descriptor-relative, O_NOFOLLOW directory traversal; pin the final parent FD and source app FD. Validate caller-captured source AND parent device/inode immediately. Caller identities are constraints, not authority to access arbitrary paths.
- `/Users/Shared` must be the real root-owned sticky directory, reached without following symlinks. Create a fresh root-owned 0700 workspace there (sticky parent protects its name from unprivileged rename). Verify workspace and target parent are on the same filesystem before preparing a commit. Cross-filesystem target fails closed.

## Transaction

1. Capture source metadata manifest through pinned FDs; reject devices, FIFOs, sockets and unsupported nodes. Copy using openat/fstatat(O_NOFOLLOW) plus fcopyfile into `Backup.app` in the protected workspace. Never use a privileged recursive path tool on the untrusted source. Verify source file and directory identities/size/mtime/ctime remain unchanged across copying and manifest revalidation.
2. Symlinks are copied as symlinks, not traversed. In the protected backup, resolve all symlinks and require that each resolves to an existing object strictly inside that backup. Absolute or escaping/dangling links fail before any external command. Hard-linked source files must become independent destination files.
3. Validate copied app structure (Contents/Info.plist, executable inside bundle); use the same descriptor-relative copier from protected Backup.app to protected Prepared.app. Keep Backup.app untouched. Copy data, preserve original UID/GID and ordinary POSIX modes, reject special permission bits and nonempty source ACLs. Copy only explicitly supported xattrs (quarantine, ResourceFork, FinderInfo, TextEncoding, com.apple.cs.*); do not mint rootless/MACL/provenance policy attributes on root-created copies. Unknown xattrs fail before commit rather than silently changing app-specific data.
4. Execute fixed system commands with a clean environment and cwd /:
   - bypass: `/usr/bin/xattr -rd com.apple.quarantine <protected Prepared.app>`
   - resign: `/usr/bin/codesign --force --deep --sign - <protected Prepared.app>`
   - verify bypass recursively via no-follow xattr reads; verify resign via codesign --verify --deep --strict.
5. Revalidate the source manifest through source FD and final name/parent identities adjacent to commit. Journal and fsync commit intent before exchange.
6. Atomically exchange the protected Prepared.app entry with the final target name using renameatx_np(..., RENAME_SWAP), both relative to pinned parent FDs. No unlink/overwrite fallback. Keep the displaced entry and the untouched Backup.app. If displaced dev/inode or the published name identity differs from expectations, mark conflict; do not delete or blindly roll back either object.
7. Flush prepared files/directories, commit intent, target parent and workspace before/after exchange. Record committed/conflicted result and fsync. Workspace, Backup, Displaced, command logs and full private receipt remain root-owned 0700/0600 even after completion. Publish only a separate root-owned 0755 AppLiftReceipt-UUID directory containing a 0644 minimal receipt (nonce/status/commit flag/SHA-256 of the full canonical JSON), not application data or logs. Never recursively delete backups, displaced objects or unknown artifacts. Failures retain workspace and journal. Crash states are not auto-rolled-back or called success.

## Output

stdout: JSON lines only. May emit a `started` event with workspace early; final line is a JSON result:

```
{"protocol":1,"request_id":"...","status":"applied|failed|conflict","operation":"bypass|resign|self-test","effective_uid":0,"target":"...","session":"...","backup":".../Backup.app","displaced":".../Prepared.app","committed":true,"original_identity_match":true,"quarantine_verified":true,"signature_verified":false,"message":"..."}
```

Set all booleans explicitly. Also include receipt_path, published_device and published_inode. Nonzero exit on failed/conflict; exit zero only after verified applied. Do not log passwords. The main app reads the exact public receipt with no-follow descriptor opens, checks root ownership/mode/link count and the hash of the canonical full result, then verifies the installed target identity for normal operations. It does not need to read private backup contents. The bootstrap transmits the helper's real exit status separately so AppleScript does not discard structured failed/conflict output. The safe self-test uses private fixtures; its result is verified by root code and the independently readable digest receipt, not by unprivileged traversal of root-private fixture paths.

## Non-root test mode

A separately compiled `-DAPPLIFT_TESTING=1` binary can accept `--sandbox-root <scratch dir>` and use `<sandbox>/Applications` plus `<sandbox>/Shared`. This mode is allowed ONLY when euid != 0, never in production. Fault injection flags are test-build-only; test at least source replacement, nested source mutation, rename failure, before/after exchange interruption, and mismatched displaced identity. Test no outside sentinels are modified and all displaced/backup objects remain discoverable. Production rejects test flags even when invoked as root.

## Production self-test

`--self-test` accepts no target and no caller-controlled filesystem root. It creates its own root-owned workspace and an internal Applications fixture, constructs a minimal app around a copy of /usr/bin/true, and exercises the SAME transaction code for bypass and resign (no existing user app changes). Return effective_uid and explicit self-test result fields. GUI verification must wait for the user to personally complete the macOS authorization dialog.

## Boundaries

Atomic namespace exchange is not a conditional compare-and-swap. A writer who already has rename authority on the pinned target parent can race the final name. Such an exchange is explicitly a preserved conflict, not an applied operation or automatic rollback: no unknown entry is deleted or recursively modified, and the original consistent copy remains private. The helper does not gain authority to traverse arbitrary replacement links, write outside the pinned namespace, or create root setuid executables. This is not a guarantee that a concurrent writer cannot temporarily cause the selected name to contain the prepared app. Protected staging prevents an unprivileged writer from redirecting elevated xattr/codesign. It does not certify application code as benign or guarantee post-publication immutability. GitHub Actions builds use ad-hoc signing and are not notarized.
