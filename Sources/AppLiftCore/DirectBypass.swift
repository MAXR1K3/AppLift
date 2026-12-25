import Foundation
import Darwin
import CryptoKit

public struct DirectBypassResult: Sendable {
    public let backupURL: URL
    public let log: String
    public let clearedItems: Int
}

public struct DirectBypassFailure: LocalizedError, Sendable {
    public let phase: OperationFailure.Phase
    public let mutationPossible: Bool
    /// Intended app path inside the retained session; it may be incomplete if copying failed.
    public let backupURL: URL?
    public let message: String
    public var errorDescription: String? { message }
}

extension AppService {
    /// Synchronous, ordinary-user only. Call from Task.detached, with the target/updaters closed.
    /// The source directory is never replaced; failures retain the backup, with no automatic rollback.
    public static func bypassDirectly(_ target: URL, backupDirectory: URL) throws -> DirectBypassResult {
        try bypassDirectly(target, backupDirectory: backupDirectory, afterBackup: {})
    }

    // Internal test seam for a change between a completed backup and the final preflight.
    internal static func bypassDirectly(_ target: URL, backupDirectory: URL, afterBackup: () throws -> Void) throws -> DirectBypassResult {
        var backupURL: URL?
        var phase: OperationFailure.Phase = .preflight
        var cleared = 0
        do {
            try requireUnprivilegedUser(geteuid())
            try validateOperationTarget(target)
            let root = target.resolvingSymlinksInPath().standardizedFileURL
            let before = try DirectBypassManifest.capture(root)
            var quarantine: [String: Data] = [:]
            for key in before.content.keys {
                quarantine[key] = try directQuarantine(key.isEmpty ? root : root.appendingPathComponent(key))
            }
            guard backupDirectory.isFileURL else { throw failure("备份目录必须是本地文件路径。") }
            // Foundation may leave a symlink ancestor unresolved when the final directory
            // does not exist. Resolve the nearest existing prefix before checking overlap.
            var prefix = backupDirectory.standardizedFileURL
            var missing: [String] = []
            while true {
                var value = stat()
                if lstat(prefix.path, &value) == 0 { break }
                guard errno == ENOENT, prefix.path != "/" else {
                    throw failure("无法检查备份目录（errno \(errno)）：\(prefix.path)")
                }
                missing.insert(prefix.lastPathComponent, at: 0)
                prefix.deleteLastPathComponent()
            }
            let directory = missing.reduce(prefix.resolvingSymlinksInPath().standardizedFileURL) { $0.appendingPathComponent($1) }
            guard directory.path != root.path,
                  !directory.path.hasPrefix(root.path + "/"),
                  !root.path.hasPrefix(directory.path == "/" ? "/" : directory.path + "/") else {
                throw failure("备份目录不能与源应用重叠。")
            }
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let session = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            guard mkdir(session.path, 0o700) == 0 else { throw failure("无法建立私有备份会话（errno \(errno)）") }
            let backup = session.appendingPathComponent(root.lastPathComponent)
            backupURL = backup
            guard chmod(session.path, 0o700) == 0 else { throw failure("无法设置备份权限（errno \(errno)）") }
            let (status, output) = try command("/usr/bin/ditto", ["--rsrc", "--extattr", root.path, backup.path])
            guard status == 0 else { throw failure("ditto 备份失败（\(status)）：\n\(output)") }
            guard try DirectBypassManifest.capture(root) == before,
                  try DirectBypassManifest.capture(backup).content == before.content else {
                throw failure("备份期间内容、链接、身份、权限或所有者发生变化；未修改源应用。")
            }
            // ditto can synthesize a different quarantine value on symlinks. Preserve the
            // original bytes in the private copy, never by following a link into the source.
            for key in before.content.keys.sorted() {
                let sourceItem = key.isEmpty ? root : root.appendingPathComponent(key)
                guard try directQuarantine(sourceItem) == quarantine[key] else {
                    throw failure("备份期间源隔离属性变化；未修改源应用。")
                }
                let copyItem = key.isEmpty ? backup : backup.appendingPathComponent(key)
                if try directQuarantine(copyItem) != quarantine[key] {
                    let result: Int32
                    if let value = quarantine[key] {
                        result = value.withUnsafeBytes { bytes in
                            copyItem.path.withCString { setxattr($0, "com.apple.quarantine", bytes.baseAddress, bytes.count, 0, XATTR_NOFOLLOW) }
                        }
                    } else {
                        result = copyItem.path.withCString { removexattr($0, "com.apple.quarantine", XATTR_NOFOLLOW) }
                    }
                    guard result == 0, try directQuarantine(copyItem) == quarantine[key] else {
                        throw failure("备份隔离属性无法保留：\(copyItem.path)")
                    }
                }
            }
            try afterBackup()
            guard try DirectBypassManifest.capture(root) == before else {
                throw failure("执行前源应用发生变化；未修改源应用。")
            }
            phase = .execution
            for key in before.content.keys.sorted() {
                let item = key.isEmpty ? root : root.appendingPathComponent(key)
                try before.validateIdentity(root, key: key)
                if try directQuarantine(item) != nil {
                    try before.validateIdentity(root, key: key)
                    let result = item.path.withCString { removexattr($0, "com.apple.quarantine", XATTR_NOFOLLOW) }
                    if result == 0 { cleared += 1 }
                    else if errno != ENOATTR { throw failure("无法移除隔离属性：\(item.path)（errno \(errno)）") }
                }
            }
            phase = .verification
            guard try DirectBypassManifest.capture(root) == before else {
                throw failure("操作后内容、链接、身份、权限或所有者复核失败。")
            }
            for key in before.content.keys {
                let item = key.isEmpty ? root : root.appendingPathComponent(key)
                guard try directQuarantine(item) == nil else { throw failure("隔离属性复核失败：\(item.path)") }
            }
            return DirectBypassResult(backupURL: backup, log: "权限：当前用户（无提权）\n备份：\(backup.path)\n原地移除隔离属性：\(cleared) 项；内容、链接、权限及身份复核通过。\n未验证应用实际运行；未自动打开目标应用。", clearedItems: cleared)
        } catch {
            let retained = backupURL.map { "\n保留备份（失败时可能不完整）：\($0.path)" } ?? ""
            throw DirectBypassFailure(phase: phase, mutationPossible: cleared > 0, backupURL: backupURL,
                                      message: error.localizedDescription + retained)
        }
    }

    private static func directQuarantine(_ url: URL) throws -> Data? {
        let size = url.path.withCString { getxattr($0, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW) }
        if size < 0 && errno == ENOATTR { return nil }
        guard size >= 0 else { throw failure("无法读取隔离属性：\(url.path)（errno \(errno)）") }
        var data = Data(count: size)
        let count = data.withUnsafeMutableBytes { bytes in
            url.path.withCString { getxattr($0, "com.apple.quarantine", bytes.baseAddress, bytes.count, 0, XATTR_NOFOLLOW) }
        }
        guard count == size else { throw failure("隔离属性读取期间变化：\(url.path)") }
        return data
    }
}

/// Content equivalence deliberately excludes mtime/ctime: reading/copying an app can change them.
/// This detects ordinary concurrent updates; it is not an atomic or hostile-writer snapshot.
struct DirectBypassManifest: Equatable {
    struct Content: Equatable {
        let mode: mode_t
        let uid: uid_t
        let gid: gid_t
        let payload: Data
    }
    struct Identity: Equatable {
        let device: dev_t
        let inode: ino_t
        let links: nlink_t
        init(_ info: stat) {
            device = info.st_dev; inode = info.st_ino; links = info.st_nlink
        }
    }
    let content: [String: Content]
    let identities: [String: Identity]

    static func info(_ url: URL) throws -> stat {
        var value = stat()
        guard lstat(url.path, &value) == 0 else { throw AppService.failure("无法读取节点：\(url.path)（errno \(errno)）") }
        return value
    }

    static func validateNode(_ info: stat, at url: URL) throws {
        guard info.st_uid == geteuid() else { throw AppService.failure("节点所有者不是当前用户：\(url.path)") }
        let kind = info.st_mode & S_IFMT
        guard [S_IFREG, S_IFDIR, S_IFLNK].contains(kind) else { throw AppService.failure("不支持的特殊节点：\(url.path)") }
        guard kind != S_IFREG || info.st_nlink == 1 else { throw AppService.failure("不支持具有多个别名的普通文件硬链接：\(url.path)") }
    }

    /// Recheck the selected entry and every directory leading to it without following leaf links.
    /// The final check-to-syscall window is not atomic against a hostile same-UID writer.
    func validateIdentity(_ root: URL, key: String) throws {
        var keys = [""]
        if !key.isEmpty {
            var prefix = ""
            for component in key.split(separator: "/") {
                prefix = prefix.isEmpty ? String(component) : prefix + "/" + component
                keys.append(prefix)
            }
        }
        for current in keys {
            let url = current.isEmpty ? root : root.appendingPathComponent(current)
            let value = try Self.info(url)
            try Self.validateNode(value, at: url)
            guard let expected = content[current], identities[current] == Identity(value),
                  value.st_mode == expected.mode, value.st_uid == expected.uid, value.st_gid == expected.gid else {
                throw AppService.failure("操作前节点身份、权限或所有者变化：\(url.path)")
            }
            if value.st_mode & S_IFMT == S_IFLNK {
                let raw = try FileManager.default.destinationOfSymbolicLink(atPath: url.path)
                let resolved = url.resolvingSymlinksInPath().standardizedFileURL
                guard Data(raw.utf8) == expected.payload,
                      resolved.path.hasPrefix(root.path + "/"),
                      FileManager.default.fileExists(atPath: resolved.path) else {
                    throw AppService.failure("操作前符号链接目标变化或失效：\(url.path)")
                }
            }
        }
    }

    static func capture(_ root: URL) throws -> Self {
        var content: [String: Content] = [:]
        var identities: [String: Identity] = [:]
        func visit(_ url: URL, key: String) throws {
            let before = try info(url)
            try validateNode(before, at: url)
            let kind = before.st_mode & S_IFMT
            var payload = Data()
            switch kind {
            case S_IFREG:
                let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
                guard fd >= 0 else { throw AppService.failure("无法读取文件：\(url.path)（errno \(errno)）") }
                let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                defer { try? handle.close() }
                var opened = stat()
                guard fstat(fd, &opened) == 0, Identity(opened) == Identity(before), opened.st_mode == before.st_mode else {
                    throw AppService.failure("读取期间文件身份变化：\(url.path)")
                }
                var hash = SHA256()
                while let chunk = try handle.read(upToCount: 1024 * 1024), !chunk.isEmpty { hash.update(data: chunk) }
                payload = Data(hash.finalize())
            case S_IFLNK:
                payload = Data(try FileManager.default.destinationOfSymbolicLink(atPath: url.path).utf8)
            case S_IFDIR:
                for name in try FileManager.default.contentsOfDirectory(atPath: url.path).sorted() {
                    try visit(url.appendingPathComponent(name), key: key.isEmpty ? name : key + "/" + name)
                }
            default:
                throw AppService.failure("不支持的特殊节点：\(url.path)")
            }
            let after = try info(url)
            guard Identity(before) == Identity(after), before.st_mode == after.st_mode,
                  before.st_uid == after.st_uid, before.st_gid == after.st_gid,
                  kind != S_IFREG || before.st_size == after.st_size else {
                throw AppService.failure("读取期间节点变化：\(url.path)")
            }
            content[key] = Content(mode: before.st_mode, uid: before.st_uid, gid: before.st_gid, payload: payload)
            identities[key] = Identity(before)
        }
        try visit(root, key: "")
        return Self(content: content, identities: identities)
    }
}
