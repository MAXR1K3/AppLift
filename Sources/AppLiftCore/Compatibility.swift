import Foundation

/// Command arguments recovered from macOS Assistant 1.3.6 (1360), ARM64.
public enum AssistantAction: String, CaseIterable, Sendable {
    case bypass, resign
    public var title: String { self == .bypass ? "移除隔离" : "重签名" }
    public func invocation(for url: URL) -> (String, [String]) {
        switch self {
        case .bypass: ("/usr/bin/xattr", ["-rd", "com.apple.quarantine", url.path])
        case .resign: ("/usr/bin/codesign", ["--force", "--deep", "--sign", "-", url.path])
        }
    }
}

public struct OperationFailure: LocalizedError, Sendable {
    public enum Phase: Equatable, Sendable { case preflight, execution, verification }
    public let phase: Phase
    public let mutationPossible: Bool
    public let message: String
    public var errorDescription: String? { message }
}

/// Detects ordinary concurrent updates. Not an atomic or adversarial filesystem snapshot.
public struct TargetSnapshot: Equatable, Sendable {
    let entries: [String: String]
}
public struct BackupReceipt: Sendable {
    public let url: URL
    public let source: TargetSnapshot
}

extension AppService {
    public static var supportsAdministratorExecution: Bool { PrivilegedExecutor.isAvailable }
    public static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
    public static func validateOperationTarget(_ url: URL) throws {
        try validate(url)
        let canonical = url.resolvingSymlinksInPath().standardizedFileURL
        for item in try contents(canonical) {
            if try item.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink == true {
                let resolved = item.resolvingSymlinksInPath().standardizedFileURL.path
                guard resolved.hasPrefix(canonical.path + "/"), FileManager.default.fileExists(atPath: resolved) else {
                    throw failure("应用包含外部或失效的符号链接，已停止操作：\(item.path)")
                }
            }
        }
    }
    public static func snapshot(_ url: URL) throws -> TargetSnapshot {
        try validateOperationTarget(url)
        let canonical = url.resolvingSymlinksInPath().standardizedFileURL
        var entries: [String: String] = [:]
        for item in try contents(canonical) {
            var info = stat()
            guard lstat(item.path, &info) == 0 else { throw failure("无法读取文件身份：\(item.path)") }
            let key = String(item.path.dropFirst(canonical.path.count))
            entries[key] = "\(info.st_dev):\(info.st_ino):\(info.st_mode):\(info.st_size):\(info.st_mtimespec.tv_sec):\(info.st_mtimespec.tv_nsec):\(info.st_ctimespec.tv_sec):\(info.st_ctimespec.tv_nsec)"
        }
        return TargetSnapshot(entries: entries)
    }
    public static func createBackupReceipt(of url: URL, in directory: URL) throws -> BackupReceipt {
        let source = try snapshot(url)
        let session = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: session, withIntermediateDirectories: true)
        let target = session.appendingPathComponent(url.lastPathComponent)
        do {
            try checked("/usr/bin/ditto", ["--rsrc", "--extattr", url.path, target.path])
            try validate(target)
            guard try snapshot(url) == source else {
                throw failure("备份期间源应用发生变化，备份不能视为一致版本。")
            }
            return BackupReceipt(url: target, source: source)
        } catch {
            throw failure("备份未能验证；未开始修改应用。保留目录：\(session.path)\n\(error.localizedDescription)")
        }
    }
    public static func createBackup(of url: URL, in directory: URL) throws -> URL {
        try createBackupReceipt(of: url, in: directory).url
    }
    /// The GUI always remains unprivileged. Root work is delegated to the restricted transaction helper.
    public static func requireUnprivilegedUser(_ effectiveUID: uid_t) throws {
        guard effectiveUID != 0 else {
            throw OperationFailure(phase: .preflight, mutationPossible: false, message: "本版本不允许以 root 身份执行，请用普通用户启动 AppLift。")
        }
    }
    public static func apply(_ action: AssistantAction, to url: URL, administrator: Bool = false, expected: TargetSnapshot? = nil) throws -> String {
        try requireUnprivilegedUser(geteuid())
        if administrator {
            let request = try PrivilegedRequest.capture(action, target: url)
            return try PrivilegedExecutor.execute(request).log
        }
        let canonical: URL
        do {
            try validateOperationTarget(url)
            canonical = url.resolvingSymlinksInPath().standardizedFileURL
            if let expected, try snapshot(canonical) != expected { throw failure("目标在备份或检查后发生变化，已停止操作。请关闭更新器后重新选择。") }
        } catch {
            throw OperationFailure(phase: .preflight, mutationPossible: false, message: error.localizedDescription)
        }
        let (executable, arguments) = action.invocation(for: canonical)
        let result: (Int32, String)
        do { result = try command(executable, arguments, timeout: 300) }
        catch {
            let started = (error as? CommandFailure)?.started ?? false
            throw OperationFailure(phase: started ? .execution : .preflight, mutationPossible: started, message: error.localizedDescription)
        }
        let (status, output) = result
        var report = "执行：\(([executable] + arguments).map(shellQuote).joined(separator: " "))\n权限：当前用户（无提权）\n退出码：\(status)\n\(output)"
        guard status == 0 else {
            throw OperationFailure(phase: .execution, mutationPossible: true,
                message: "\(action.title)未完成，目标可能部分修改。权限不足时本版不会自动提权。\n\(report)")
        }
        do {
            switch action {
            case .bypass:
                for item in try contents(canonical) {
                    let count = item.path.withCString { getxattr($0, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW) }
                    let code = errno
                    guard count < 0 && code == ENOATTR else {
                        throw failure("无法确认隔离属性全部移除：\(item.path)（errno \(code)）")
                    }
                }
                report += "\n复核：隔离属性已递归移除。"
            case .resign:
                let verify = try command("/usr/bin/codesign", ["--verify", "--deep", "--strict", "--verbose=2", canonical.path])
                report += "\n签名复核 exit=\(verify.0)：\n\(verify.1)"
                guard verify.0 == 0 else { throw failure("重签名后的完整性复核未通过。\n\(report)") }
            }
        } catch { throw OperationFailure(phase: .verification, mutationPossible: true, message: error.localizedDescription) }
        return report + "\n未验证目标应用实际运行；未自动打开目标应用。"
    }
}
