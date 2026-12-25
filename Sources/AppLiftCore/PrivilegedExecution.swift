import Foundation
import CryptoKit

public struct FileIdentity: Codable, Equatable, Sendable {
    public let device: UInt64
    public let inode: UInt64
    public static func read(_ url: URL) throws -> FileIdentity {
        var value = stat()
        guard lstat(url.path, &value) == 0, (value.st_mode & S_IFMT) == S_IFDIR else {
            throw AppService.failure("无法读取应用或父目录的真实身份：\(url.path)")
        }
        return FileIdentity(device: UInt64(UInt32(bitPattern: value.st_dev)), inode: UInt64(value.st_ino))
    }
}

public struct PrivilegedRequest: Sendable {
    public let operation: String
    public let target: String?
    public let source: FileIdentity?
    public let parent: FileIdentity?
    public let requestID: String

    public static func validateTargetPath(_ path: String) throws {
        let parts = path.components(separatedBy: "/")
        guard path.hasPrefix("/Applications/"), path.hasSuffix(".app"), !path.utf8.contains(0),
              parts.count >= 3, parts.first == "", parts[1] == "Applications",
              parts.dropFirst(2).allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw AppService.failure("管理员助手仅支持 /Applications 及其子目录中的真实 .app；不支持系统应用、路径跳转、符号链接目录或其他磁盘。")
        }
    }
    public static func capture(_ action: AssistantAction, target: URL) throws -> PrivilegedRequest {
        try AppService.requireUnprivilegedUser(geteuid())
        try validateTargetPath(target.path)
        try AppService.validateOperationTarget(target)
        return PrivilegedRequest(operation: action.rawValue, target: target.path,
            source: try FileIdentity.read(target), parent: try FileIdentity.read(target.deletingLastPathComponent()), requestID: UUID().uuidString)
    }
    public static func selfTest() -> PrivilegedRequest {
        PrivilegedRequest(operation: "self-test", target: nil, source: nil, parent: nil, requestID: UUID().uuidString)
    }
    var arguments: [String] {
        if operation == "self-test" { return ["--self-test", "--request-id", requestID] }
        guard let target, let source, let parent else { return [] }
        return ["--operation", operation, "--target", target, "--expected-device", String(source.device),
                "--expected-inode", String(source.inode), "--expected-parent-device", String(parent.device),
                "--expected-parent-inode", String(parent.inode), "--request-id", requestID]
    }
}

public struct PrivilegedResult: Codable, Equatable, Sendable {
    public let protocolVersion: Int
    public let requestID: String
    public let status: String
    public let operation: String
    public let effectiveUID: Int
    public let target: String
    public let session: String
    public let backup: String
    public let displaced: String
    public let committed: Bool
    public let originalIdentityMatch: Bool
    public let quarantineVerified: Bool
    public let signatureVerified: Bool
    public let message: String
    public var publishedDevice: UInt64? = nil
    public var publishedInode: UInt64? = nil
    public var receiptPath: String? = nil
    enum CodingKeys: String, CodingKey {
        case publishedDevice = "published_device", publishedInode = "published_inode"
        case receiptPath = "receipt_path"
        case protocolVersion = "protocol", requestID = "request_id", status, operation, effectiveUID = "effective_uid"
        case target, session, backup, displaced, committed, originalIdentityMatch = "original_identity_match"
        case quarantineVerified = "quarantine_verified", signatureVerified = "signature_verified", message
    }
    public var log: String {
        "请求：\(requestID)\n特权助手：uid=\(effectiveUID)\n状态：\(status)\n目标：\(target)\n会话：\(session)\n备份：\(backup)\n置换原件：\(displaced)\n已提交：\(committed)\n原件身份匹配：\(originalIdentityMatch)\n隔离复核：\(quarantineVerified)\n签名复核：\(signatureVerified)\n\(message)"
    }
}

public enum PrivilegedExecutor {
    struct PublicReceipt: Decodable {
        let protocolVersion: Int
        let requestID: String
        let effectiveUID: Int
        let status: String
        let committed: Bool
        let resultSHA256: String
        enum CodingKeys: String, CodingKey {
            case protocolVersion = "protocol", requestID = "request_id", effectiveUID = "effective_uid", status, committed
            case resultSHA256 = "result_sha256"
        }
    }
    public static var isAvailable: Bool { EmbeddedPrivilegedHelper.available }
    private static func appleScriptLiteral(_ value: String) -> String {
        "\"" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\r", with: "\\r").replacingOccurrences(of: "\n", with: "\\n") + "\""
    }
    /// Script contains the build-time payload itself, not a path to a user-writable helper.
    static func authorizationScript(_ request: PrivilegedRequest) throws -> String {
        guard isAvailable, !request.arguments.isEmpty,
              EmbeddedPrivilegedHelper.binarySHA256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              let compressed = Data(base64Encoded: EmbeddedPrivilegedHelper.compressedBase64),
              compressed.starts(with: [0x1f, 0x8b]),
              SHA256.hash(data: compressed).map({ String(format: "%02x", $0) }).joined() == EmbeddedPrivilegedHelper.compressedSHA256 else {
            throw OperationFailure(phase: .preflight, mutationPossible: false, message: "内嵌特权助手尚未构建或完整性验证失败。请重新构建应用，不能从外部文件加载替代助手。")
        }
        let arguments = request.arguments.map(AppService.shellQuote).joined(separator: " ")
        let rootScript = """
        set -eu
        umask 077
        cd /
        bootstrap=$(/usr/bin/mktemp -d /private/var/root/applift-bootstrap.XXXXXXXX)
        cleanup() { /bin/rm -f "$bootstrap/Helper"; /bin/rmdir "$bootstrap"; }
        trap cleanup EXIT
        /bin/chmod -N "$bootstrap"
        /bin/chmod 700 "$bootstrap"
        (
          ulimit -f 8192
          /usr/bin/printf '%s' '\(EmbeddedPrivilegedHelper.compressedBase64)' | /usr/bin/base64 -D | /usr/bin/gzip -dc > "$bootstrap/Helper"
        )
        /bin/chmod -N "$bootstrap/Helper"
        /bin/chmod 500 "$bootstrap/Helper"
        [ "$(/usr/bin/stat -f %z "$bootstrap/Helper")" = '\(EmbeddedPrivilegedHelper.binaryByteCount)' ] || exit 71
        actual=$(/usr/bin/shasum -a 256 "$bootstrap/Helper")
        actual=${actual%% *}
        if [ "$actual" != '\(EmbeddedPrivilegedHelper.binarySHA256)' ]; then
          /usr/bin/printf '%s\\n' 'AppLift embedded helper digest mismatch' >&2
          exit 71
        fi
        set +e
        "$bootstrap/Helper" \(arguments)
        helper_status=$?
        /usr/bin/printf '\\n{"bootstrap_exit":%d}\\n' "$helper_status"
        exit 0
        """
        let command = "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root LC_ALL=C /bin/sh -c " + AppService.shellQuote(rootScript)
        guard command.utf8.count < 512_000 else {
            throw OperationFailure(phase: .preflight, mutationPossible: false, message: "内嵌管理员请求超过已验证的长度上限，已停止。")
        }
        return "do shell script " + appleScriptLiteral(command) + " with administrator privileges\n"
    }
    static func decode(_ output: String, request: PrivilegedRequest) throws -> (PrivilegedResult, Int, String) {
        var final: PrivilegedResult?
        var finalDigest: String?
        var bootstrapExit: Int?
        for line in output.split(whereSeparator: \.isNewline) {
            guard let data = String(line).data(using: .utf8) else { continue }
            if let result = try? JSONDecoder().decode(PrivilegedResult.self, from: data), result.status != "started" {
                final = result
                let object = try JSONSerialization.jsonObject(with: data)
                let canonical = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
                finalDigest = SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
            }
            if let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let code = value["bootstrap_exit"] as? Int { bootstrapExit = code }
        }
        guard let final, let bootstrapExit, let finalDigest, final.protocolVersion == 1, final.requestID == request.requestID,
              final.operation == request.operation, final.effectiveUID == 0,
              ["applied", "failed", "conflict"].contains(final.status),
              (request.target == nil || final.target == request.target) else {
            throw OperationFailure(phase: .execution, mutationPossible: true, message: "管理员执行未返回匹配的完整结果；状态未知，不能自动重试。原始输出：\n\(output)")
        }
        return (final, bootstrapExit, finalDigest)
    }
    /// Read the exact root-owned receipt through pinned no-follow directory descriptors.
    static func readReceipt(path: String, expectedOwner: uid_t = 0) throws -> PublicReceipt {
        guard path.hasSuffix("/receipt.json") else { throw AppService.failure("管理员回执文件名无效") }
        let session = String(path.dropLast("/receipt.json".count))
        let prefix = "/Users/Shared/"
        guard session.hasPrefix(prefix) else { throw AppService.failure("助手会话路径不在预定目录") }
        let name = String(session.dropFirst(prefix.count))
        guard name.hasPrefix("AppLiftReceipt-"), !name.contains("/"), !name.contains("\0"), name != ".", name != ".." else {
            throw AppService.failure("助手会话名无效")
        }
        let shared = open("/Users/Shared", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard shared >= 0 else { throw AppService.failure("无法打开管理员会话根目录") }
        defer { close(shared) }
        let directory = openat(shared, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw AppService.failure("无法读回管理员会话") }
        defer { close(directory) }
        var ds = stat()
        guard fstat(directory, &ds) == 0, ds.st_uid == expectedOwner, (ds.st_mode & 0o022) == 0 else {
            throw AppService.failure("管理员会话所有者或写权限不符合约束")
        }
        let fd = openat(directory, "receipt.json", O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw AppService.failure("管理员结果文件不可读取") }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var fs = stat()
        guard fstat(fd, &fs) == 0, (fs.st_mode & S_IFMT) == S_IFREG, fs.st_uid == expectedOwner,
              fs.st_nlink == 1, (fs.st_mode & 0o022) == 0, fs.st_size > 0, fs.st_size <= 1_048_576 else {
            throw AppService.failure("管理员结果文件身份、类型或权限不符合约束")
        }
        return try JSONDecoder().decode(PublicReceipt.self, from: file.readToEnd() ?? Data())
    }
    public static func execute(_ request: PrivilegedRequest) throws -> PrivilegedResult {
        try AppService.requireUnprivilegedUser(geteuid())
        let script = try authorizationScript(request)
        let result = try AppService.command("/usr/bin/osascript", ["-"], timeout: .infinity, input: Data(script.utf8))
        if result.0 != 0 {
            let cancelled = result.1.contains("(-128)")
            throw OperationFailure(phase: cancelled ? .preflight : .execution, mutationPossible: !cancelled,
                message: cancelled ? "你已取消管理员授权，未启动特权修改。" : "管理员请求未正常结束，状态未知；请勿自动重试。\n\(result.1)")
        }
        let (receipt, code, digest) = try decode(result.1, request: request)
        if !receipt.session.isEmpty {
            do {
                guard let path = receipt.receiptPath else { throw AppService.failure("未提供独立管理员回执") }
                let reread = try readReceipt(path: path)
                guard reread.protocolVersion == 1, reread.requestID == request.requestID, reread.effectiveUID == 0,
                      reread.status == receipt.status, reread.committed == receipt.committed, reread.resultSHA256 == digest else {
                    throw AppService.failure("管理员结果与独立会话摘要不一致")
                }
            } catch { throw OperationFailure(phase: .verification, mutationPossible: receipt.committed, message: "未能独立读回管理员结果：\(error.localizedDescription)\n\(receipt.log)") }
        }
        guard code == 0, receipt.status == "applied", receipt.committed, receipt.originalIdentityMatch,
              (request.operation != "bypass" || receipt.quarantineVerified),
              (request.operation != "resign" || receipt.signatureVerified),
              (request.operation != "self-test" || (receipt.quarantineVerified && receipt.signatureVerified)) else {
            throw OperationFailure(phase: receipt.committed ? .verification : .preflight, mutationPossible: receipt.committed,
                message: "管理员操作未确认成功，保留备份及会话，请查看记录。\n\(receipt.log)")
        }
        do {
            guard let device = receipt.publishedDevice, let inode = receipt.publishedInode, device > 0, inode > 0 else {
                throw AppService.failure("未提供可核对的发布身份")
            }
            if request.operation != "self-test", try FileIdentity.read(URL(fileURLWithPath: receipt.target)) != FileIdentity(device: device, inode: inode) {
                throw AppService.failure("提交后目标路径身份发生变化或未提供可核对的发布身份")
            }
        } catch { throw OperationFailure(phase: .verification, mutationPossible: true, message: "回执已读回，但当前目标身份未通过复核：\(error.localizedDescription)\n\(receipt.log)") }
        return receipt
    }
}
