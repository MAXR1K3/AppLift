import Foundation
public struct CommandFailure: LocalizedError, Sendable {
    public let started: Bool
    public let message: String
    public var errorDescription: String? { message }
}
public enum AppService {
    public static func prepare(_ source: URL, in directory: URL, resign: Bool) throws -> URL {
        try validate(source)
        let fm = FileManager.default
        let session = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: session, withIntermediateDirectories: true)
        let copy = session.appendingPathComponent(source.lastPathComponent)
        do {
            try checked("/usr/bin/ditto", ["--rsrc", "--extattr", source.path, copy.path])
            try validateOperationTarget(copy)
            let items = try contents(copy)
            for item in items {
                let status = item.path.withCString { removexattr($0, "com.apple.quarantine", XATTR_NOFOLLOW) }
                if status != 0 && errno != ENOATTR && errno != ENOTSUP {
                    throw failure("无法移除隔离属性：\(item.lastPathComponent)（errno \(errno)）")
                }
            }
            for item in items {
                let count = item.path.withCString { getxattr($0, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW) }
                guard count < 0 && (errno == ENOATTR || errno == ENOTSUP) else { throw failure("隔离属性复核失败：\(item.path)") }
            }
            if resign {
                let nested = items.filter { $0 != copy }.sorted { $0.pathComponents.count > $1.pathComponents.count }
                for item in nested {
                    let values = try item.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey])
                    if values.isSymbolicLink == true {
                        let resolved = item.resolvingSymlinksInPath().path
                        guard resolved.hasPrefix(copy.path + "/") else { throw failure("重签名不支持指向应用外部的符号链接：\(item.path)") }
                        continue
                    }
                    let codeBundle = values.isDirectory == true && ["app", "framework", "xpc", "appex", "bundle"].contains(item.pathExtension.lowercased())
                    let macho = values.isRegularFile == true && isMachO(item)
                    if codeBundle || macho { try sign(item) }
                }
                try sign(copy)
                try checked("/usr/bin/codesign", ["--verify", "--deep", "--strict", "--verbose=2", copy.path])
            }
            return copy
        } catch {
            try? fm.removeItem(at: session)
            throw error
        }
    }
    static func failure(_ text: String) -> NSError {
        NSError(domain: "AppLift", code: 2, userInfo: [NSLocalizedDescriptionKey: text])
    }
    static func contents(_ root: URL) throws -> [URL] {
        var error: Error?
        guard let enumerator = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey], errorHandler: { _, e in error = e; return false }) else { throw failure("无法读取应用内容") }
        var result = [root]
        for case let url as URL in enumerator { result.append(url) }
        if let error { throw error }
        return result
    }
    static func isMachO(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: 4) else { return false }
        return [Data([0xfe,0xed,0xfa,0xce]), Data([0xce,0xfa,0xed,0xfe]), Data([0xfe,0xed,0xfa,0xcf]), Data([0xcf,0xfa,0xed,0xfe]), Data([0xca,0xfe,0xba,0xbe]), Data([0xbe,0xba,0xfe,0xca]), Data([0xca,0xfe,0xba,0xbf]), Data([0xbf,0xba,0xfe,0xca])].contains(data)
    }
    static func sign(_ url: URL) throws {
        try checked("/usr/bin/codesign", ["--force", "--sign", "-", "--preserve-metadata=entitlements", "--timestamp=none", url.path])
    }
    public static func command(_ executable: String, _ arguments: [String], timeout: Double = 120, input: Data? = nil) throws -> (Int32, String) {
        let cache = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Caches/AppLift")
        try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
        let log = cache.appendingPathComponent(UUID().uuidString)
        FileManager.default.createFile(atPath: log.path, contents: nil)
        defer { try? FileManager.default.removeItem(at: log) }
        let handle = try FileHandle(forWritingTo: log)
        defer { try? handle.close() }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = handle
        process.standardError = handle
        let inputPipe: Pipe? = input == nil ? nil : Pipe()
        if let inputPipe { process.standardInput = inputPipe }
        let done = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in done.signal() }
        try process.run()
        if let input, let inputPipe {
            _ = fcntl(inputPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
            do { try inputPipe.fileHandleForWriting.write(contentsOf: input); try inputPipe.fileHandleForWriting.close() }
            catch {
                try? inputPipe.fileHandleForWriting.close()
                // Never kill an authorization client while its privileged child may still run.
                process.waitUntilExit()
                throw CommandFailure(started: true, message: "内存管道发送异常；已等待客户端结束，结果需核对：\(error.localizedDescription)")
            }
        }
        let deadline: DispatchTime = timeout.isFinite ? .now() + max(0, timeout) : .distantFuture
        if done.wait(timeout: deadline) == .timedOut {
            process.terminate()
            if done.wait(timeout: .now() + 3) == .timedOut { kill(process.processIdentifier, SIGKILL); process.waitUntilExit() }
            throw CommandFailure(started: true, message: "操作超时：\(URL(fileURLWithPath: executable).lastPathComponent)")
        }
        do { return (process.terminationStatus, String(decoding: try Data(contentsOf: log), as: UTF8.self)) }
        catch { throw CommandFailure(started: true, message: "命令已启动，但无法读取输出：\(error.localizedDescription)") }
    }
    static func checked(_ executable: String, _ arguments: [String]) throws {
        let (status, output) = try command(executable, arguments)
        guard status == 0 else { throw failure("\(URL(fileURLWithPath: executable).lastPathComponent) 失败（\(status)）\n\(output)") }
    }
    public static func validate(_ url: URL) throws {
        let value = try url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard url.isFileURL, url.pathExtension.lowercased() == "app", value.isDirectory == true, value.isSymbolicLink != true,
              let bundle = Bundle(url: url), let executable = bundle.executableURL,
              FileManager.default.isExecutableFile(atPath: executable.path),
              executable.resolvingSymlinksInPath().path.hasPrefix(url.resolvingSymlinksInPath().path + "/") else {
            throw NSError(domain: "AppLift", code: 1, userInfo: [NSLocalizedDescriptionKey: "请选择包含有效可执行文件的 .app 应用，不支持应用替身或符号链接。"])
        }
    }
}
