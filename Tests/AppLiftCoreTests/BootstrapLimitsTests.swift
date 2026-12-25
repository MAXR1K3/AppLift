import XCTest
import CryptoKit
@testable import AppLiftCore

final class BootstrapLimitsTests: XCTestCase {
    func testDecodeSizeLimitDoesNotLeakIntoHelperAndLargeCopy() throws {
        guard PrivilegedExecutor.isAvailable else { throw XCTSkip("Build and embed native helper first") }
        XCTAssertNotEqual(geteuid(), 0, "This regression never runs elevated")
        let base = URL(fileURLWithPath: ProcessInfo.processInfo.environment["APPLIFT_TEST_TMPDIR"] ?? FileManager.default.currentDirectoryPath + "/.build/test-fixtures")
        let root = base.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("limit-probe.c")
        let binary = root.appendingPathComponent("limit-probe")
        let output = root.appendingPathComponent("large-copy.bin")
        let outputLiteral = output.path.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        // This is a real test executable, not simulated helper output. It checks
        // the inherited limit and writes a file exceeding the old 8 MiB cap.
        let program = """
        #include <sys/resource.h>
        #include <stdio.h>
        #include <unistd.h>
        #include <fcntl.h>
        int main(void) {
            struct rlimit limit;
            if (getrlimit(RLIMIT_FSIZE, &limit)) return 10;
            if (limit.rlim_cur != RLIM_INFINITY) {
                printf("INHERITED_FILE_LIMIT=%llu\\n", (unsigned long long)limit.rlim_cur);
                return 11;
            }
            int fd = open("\(outputLiteral)", O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (fd < 0) return 12;
            char bytes[65536] = {0};
            for (int i = 0; i < 256; i++) {
                if (write(fd, bytes, sizeof(bytes)) != sizeof(bytes)) return 13;
            }
            if (fsync(fd) || close(fd)) return 14;
            puts("LARGE_COPY_COMPLETED");
            return 0;
        }
        """
        try Data(program.utf8).write(to: source)
        let build = try AppService.command("/usr/bin/xcrun", ["clang", source.path, "-o", binary.path])
        XCTAssertEqual(build.0, 0, build.1)
        let compressed = root.appendingPathComponent("probe.gz")
        XCTAssertTrue(FileManager.default.createFile(atPath: compressed.path, contents: nil))
        let handle = try FileHandle(forWritingTo: compressed)
        let gzip = Process(); gzip.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        gzip.arguments = ["-c", "-n", binary.path]; gzip.standardOutput = handle
        try gzip.run(); gzip.waitUntilExit(); try handle.close()
        XCTAssertEqual(gzip.terminationStatus, 0)
        let bytes = try Data(contentsOf: binary)
        let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        let payload = try Data(contentsOf: compressed).base64EncodedString()
        var script = try PrivilegedExecutor.authorizationScript(.selfTest())
        script = script.replacingOccurrences(of: EmbeddedPrivilegedHelper.compressedBase64, with: "__TEST_PAYLOAD__")
            .replacingOccurrences(of: EmbeddedPrivilegedHelper.binarySHA256, with: digest)
            .replacingOccurrences(of: String(EmbeddedPrivilegedHelper.binaryByteCount), with: String(bytes.count))
            .replacingOccurrences(of: "__TEST_PAYLOAD__", with: payload)
            .replacingOccurrences(of: "/private/var/root/applift-bootstrap.", with: root.path + "/bootstrap.")
            .replacingOccurrences(of: " with administrator privileges", with: "")
        XCTAssertFalse(script.contains("with administrator privileges"))
        let result = try AppService.command("/usr/bin/osascript", ["-"], input: Data(script.utf8))
        XCTAssertEqual(result.0, 0, result.1)
        XCTAssertTrue(result.1.contains("LARGE_COPY_COMPLETED"), result.1)
        XCTAssertTrue(result.1.contains("\"bootstrap_exit\":0"), result.1)
        XCTAssertEqual((try? FileManager.default.attributesOfItem(atPath: output.path)[.size] as? NSNumber)?.intValue, 16 * 1024 * 1024)
    }
}
