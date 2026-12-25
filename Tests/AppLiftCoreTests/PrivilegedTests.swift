import XCTest
@testable import AppLiftCore

final class PrivilegedTests: XCTestCase {
    private func result(_ request: PrivilegedRequest, uid: Int = 0) -> PrivilegedResult {
        PrivilegedResult(protocolVersion: 1, requestID: request.requestID, status: "failed", operation: request.operation,
            effectiveUID: uid, target: request.target ?? "", session: "", backup: "", displaced: "", committed: false,
            originalIdentityMatch: false, quarantineVerified: false, signatureVerified: false, message: "unit-test fixture, not an executed administrator result")
    }
    func testDecoderRejectsWrongRequestAndNonRootIdentity() throws {
        let request = PrivilegedRequest.selfTest()
        let other = PrivilegedRequest.selfTest()
        let encode: (PrivilegedResult) throws -> String = { String(decoding: try JSONEncoder().encode($0), as: UTF8.self) + "\n{\"bootstrap_exit\":1}\n" }
        XCTAssertThrowsError(try PrivilegedExecutor.decode(encode(result(other)), request: request))
        XCTAssertThrowsError(try PrivilegedExecutor.decode(encode(result(request, uid: 501)), request: request))
        let decoded = try PrivilegedExecutor.decode(encode(result(request)), request: request)
        XCTAssertEqual(decoded.0.status, "failed")
        XCTAssertFalse(decoded.0.committed)
        XCTAssertEqual(decoded.1, 1)
    }
    func testDecoderRejectsMissingExitEnvelope() throws {
        let request = PrivilegedRequest.selfTest()
        let text = String(decoding: try JSONEncoder().encode(result(request)), as: UTF8.self)
        XCTAssertThrowsError(try PrivilegedExecutor.decode(text, request: request))
    }
    func testOsascriptReadsLargeRequestFromMemoryPipe() throws {
        let script = String(repeating: "-- comment longer than a pipe buffer\n", count: 4000) + "return \"stdin-isolated\"\n"
        let output = try AppService.command("/usr/bin/osascript", ["-"], input: Data(script.utf8))
        XCTAssertEqual(output.0, 0, output.1)
        XCTAssertEqual(output.1.trimmingCharacters(in: .whitespacesAndNewlines), "stdin-isolated")
    }
    func testEmbeddedAuthorizationScriptCompilesWithoutExecutingIt() throws {
        guard PrivilegedExecutor.isAvailable else { throw XCTSkip("Native payload not embedded yet; run scripts/build.py first") }
        let script = try PrivilegedExecutor.authorizationScript(.selfTest())
        XCTAssertTrue(script.contains(EmbeddedPrivilegedHelper.compressedBase64))
        XCTAssertTrue(script.contains(EmbeddedPrivilegedHelper.binarySHA256))
        XCTAssertTrue(script.contains("with administrator privileges"))
        XCTAssertFalse(script.contains("Contents/Resources"))
        let root = URL(fileURLWithPath: ProcessInfo.processInfo.environment["APPLIFT_TEST_TMPDIR"] ?? FileManager.default.currentDirectoryPath + "/.build/test-fixtures").appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let compiled = root.appendingPathComponent("bootstrap.scpt")
        let output = try AppService.command("/usr/bin/osacompile", ["-o", compiled.path, "-"], input: Data(script.utf8))
        XCTAssertEqual(output.0, 0, output.1)
        XCTAssertTrue(FileManager.default.fileExists(atPath: compiled.path))
    }
    func testEmbeddedBootstrapRunsOnlyBoundPayloadWithoutAuthorization() throws {
        guard PrivilegedExecutor.isAvailable else { throw XCTSkip("Native payload not embedded") }
        let root = URL(fileURLWithPath: ProcessInfo.processInfo.environment["APPLIFT_TEST_TMPDIR"] ?? FileManager.default.currentDirectoryPath + "/.build/test-fixtures").appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let script = try PrivilegedExecutor.authorizationScript(.selfTest())
            .replacingOccurrences(of: "/private/var/root/applift-bootstrap.", with: root.path + "/bootstrap.")
            .replacingOccurrences(of: " with administrator privileges", with: "")
        XCTAssertFalse(script.contains("with administrator privileges"))
        let output = try AppService.command("/usr/bin/osascript", ["-"], input: Data(script.utf8))
        XCTAssertEqual(output.0, 0, output.1)
        XCTAssertTrue(output.1.contains("production helper requires effective uid 0"), output.1)
        XCTAssertTrue(output.1.contains("\"bootstrap_exit\":1"), output.1)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        let corrupted = script.replacingOccurrences(of: EmbeddedPrivilegedHelper.binarySHA256, with: String(repeating: "0", count: 64))
        let rejected = try AppService.command("/usr/bin/osascript", ["-"], input: Data(corrupted.utf8))
        XCTAssertNotEqual(rejected.0, 0)
        XCTAssertTrue(rejected.1.contains("digest mismatch"), rejected.1)
        XCTAssertFalse(rejected.1.contains("production helper requires effective uid 0"))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
    }
    func testPrivilegedScopeRejectsOtherRootsAndAmbiguousPaths() throws {
        XCTAssertNoThrow(try PrivilegedRequest.validateTargetPath("/Applications/Test 'App'.app"))
        XCTAssertNoThrow(try PrivilegedRequest.validateTargetPath("/Applications/Utilities/Example.app"))
        for path in ["/System/Applications/Foo.app", "/Applications2/Foo.app", "/Applications/../System/Foo.app", "/Applications/./Foo.app", "/Applications//Foo.app", "/Applications/Foo.app/", "/Applications/file.txt", "relative.app", "/Applications/Foo.app\0ignored"] {
            XCTAssertThrowsError(try PrivilegedRequest.validateTargetPath(path), path)
        }
    }
}
