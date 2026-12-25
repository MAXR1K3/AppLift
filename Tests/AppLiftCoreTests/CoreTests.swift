import XCTest
@testable import AppLiftCore

final class CoreTests: XCTestCase {
    var scratch: URL { URL(fileURLWithPath: ProcessInfo.processInfo.environment["APPLIFT_TEST_TMPDIR"] ?? FileManager.default.currentDirectoryPath + "/.build/test-fixtures") }
    func fixture(_ root: URL) throws -> URL {
        let app = root.appendingPathComponent("Demo with 'quotes'.app")
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        let info: [String: Any] = ["CFBundleIdentifier": "local.applift.fixture", "CFBundleExecutable": "Demo", "CFBundleName": "Demo", "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: app.appendingPathComponent("Contents/MacOS/Demo"))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/xattr")
        process.arguments = ["-w", "com.apple.quarantine", "0083;00000000;AppLiftTest;", app.path]
        try process.run(); process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        return app
    }
    func testCreatesIndependentCopyAndPreservesOriginal() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        let target = try AppService.prepare(source, in: root.appendingPathComponent("output"), resign: false)
        XCTAssertNotEqual(source, target)
        XCTAssertTrue(FileManager.default.fileExists(atPath: target.appendingPathComponent("Contents/MacOS/Demo").path))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/xattr")
        process.arguments = ["-p", "com.apple.quarantine", source.path]
        try process.run(); process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0, "Original quarantine must remain")
        let check = Process()
        check.executableURL = URL(fileURLWithPath: "/usr/bin/xattr")
        check.arguments = ["-p", "com.apple.quarantine", target.path]
        try check.run(); check.waitUntilExit()
        XCTAssertNotEqual(check.terminationStatus, 0, "Copy quarantine must be removed")
    }
    func testAdHocResigningRepairsBrokenSignature() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        try FileManager.default.createDirectory(at: source.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try Data("original".utf8).write(to: source.appendingPathComponent("Contents/Resources/added.txt"))
        try AppService.checked("/usr/bin/codesign", ["--force", "--sign", "-", source.path])
        try Data("changed".utf8).write(to: source.appendingPathComponent("Contents/Resources/added.txt"))
        XCTAssertNotEqual(try AppService.command("/usr/bin/codesign", ["--verify", "--deep", "--strict", source.path]).0, 0)
        let target = try AppService.prepare(source, in: root.appendingPathComponent("output"), resign: true)
        XCTAssertEqual(try AppService.command("/usr/bin/codesign", ["--verify", "--deep", "--strict", target.path]).0, 0)
        XCTAssertNotEqual(try AppService.command("/usr/bin/codesign", ["--verify", "--deep", "--strict", source.path]).0, 0)
        let second = try AppService.prepare(source, in: root.appendingPathComponent("output"), resign: true)
        XCTAssertNotEqual(target, second)
    }
    func testRejectsExternalSymlinksWhenResigning() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        try FileManager.default.createSymbolicLink(at: source.appendingPathComponent("Contents/external"), withDestinationURL: URL(fileURLWithPath: "/usr/bin/true"))
        XCTAssertThrowsError(try AppService.prepare(source, in: root.appendingPathComponent("output"), resign: true))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("output").path).isEmpty)
    }
    func testNestedApplicationsAreResignedInsideOut() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        let helpers = source.appendingPathComponent("Contents/Helpers")
        try FileManager.default.createDirectory(at: helpers, withIntermediateDirectories: true)
        let child = try fixture(helpers)
        try AppService.checked("/usr/bin/codesign", ["--force", "--sign", "-", child.path])
        try AppService.checked("/usr/bin/codesign", ["--force", "--sign", "-", source.path])
        try FileManager.default.createDirectory(at: child.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try Data("nested change".utf8).write(to: child.appendingPathComponent("Contents/Resources/change.txt"))
        let target = try AppService.prepare(source, in: root.appendingPathComponent("output"), resign: true)
        XCTAssertEqual(try AppService.command("/usr/bin/codesign", ["--verify", "--deep", "--strict", target.path]).0, 0)
    }
    func testCommandTimeoutIsReported() throws {
        XCTAssertThrowsError(try AppService.command("/bin/sleep", ["10"], timeout: 0.05)) { error in
            XCTAssertTrue(error.localizedDescription.contains("超时"))
        }
    }
    func testCompatibilityCommandsMatchOriginalBinary() {
        let url = URL(fileURLWithPath: "/Applications/Test 'App'.app")
        let bypass = AssistantAction.bypass.invocation(for: url)
        XCTAssertEqual(bypass.0, "/usr/bin/xattr")
        XCTAssertEqual(bypass.1, ["-rd", "com.apple.quarantine", url.path])
        let resign = AssistantAction.resign.invocation(for: url)
        XCTAssertEqual(resign.0, "/usr/bin/codesign")
        XCTAssertEqual(resign.1, ["--force", "--deep", "--sign", "-", url.path])
    }
    func testCompatibilityBypassModifiesSelectedAppWithoutResigning() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        let executable = source.appendingPathComponent("Contents/MacOS/Demo")
        let before = try Data(contentsOf: executable)
        try AppService.checked("/usr/bin/xattr", ["-w", "com.apple.quarantine", "0083;00000000;AppLiftTest;", executable.path])
        try AppService.checked("/usr/bin/xattr", ["-w", "local.applift.preserve", "keep", source.path])
        _ = try AppService.apply(.bypass, to: source, administrator: false)
        XCTAssertNotEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", source.path]).0, 0)
        XCTAssertNotEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", executable.path]).0, 0)
        XCTAssertEqual(try Data(contentsOf: executable), before)
        XCTAssertEqual(try AppService.command("/usr/bin/xattr", ["-p", "local.applift.preserve", source.path]).1.trimmingCharacters(in: .whitespacesAndNewlines), "keep")
    }
    func testCompatibilityResignDoesNotAlsoRemoveQuarantine() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        _ = try AppService.apply(.resign, to: source, administrator: false)
        XCTAssertEqual(try AppService.command("/usr/bin/codesign", ["--verify", "--deep", "--strict", source.path]).0, 0)
        XCTAssertEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", source.path]).0, 0)
        XCTAssertTrue(try AppService.command("/usr/bin/codesign", ["-d", "--verbose=2", source.path]).1.contains("Signature=adhoc"))
    }
    func testCommandsDoNotInterpretShellMetacharacters() throws {
        let marker = scratch.appendingPathComponent("applift-injection-" + UUID().uuidString).path
        let payload = "a'\"\\;$(touch \(marker))"
        let result = try AppService.command("/usr/bin/printf", ["%s", payload])
        XCTAssertEqual(result.0, 0, result.1)
        XCTAssertEqual(result.1.trimmingCharacters(in: .newlines), payload)
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))
    }
    func testCompatibilityBackupPreservesSourceAndQuarantine() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        let backup = try AppService.createBackup(of: source, in: root.appendingPathComponent("backups"))
        XCTAssertNotEqual(source, backup)
        XCTAssertEqual(try Data(contentsOf: source.appendingPathComponent("Contents/MacOS/Demo")), try Data(contentsOf: backup.appendingPathComponent("Contents/MacOS/Demo")))
        _ = try AppService.apply(.bypass, to: source, administrator: false)
        XCTAssertEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", backup.path]).0, 0)
    }
    func testCompatibilityRejectsExternalLinksBeforeMutation() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        try FileManager.default.createSymbolicLink(at: source.appendingPathComponent("Contents/outside"), withDestinationURL: URL(fileURLWithPath: "/usr/bin/true"))
        for action in AssistantAction.allCases {
            XCTAssertThrowsError(try AppService.apply(action, to: source, administrator: false))
        }
        XCTAssertEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", source.path]).0, 0)
    }
    func testLegacyCopyRejectsExternalReferencesWithoutResigning() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        try FileManager.default.createSymbolicLink(at: source.appendingPathComponent("Contents/outside"), withDestinationURL: URL(fileURLWithPath: "/usr/bin/true"))
        XCTAssertThrowsError(try AppService.prepare(source, in: root.appendingPathComponent("output"), resign: false))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("output").path).isEmpty)
        XCTAssertEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", source.path]).0, 0)
    }
    func testPrivilegedAvailabilityRequiresEmbeddedPayload() {
        XCTAssertEqual(AppService.supportsAdministratorExecution, PrivilegedExecutor.isAvailable)
    }
    func testAdministratorRequestFailsBeforeAnyMutation() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        XCTAssertThrowsError(try PrivilegedRequest.capture(.bypass, target: source))
        XCTAssertEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", source.path]).0, 0)
    }
    func testChangedSourceAfterBackupIsRejectedBeforeMutation() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        let saved = try AppService.createBackupReceipt(of: source, in: root.appendingPathComponent("backups"))
        try Data("updated".utf8).write(to: source.appendingPathComponent("Contents/update.txt"))
        XCTAssertThrowsError(try AppService.apply(.bypass, to: source, expected: saved.source)) { error in
            XCTAssertEqual((error as? OperationFailure)?.mutationPossible, false)
            XCTAssertEqual((error as? OperationFailure)?.phase, .preflight)
        }
        XCTAssertEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", source.path]).0, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: saved.url.appendingPathComponent("Contents/update.txt").path))
    }
    func testStableBackupReceiptCanBeApplied() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try fixture(root)
        let saved = try AppService.createBackupReceipt(of: source, in: root.appendingPathComponent("backups"))
        _ = try AppService.apply(.bypass, to: source, expected: saved.source)
        XCTAssertNotEqual(try AppService.command("/usr/bin/xattr", ["-p", "com.apple.quarantine", source.path]).0, 0)
    }
    func testRootIdentityIsRejected() {
        XCTAssertThrowsError(try AppService.requireUnprivilegedUser(0)) { error in
            XCTAssertEqual((error as? OperationFailure)?.mutationPossible, false)
        }
        XCTAssertNoThrow(try AppService.requireUnprivilegedUser(501))
    }
    func testRejectsNonApplication() throws {
        let root = scratch.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        XCTAssertThrowsError(try AppService.validate(root))
    }
}
