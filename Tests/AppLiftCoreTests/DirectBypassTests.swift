import XCTest
import Darwin
@testable import AppLiftCore

final class DirectBypassTests: XCTestCase {
    let fm = FileManager.default
    func withFixture(_ body: (URL, URL) throws -> Void) throws {
        let base = URL(fileURLWithPath: ProcessInfo.processInfo.environment["APPLIFT_TEST_TMPDIR"] ?? FileManager.default.currentDirectoryPath + "/.build/test-fixtures")
        let root = base.appendingPathComponent("direct-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        let app = try CoreTests().fixture(root)
        try body(root, app)
    }

    func setAttribute(_ url: URL, name: String, value: String) throws {
        let data = Data(value.utf8)
        let result = data.withUnsafeBytes { bytes in
            url.path.withCString { setxattr($0, name, bytes.baseAddress, bytes.count, 0, XATTR_NOFOLLOW) }
        }
        guard result == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    }

    func attribute(_ url: URL, name: String = "com.apple.quarantine") throws -> Data? {
        let size = url.path.withCString { getxattr($0, name, nil, 0, 0, XATTR_NOFOLLOW) }
        if size < 0 && errno == ENOATTR { return nil }
        guard size >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        var data = Data(count: size)
        let count = data.withUnsafeMutableBytes { bytes in
            url.path.withCString { getxattr($0, name, bytes.baseAddress, bytes.count, 0, XATTR_NOFOLLOW) }
        }
        guard count == size else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        return data
    }

    func testDirectBypassPreservesInPlaceAppAndPrivateOriginalBackup() throws {
        try withFixture { root, app in
            let file = app.appendingPathComponent("Contents/MacOS/Demo")
            let link = app.appendingPathComponent("Contents/Current")
            try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "MacOS/Demo")
            try setAttribute(file, name: "com.apple.quarantine", value: "0083;00000000;AppLiftTest;")
            try setAttribute(link, name: "com.apple.quarantine", value: "0083;00000000;AppLiftTest;")
            try setAttribute(app, name: "local.applift.keep", value: "keep-root")
            try setAttribute(file, name: "local.applift.keep", value: "keep-file")
            try setAttribute(link, name: "local.applift.keep", value: "keep-link")
            let before = try DirectBypassManifest.capture(app)
            let originalQ = try attribute(link)
            let result = try AppService.bypassDirectly(app, backupDirectory: root.appendingPathComponent("backups"))
            XCTAssertEqual(result.clearedItems, 3)
            XCTAssertEqual(try DirectBypassManifest.capture(app), before)
            XCTAssertEqual(try DirectBypassManifest.capture(result.backupURL).content, before.content)
            for (url, expected) in [(app, "keep-root"), (file, "keep-file"), (link, "keep-link")] {
                XCTAssertNil(try attribute(url))
                XCTAssertEqual(try attribute(url, name: "local.applift.keep"), Data(expected.utf8))
            }
            XCTAssertEqual(try attribute(result.backupURL.appendingPathComponent("Contents/Current")), originalQ)
            XCTAssertNotNil(try attribute(result.backupURL))
            XCTAssertNotNil(try attribute(result.backupURL.appendingPathComponent("Contents/MacOS/Demo")))
            XCTAssertEqual(try DirectBypassManifest.info(result.backupURL.deletingLastPathComponent()).st_mode & 0o777, 0o700)
            XCTAssertTrue(result.log.contains("未自动打开"))
        }
    }

    func testRejectsRegularHardlinksBeforeAnySourceMutation() throws {
        try withFixture { root, app in
            let file = app.appendingPathComponent("Contents/MacOS/Demo")
            let alias = root.appendingPathComponent("outside-alias")
            XCTAssertEqual(link(file.path, alias.path), 0)
            let original = try attribute(app)
            let directory = root.appendingPathComponent("backups")
            XCTAssertThrowsError(try AppService.bypassDirectly(app, backupDirectory: directory)) { error in
                guard let error = error as? DirectBypassFailure else { return XCTFail("Wrong error: \(error)") }
                XCTAssertEqual(error.phase, .preflight)
                XCTAssertFalse(error.mutationPossible)
                XCTAssertNil(error.backupURL)
                XCTAssertTrue(error.message.contains("硬链接"))
            }
            XCTAssertEqual(try attribute(app), original)
            XCTAssertFalse(fm.fileExists(atPath: directory.path))
        }
    }

    func testRejectsOverlappingBackupDirectoriesBeforeCreatingSession() throws {
        try withFixture { root, app in
            let original = try attribute(app)
            let alias = root.appendingPathComponent("source-alias")
            try fm.createSymbolicLink(at: alias, withDestinationURL: app)
            for directory in [app, app.appendingPathComponent("new-backup"), root, alias.appendingPathComponent("new-backup")] {
                XCTAssertThrowsError(try AppService.bypassDirectly(app, backupDirectory: directory)) { error in
                    guard let error = error as? DirectBypassFailure else { return XCTFail("Wrong error") }
                    XCTAssertEqual(error.phase, .preflight)
                    XCTAssertFalse(error.mutationPossible)
                    XCTAssertNil(error.backupURL)
                    XCTAssertTrue(error.message.contains("重叠"))
                }
            }
            XCTAssertEqual(try attribute(app), original)
            XCTAssertFalse(fm.fileExists(atPath: app.appendingPathComponent("new-backup").path))
        }
    }

    func testNodeValidationRejectsNonCurrentOwnerWithoutPrivileges() throws {
        try withFixture { _, app in
            var value = try DirectBypassManifest.info(app)
            value.st_uid = geteuid() == 501 ? 502 : 501
            XCTAssertThrowsError(try DirectBypassManifest.validateNode(value, at: app)) { error in
                XCTAssertTrue(error.localizedDescription.contains("所有者"))
            }
            XCTAssertNoThrow(try DirectBypassManifest.validateNode(DirectBypassManifest.info(app), at: app))
        }
    }

    func testIdentityRevalidationRejectsReplacedNodeBeforeRemoval() throws {
        try withFixture { root, app in
            let key = "Contents/MacOS/Demo"
            let file = app.appendingPathComponent(key)
            let before = try DirectBypassManifest.capture(app)
            XCTAssertNoThrow(try before.validateIdentity(app, key: key))
            // Keep the old inode alive to make replacement deterministic even on inode-reusing filesystems.
            let displaced = root.appendingPathComponent("displaced")
            try fm.moveItem(at: file, to: displaced)
            try fm.copyItem(at: displaced, to: file)
            XCTAssertEqual(try DirectBypassManifest.capture(app).content, before.content)
            XCTAssertThrowsError(try before.validateIdentity(app, key: key))
            XCTAssertNotNil(try attribute(app))
        }
    }

    func testBackupDirectoryFailureLeavesSourceUntouched() throws {
        try withFixture { root, app in
            let blocked = root.appendingPathComponent("not-a-directory")
            try Data("block".utf8).write(to: blocked)
            let before = try DirectBypassManifest.capture(app)
            let q = try attribute(app)
            XCTAssertThrowsError(try AppService.bypassDirectly(app, backupDirectory: blocked)) { error in
                guard let error = error as? DirectBypassFailure else { return XCTFail("Wrong error") }
                XCTAssertEqual(error.phase, .preflight)
                XCTAssertFalse(error.mutationPossible)
                XCTAssertNil(error.backupURL)
            }
            XCTAssertEqual(try DirectBypassManifest.capture(app), before)
            XCTAssertEqual(try attribute(app), q)
        }
    }

    func testExternalAndDanglingLinksAreRejectedWithoutMutation() throws {
        for destination in ["/usr/bin/true", "missing-target"] {
            try withFixture { root, app in
                let link = app.appendingPathComponent("Contents/link")
                try fm.createSymbolicLink(atPath: link.path, withDestinationPath: destination)
                let q = try attribute(app)
                let directory = root.appendingPathComponent("backups")
                XCTAssertThrowsError(try AppService.bypassDirectly(app, backupDirectory: directory)) { error in
                    guard let error = error as? DirectBypassFailure else { return XCTFail("Wrong error") }
                    XCTAssertEqual(error.phase, .preflight)
                    XCTAssertFalse(error.mutationPossible)
                    XCTAssertNil(error.backupURL)
                }
                XCTAssertEqual(try attribute(app), q)
                XCTAssertFalse(fm.fileExists(atPath: directory.path))
            }
        }
    }

    func testSpecialNodeIsRejectedWithoutOpeningFIFO() throws {
        try withFixture { root, app in
            let fifo = app.appendingPathComponent("Contents/fifo")
            XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
            let q = try attribute(app)
            XCTAssertThrowsError(try AppService.bypassDirectly(app, backupDirectory: root.appendingPathComponent("backups"))) { error in
                guard let error = error as? DirectBypassFailure else { return XCTFail("Wrong error") }
                XCTAssertFalse(error.mutationPossible)
                XCTAssertNil(error.backupURL)
                XCTAssertTrue(error.message.contains("特殊节点"))
            }
            XCTAssertEqual(try attribute(app), q)
        }
    }

    func testSymlinkTargetRevalidationRejectsRetargeting() throws {
        try withFixture { _, app in
            let key = "Contents/Current"
            let link = app.appendingPathComponent(key)
            try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "MacOS/Demo")
            let before = try DirectBypassManifest.capture(app)
            XCTAssertNoThrow(try before.validateIdentity(app, key: key))
            try fm.removeItem(at: link)
            try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "/usr/bin/true")
            XCTAssertThrowsError(try before.validateIdentity(app, key: key))
        }
    }

    func testRemovalFailureReportsWhetherEarlierItemsChangedAndRetainsBackup() throws {
        for removeRootQuarantine in [false, true] {
            try withFixture { root, app in
                let locked = app.appendingPathComponent("Contents/zz-locked")
                try Data("immutable".utf8).write(to: locked)
                try setAttribute(locked, name: "com.apple.quarantine", value: "0083;00000000;AppLiftTest;")
                if removeRootQuarantine {
                    XCTAssertEqual(removexattr(app.path, "com.apple.quarantine", XATTR_NOFOLLOW), 0)
                }
                var retained: URL?
                defer {
                    _ = chflags(locked.path, 0)
                    if let retained { _ = chflags(retained.appendingPathComponent("Contents/zz-locked").path, 0) }
                }
                do {
                    // Some versions of ditto cannot copy immutable files. Lock only the
                    // source after the backup so this tests the execution failure on every host.
                    _ = try AppService.bypassDirectly(app, backupDirectory: root.appendingPathComponent("backups")) {
                        XCTAssertEqual(chflags(locked.path, UInt32(UF_IMMUTABLE)), 0)
                    }
                    XCTFail("Immutable node must prevent removal")
                } catch let error as DirectBypassFailure {
                    retained = error.backupURL
                    XCTAssertEqual(error.phase, .execution, error.message)
                    XCTAssertEqual(error.mutationPossible, !removeRootQuarantine, error.message)
                    let backup = try XCTUnwrap(error.backupURL)
                    XCTAssertTrue(fm.fileExists(atPath: backup.path))
                    XCTAssertNotNil(try attribute(backup.appendingPathComponent("Contents/zz-locked")))
                    XCTAssertEqual(try DirectBypassManifest.info(backup.deletingLastPathComponent()).st_mode & 0o777, 0o700)
                    XCTAssertNotNil(try attribute(locked))
                    XCTAssertNil(try attribute(app))
                }
            }
        }
    }

    func testDittoFailureRetainsPrivateSessionWithoutChangingSource() throws {
        try withFixture { root, app in
            let directory = root.appendingPathComponent("backups")
            try fm.createDirectory(at: directory, withIntermediateDirectories: true)
            let rule = "user:\(NSUserName()) deny writeextattr,file_inherit,directory_inherit"
            let acl = try AppService.command("/bin/chmod", ["+a", rule, directory.path])
            XCTAssertEqual(acl.0, 0, acl.1)
            let before = try DirectBypassManifest.capture(app)
            let q = try attribute(app)
            XCTAssertThrowsError(try AppService.bypassDirectly(app, backupDirectory: directory)) { error in
                guard let error = error as? DirectBypassFailure else { return XCTFail("Wrong error") }
                XCTAssertEqual(error.phase, .preflight)
                XCTAssertFalse(error.mutationPossible)
                guard let backup = error.backupURL else { return XCTFail("A failed copy must retain its session: \(error.message)") }
                XCTAssertTrue(fm.fileExists(atPath: backup.deletingLastPathComponent().path))
                XCTAssertEqual(try? DirectBypassManifest.info(backup.deletingLastPathComponent()).st_mode & 0o777, 0o700)
                XCTAssertTrue(error.message.contains("ditto 备份失败"), error.message)
            }
            XCTAssertEqual(try DirectBypassManifest.capture(app), before)
            XCTAssertEqual(try attribute(app), q)
        }
    }

    func testBackupOverlapCannotBeHiddenByFilesystemCaseAliases() throws {
        try withFixture { root, app in
            let alias = root.deletingLastPathComponent().appendingPathComponent(root.lastPathComponent.uppercased())
            guard fm.fileExists(atPath: alias.path), alias.path != root.path else {
                throw XCTSkip("Requires a case-insensitive fixture volume")
            }
            let original = try attribute(app)
            XCTAssertThrowsError(try AppService.bypassDirectly(app, backupDirectory: alias)) { error in
                guard let error = error as? DirectBypassFailure else { return XCTFail("Wrong error") }
                XCTAssertFalse(error.mutationPossible)
                XCTAssertNil(error.backupURL)
                XCTAssertTrue(error.message.contains("重叠"))
            }
            XCTAssertEqual(try attribute(app), original)
        }
    }

    func testContentManifestIgnoresTimestampsButDetectsChangedBytes() throws {
        try withFixture { _, app in
            let file = app.appendingPathComponent("Contents/MacOS/Demo")
            let before = try DirectBypassManifest.capture(app)
            try fm.setAttributes([.modificationDate: Date(timeIntervalSince1970: 123456789)], ofItemAtPath: file.path)
            XCTAssertEqual(try DirectBypassManifest.capture(app).content, before.content)
            var bytes = try Data(contentsOf: file)
            bytes[bytes.startIndex] ^= 1
            try bytes.write(to: file)
            XCTAssertNotEqual(try DirectBypassManifest.capture(app).content, before.content)
        }
    }
}
