import XCTest
import AppKit
@testable import AppLift

@MainActor
final class WindowTests: XCTestCase {
    func testNewBypassDefaultsToTheVerifiedInPlaceMode() async {
        XCTAssertTrue(MainView.defaultDirectBypass)
    }
    func testNewOperationDefaultsToAdministratorAuthorization() async {
        XCTAssertTrue(MainView.defaultAdministrator)
    }
    final class OriginalDelegate: NSObject, NSWindowDelegate {
        var shouldClose = true
        var closeQueries = 0
        func windowShouldClose(_ sender: NSWindow) -> Bool { closeQueries += 1; return shouldClose }
        func windowDidResize(_ notification: Notification) {}
    }
    func testBusyWindowRejectsAllDelegateCloseRequests() async {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        let proxy = WindowCloseProxy()
        let original = OriginalDelegate()
        proxy.original = original
        AppDelegate.operationInProgress = true
        XCTAssertFalse(proxy.windowShouldClose(window))
        XCTAssertEqual(original.closeQueries, 0)
        AppDelegate.operationInProgress = false
        XCTAssertTrue(proxy.windowShouldClose(window))
        XCTAssertEqual(original.closeQueries, 1)
        original.shouldClose = false
        XCTAssertFalse(proxy.windowShouldClose(window))
    }
    func testProxyPreservesOriginalDelegateSelectors() async {
        let original = OriginalDelegate()
        let proxy = WindowCloseProxy()
        proxy.original = original
        let selector = #selector(NSWindowDelegate.windowDidResize(_:))
        XCTAssertTrue(proxy.responds(to: selector))
        XCTAssertTrue((proxy.forwardingTarget(for: selector) as? OriginalDelegate) === original)
    }
    func testBusyApplicationRefusesQuit() async {
        let delegate = AppDelegate()
        AppDelegate.operationInProgress = true
        XCTAssertEqual(delegate.applicationShouldTerminate(NSApplication.shared), .terminateCancel)
        AppDelegate.operationInProgress = false
        XCTAssertEqual(delegate.applicationShouldTerminate(NSApplication.shared), .terminateNow)
    }
}
