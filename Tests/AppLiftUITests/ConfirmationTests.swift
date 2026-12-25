import XCTest
import SwiftUI
import AppKit
@testable import AppLift

@MainActor
final class ConfirmationTests: XCTestCase {
    func testConfirmationIsConsumedExactlyOnceAndCancelNeverAccepts() async {
        var decision = ConfirmationDecision()
        XCTAssertFalse(decision.consume())
        decision.accepted = true
        XCTAssertTrue(decision.consume())
        XCTAssertFalse(decision.consume())
        decision.accepted = true
        decision.accepted = false
        XCTAssertFalse(decision.consume())
    }
    func testLongPathDoesNotMakeConfirmationUnbounded() async {
        let path = "/Applications/" + String(repeating: "很长的应用目录名称/", count: 100) + "测试.app"
        let view = NSHostingView(rootView: PathConfirmationView(targetPath: path, actionTitle: "绕过签名", explanation: "将保留原件并复核结果。", accept: {}, cancel: {}))
        XCTAssertLessThan(view.fittingSize.height, 480)
    }
}
