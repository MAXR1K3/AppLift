import XCTest
@testable import AppLift

@MainActor
final class TargetQuitTests: XCTestCase {
    func testWaitDoesNotCompleteUntilTargetIsGone() async throws {
        var checks = 0
        try await TargetQuit.wait(timeout: .seconds(1), interval: .milliseconds(1)) {
            checks += 1
            return checks < 3
        }
        XCTAssertEqual(checks, 3)
    }

    func testStillRunningAtDeadlineStopsContinuation() async {
        do {
            try await TargetQuit.wait(timeout: .zero, interval: .milliseconds(1)) { true }
            XCTFail("A still-running target must block continuation")
        } catch {
            XCTAssertEqual(error as? TargetQuit, .stillRunning)
        }
    }
}
