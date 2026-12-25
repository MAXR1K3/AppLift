import XCTest
import AppLiftCore
@testable import AppLift

final class ActionFeedbackTests: XCTestCase {
    func testBusyLabelsIdentifyTheActiveTaskAndBlockRepeatClicks() {
        let cases: [(WorkActivity, String)] = [(.operation, "正在处理…"), (.inspection, "正在检查…"), (.administratorSelfTest, "正在自检…")]
        for (activity, title) in cases {
            let feedback = ActionFeedback(action: .bypass, hasTarget: true, busy: true, activity: activity, outcome: .idle)
            XCTAssertEqual(feedback.primaryTitle, title)
            XCTAssertFalse(feedback.primaryEnabled)
            XCTAssertEqual(feedback.tone, .working)
        }
    }
    func testOperationOutcomesExposeRetryAndRepeatWithoutMislabelingSelfTest() {
        let failure = ActionFeedback(action: .bypass, hasTarget: true, busy: false, activity: .operation, outcome: .failure(.operation))
        XCTAssertEqual(failure.primaryTitle, "重试移除隔离")
        XCTAssertEqual(failure.tone, .failure)
        let success = ActionFeedback(action: .resign, hasTarget: true, busy: false, activity: .operation, outcome: .success(.operation))
        XCTAssertEqual(success.primaryTitle, "再次重签名")
        XCTAssertEqual(success.tone, .success)
        let selfTest = ActionFeedback(action: .bypass, hasTarget: true, busy: false, activity: .administratorSelfTest, outcome: .success(.administratorSelfTest))
        XCTAssertEqual(selfTest.primaryTitle, "移除隔离")
    }
    func testSuccessCopyDoesNotInventABackupWhenDisabled() {
        XCTAssertTrue(ActionFeedback.operationSuccessDetail(hasBackup: false).contains("本次未创建备份"))
        XCTAssertFalse(ActionFeedback.operationSuccessDetail(hasBackup: true).contains("本次未创建备份"))
    }
    func testOnlyResigningRequiresAnInAppConfirmation() {
        for action in [AssistantAction.bypass, .resign] {
            let feedback = ActionFeedback(action: action, hasTarget: true, busy: false, activity: .operation, outcome: .idle)
            XCTAssertEqual(feedback.requiresConfirmation, action == .resign)
        }
    }
    func testOpenApplicationIsOfferedOnlyAfterSuccessfulTargetOperation() {
        for action in [AssistantAction.bypass, .resign] {
            let success = ActionFeedback(action: action, hasTarget: true, busy: false, activity: .operation, outcome: .success(.operation))
            XCTAssertTrue(success.offersOpenApplication)
            for outcome in [FeedbackOutcome.idle, .information, .failure(.operation), .success(.inspection), .success(.administratorSelfTest)] {
                let other = ActionFeedback(action: action, hasTarget: true, busy: false, activity: .operation, outcome: outcome)
                XCTAssertFalse(other.offersOpenApplication)
            }
        }
    }
    func testBusyOrMissingTargetNeverOffersOpenApplication() {
        let busy = ActionFeedback(action: .bypass, hasTarget: true, busy: true, activity: .operation, outcome: .success(.operation))
        let missing = ActionFeedback(action: .bypass, hasTarget: false, busy: false, activity: .operation, outcome: .success(.operation))
        XCTAssertFalse(busy.offersOpenApplication)
        XCTAssertFalse(missing.offersOpenApplication)
    }
    func testEmptySelectionKeepsActionVisibleButDisabled() {
        let feedback = ActionFeedback(action: .bypass, hasTarget: false, busy: false, activity: .operation, outcome: .idle)
        XCTAssertEqual(feedback.primaryTitle, "移除隔离")
        let resign = ActionFeedback(action: .resign, hasTarget: false, busy: false, activity: .operation, outcome: .idle)
        XCTAssertEqual(resign.primaryTitle, "重签名")
        XCTAssertFalse(resign.primaryEnabled)
        XCTAssertFalse(feedback.primaryEnabled)
        XCTAssertEqual(feedback.tone, .neutral)
    }
}
