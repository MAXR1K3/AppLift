import XCTest
import SwiftUI
import AppKit
@testable import AppLift

@MainActor
final class AccessibilityLayoutTests: XCTestCase {
    func testMainWindowFitsACompactUtilityWidth() async {
        let view = NSHostingView(rootView: MainView())
        XCTAssertLessThanOrEqual(view.fittingSize.width, 560)
    }
    func testPrimaryButtonDoesNotReserveAnOversizeColumn() async {
        let view = NSHostingView(rootView: Button("移除隔离") {}.buttonStyle(UtilityPrimaryButtonStyle()))
        XCTAssertLessThan(view.fittingSize.width, 145)
        XCTAssertGreaterThanOrEqual(view.fittingSize.height, 28)
    }
    private func height(detail: String, scale: CGFloat = 1) -> CGFloat {
        let view = NSHostingView(rootView: FeedbackStatusView(title: "操作未完成", detail: detail, tone: .failure, busy: false, showLog: {}, textScale: scale).frame(width: 620))
        view.layoutSubtreeIfNeeded()
        return view.fittingSize.height
    }
    func testLargerTextCanExpandFeedback() async {
        let text = "处理失败，请查看日志并检查路径权限。"
        XCTAssertGreaterThan(height(detail: text, scale: 1.8), height(detail: text))
    }
    func testLongFeedbackCanGrowRatherThanClippingToOneFixedRow() async {
        let short = height(detail: "请查看日志。")
        let long = height(detail: String(repeating: "路径或文件权限发生变化，请先查看完整日志再决定是否重试。", count: 8))
        XCTAssertGreaterThan(long, short + 20)
    }
}
