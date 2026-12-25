import SwiftUI

struct FeedbackStatusView: View {

    let title: String
    let detail: String
    let tone: FeedbackTone
    let busy: Bool
    let showLog: () -> Void
    var textScale: CGFloat = 1
    private var color: Color {
        switch tone {
        case .neutral: UtilityPalette.secondary
        case .working: UtilityPalette.accent
        case .success: UtilityPalette.success
        case .failure: UtilityPalette.failure
        }
    }
    var body: some View {
        HStack(spacing: 9) {
            Group {
                if busy { ProgressView().controlSize(.small).tint(color) }
                else { Image(systemName: tone == .success ? "checkmark.circle.fill" : tone == .failure ? "exclamationmark.circle.fill" : "info.circle") }
            }.font(.system(size: 15)).frame(width: 18).foregroundStyle(color).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.system(size: 12 * textScale, weight: .medium)).foregroundStyle(color).fixedSize(horizontal: false, vertical: true)
                if !detail.isEmpty {
                    Text(detail).font(.system(size: 12 * textScale)).foregroundStyle(UtilityPalette.secondary).lineLimit(6).fixedSize(horizontal: false, vertical: true)
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .ignore).accessibilityLabel(detail.isEmpty ? title : title + "。" + detail)
            if tone == .failure { Button("查看日志", action: showLog).buttonStyle(UtilityPrimaryButtonStyle(prominent: false)) }
        }.padding(.horizontal, 10).padding(.vertical, 8).frame(minHeight: 42)
            .background(color.opacity(tone == .neutral ? 0.035 : 0.065), in: RoundedRectangle(cornerRadius: 8))
            .accessibilityElement(children: .contain).accessibilityLabel("操作状态")
    }
}
