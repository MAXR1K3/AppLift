import SwiftUI

struct ConfirmationDecision {
    var accepted = false
    mutating func consume() -> Bool {
        defer { accepted = false }
        return accepted
    }
}

struct PathConfirmationView: View {
    let targetPath: String
    let actionTitle: String
    let explanation: String
    let accept: () -> Void
    let cancel: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("确认执行\(actionTitle)？", systemImage: "signature").font(.title3.bold())
            Text("完整目标路径").font(.subheadline)
            ScrollView {
                Text(targetPath).font(.system(size: 12, design: .monospaced)).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityLabel("完整目标路径：" + targetPath)
            }.padding(10).frame(height: 88)
                .background(Color.primary.opacity(0.055), in: RoundedRectangle(cornerRadius: 8))
                .focusable().accessibilityLabel("完整目标路径，可滚动查看和选择复制")
            Text(explanation).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("取消", action: cancel).keyboardShortcut(.cancelAction)
                Button("确认执行\(actionTitle)", role: .destructive, action: accept)
                    .buttonStyle(.borderedProminent).tint(.red)
            }.controlSize(.regular)
        }.padding(20).frame(width: 444).background(UtilityPalette.background)
    }
}
