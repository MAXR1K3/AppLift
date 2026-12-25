import SwiftUI

enum UtilityPalette {
    static let background = Color(nsColor: .windowBackgroundColor)
    static let foreground = Color.primary
    static let secondary = Color.primary.opacity(0.72)
    static let accent = Color.blue
    static let primary = Color(red: 0.10, green: 0.37, blue: 0.80)
    static let primaryHover = Color(red: 0.13, green: 0.41, blue: 0.84)
    static let success = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor.systemMint : NSColor(red: 0.01, green: 0.43, blue: 0.28, alpha: 1)
    })
    static let failure = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor.systemPink.highlight(withLevel: 0.35) ?? .systemRed
            : NSColor(red: 0.74, green: 0.14, blue: 0.17, alpha: 1)
    })
}

struct UtilityPrimaryButtonStyle: ButtonStyle {
    var prominent = true
    func makeBody(configuration: Configuration) -> some View {
        StyledBody(label: configuration.label, pressed: configuration.isPressed, prominent: prominent)
    }
    private struct StyledBody<Label: View>: View {
        let label: Label
        let pressed: Bool
        let prominent: Bool
        @Environment(\.isEnabled) private var enabled
        @Environment(\.accessibilityReduceMotion) private var reduceMotion
        @State private var hovered = false
        var body: some View {
            label
                .font(.system(size: 13, weight: prominent ? .semibold : .medium))
                .padding(.horizontal, 12).padding(.vertical, 5)
                .frame(minHeight: 34)
                .foregroundStyle(enabled ? (prominent ? Color.white : UtilityPalette.foreground) : UtilityPalette.secondary)
                .background(fill, in: RoundedRectangle(cornerRadius: 9))
                .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(Color.primary.opacity(enabled ? (hovered ? 0.22 : 0.12) : 0.06)))
                .contentShape(RoundedRectangle(cornerRadius: 9))
                .scaleEffect(pressed && !reduceMotion ? 0.98 : 1)
                .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: pressed)
                .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: hovered)
                .onHover { hovered = $0 }
        }
        private var fill: Color {
            guard enabled else { return Color.primary.opacity(0.05) }
            if prominent { return (hovered && !pressed ? UtilityPalette.primaryHover : UtilityPalette.primary) }
            return Color.primary.opacity(pressed ? 0.16 : hovered ? 0.11 : 0.065)
        }
    }
}
