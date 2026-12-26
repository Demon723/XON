import SwiftUI

/// Matte Obsidian design system — dark-mode only.
enum XonTheme {
    static let obsidian = Color(red: 0x0A / 255, green: 0x0A / 255, blue: 0x0C / 255)
    static let surface = Color(red: 0x14 / 255, green: 0x14 / 255, blue: 0x18 / 255)
    static let surfaceRaised = Color(red: 0x1C / 255, green: 0x1C / 255, blue: 0x22 / 255)
    static let emerald = Color(red: 0x10 / 255, green: 0xB9 / 255, blue: 0x81 / 255)
    static let amber = Color(red: 0xF5 / 255, green: 0x9E / 255, blue: 0x0B / 255)
    static let crimson = Color(red: 0xEF / 255, green: 0x44 / 255, blue: 0x44 / 255)
    static let textPrimary = Color.white
    static let textSecondary = Color(white: 0.6)
    static let hairline = Color(white: 0.12)

    static func riskColor(_ level: FfiRiskLevel) -> Color {
        switch level {
        case .safe: return emerald
        case .caution: return amber
        case .warning: return Color(red: 1.0, green: 0.6, blue: 0.1)
        case .critical: return crimson
        @unknown default: return textSecondary
        }
    }

    static func riskLabel(_ level: FfiRiskLevel) -> String {
        switch level {
        case .safe: return "SAFE"
        case .caution: return "CAUTION"
        case .warning: return "WARNING"
        case .critical: return "CRITICAL"
        @unknown default: return "UNKNOWN"
        }
    }
}
