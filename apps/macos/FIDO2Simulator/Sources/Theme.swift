import SwiftUI
import AppKit

// The app's own identity: violet to blue, light and dark.
enum Theme {
    static func dyn(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) { a in
            let isDark = a.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let v = isDark ? dark : light
            return NSColor(red: CGFloat((v >> 16) & 255) / 255, green: CGFloat((v >> 8) & 255) / 255, blue: CGFloat(v & 255) / 255, alpha: 1)
        })
    }
    static let bg = dyn(0xF3F2FA, 0x14122A)
    static let panel = dyn(0xFFFFFF, 0x1D1A3B)
    static let ink = dyn(0x1D1A33, 0xF0EEFF)
    static let muted = dyn(0x6A6785, 0x9C99C4)
    static let line = dyn(0xE1DEF2, 0x322E5C)
    static let accent = dyn(0x6C4CF1, 0x9B84FF)
    static let accentSoft = dyn(0xECE8FF, 0x2B2560)
    static let ok = dyn(0x1F9D6B, 0x4ED6A0)
    static let warn = dyn(0xC98200, 0xF0B64A)
    static let warnSoft = dyn(0xFFF3D6, 0x3A2F12)
    static let bad = dyn(0xD4453B, 0xFF7A70)
    static let gradient = LinearGradient(colors: [Color(red: 0.42, green: 0.30, blue: 0.95), Color(red: 0.24, green: 0.78, blue: 1.0)], startPoint: .topLeading, endPoint: .bottomTrailing)
}
