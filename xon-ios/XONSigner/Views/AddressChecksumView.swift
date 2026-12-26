import SwiftUI
import CryptoKit

/// Deterministic 8x8 mirrored identicon derived from SHA-256(address).
/// Mirrors the left 4 columns to the right — classic blockie style.
struct IdenticonView: View {
    let seed: Data   // 32-byte SHA-256 digest
    var size: CGFloat = 96

    /// 8x8 grid of Bool, mirrored horizontally.
    private var cells: [[Bool]] {
        var g = [[Bool]](repeating: [Bool](repeating: false, count: 8), count: 8)
        for y in 0..<8 {
            for x in 0..<4 {
                let byte = seed[(y * 4 + x) % seed.count]
                let bit = (byte >> ((y * 4 + x) % 8)) & 1
                g[y][x] = bit == 1
                g[y][7 - x] = bit == 1
            }
        }
        return g
    }

    var body: some View {
        Canvas { ctx, canvasSize in
            let cell = canvasSize.width / 8
            for y in 0..<8 {
                for x in 0..<8 where cells[y][x] {
                    let rect = CGRect(x: CGFloat(x) * cell, y: CGFloat(y) * cell,
                                      width: cell, height: cell)
                    ctx.fill(Path(rect), with: .color(XonTheme.emerald))
                }
            }
        }
        .frame(width: size, height: size)
        .background(XonTheme.surfaceRaised)
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

/// Address rendering: 4-char monospaced chunks, first-6 / last-6 highlighted,
/// identicon on the left, optional trusted-contact pill.
struct AddressChecksumView: View {
    let address: String
    var showIdenticon = true
    var compact = false

    @State private var contacts: [String: String] = [:]

    private var normalized: String {
        address.hasPrefix("0x") ? String(address.dropFirst(2)) : address
    }

    private var contactLabel: String? {
        // Match case-insensitively; Solana/base58 is case-sensitive so try exact first.
        contacts[address] ?? contacts.first { $0.key.lowercased() == address.lowercased() }?.value
    }

    private var chunks: [String] {
        stride(from: 0, to: normalized.count, by: 4).map {
            String(normalized.dropFirst($0).prefix(4))
        }
    }

    private func isEdge(_ idx: Int) -> Bool {
        // Highlight chunks containing the first-6 / last-6 characters.
        let start = idx * 4
        let end = start + 4
        return start < 6 || end > normalized.count - 6
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            if showIdenticon, let seed = try? identiconSeed(address: address) {
                IdenticonView(seed: seed, size: compact ? 56 : 80)
            }
            VStack(alignment: .leading, spacing: 6) {
                if address.hasPrefix("0x") {
                    Text("0x")
                        .font(.system(.callout, design: .monospaced).weight(.bold))
                        .foregroundStyle(XonTheme.textSecondary)
                }
                Text(chunkedText)
                    .font(.system(.callout, design: .monospaced))
                    .foregroundStyle(XonTheme.textPrimary)
                    .textSelection(.enabled)
                if let label = contactLabel {
                    Text("✓ \(label)")
                        .font(.caption2.bold())
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(XonTheme.emerald.opacity(0.15))
                        .foregroundStyle(XonTheme.emerald)
                        .clipShape(Capsule())
                }
            }
        }
        .onAppear { contacts = XonVaultStorage.loadContacts() }
    }

    /// Attributed string: first-6 in mint, last-6 in blue, middle dim.
    private var chunkedText: AttributedString {
        var out = AttributedString()
        for (i, chunk) in chunks.enumerated() {
            var piece = AttributedString(chunk)
            if isEdge(i) {
                piece.foregroundColor = i * 4 < normalized.count / 2
                    ? Color(red: 0x00/255, green: 0xF5/255, blue: 0xA0/255)
                    : Color(red: 0x38/255, green: 0xBD/255, blue: 0xF8/255)
                piece.font = .system(.callout, design: .monospaced).weight(.bold)
            } else {
                piece.foregroundColor = XonTheme.textSecondary
            }
            out += piece
            if i < chunks.count - 1 { out += AttributedString(" ") }
        }
        return out
    }
}
