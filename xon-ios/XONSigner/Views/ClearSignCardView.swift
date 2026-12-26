import SwiftUI

/// Clear-Signing 2.0 visual verification card.
///
/// Renders the directional asset flow (outgoing -> incoming), protocol badge,
/// network fee, identicon-verified destination, and a top risk banner.
/// When the decoded risk level is CRITICAL the sign action is gated behind an
/// explicit "I understand the risk" acknowledgment checkbox.
struct ClearSignCardView: View {
    let decoded: FfiDecodedTx
    let flow: FfiAssetFlow?

    /// Destination address to render with identicon/checksum (first action
    /// with a toAddress wins; PSBT/Solana fall back to nil).
    var destinationAddress: String? {
        decoded.actions.lazy.compactMap(\.toAddress).first
    }

    /// True when the user must tick the danger acknowledgment before signing.
    var requiresDangerAck: Bool {
        decoded.level == .critical
    }

    var body: some View {
        VStack(spacing: 0) {
            // ---- Risk banner ----
            riskBanner

            // ---- Flow visualization ----
            if let flow {
                flowSection(flow)
            } else {
                legacyActionsSection
            }

            // ---- Destination ----
            if let addr = destinationAddress {
                VStack(alignment: .leading, spacing: 8) {
                    Text("DESTINATION")
                        .font(.caption2.bold().monospaced())
                        .foregroundStyle(XonTheme.textSecondary)
                    AddressChecksumView(address: addr)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(XonTheme.surface)
            }

            // ---- Risk details ----
            if !decoded.risks.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(Array(decoded.risks.enumerated()), id: \.offset) { _, r in
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(XonTheme.riskColor(r.level))
                            Text(r.message)
                                .font(.caption)
                                .foregroundStyle(XonTheme.textSecondary)
                        }
                    }
                }
                .padding()
            }

            if decoded.durableNonce {
                Label("Durable nonce — immune to blockhash expiry",
                      systemImage: "checkmark.shield")
                    .font(.caption)
                    .foregroundStyle(XonTheme.emerald)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal)
                    .padding(.bottom, 8)
            }
        }
        .background(Color(red: 0x12/255, green: 0x12/255, blue: 0x16/255))
        .clipShape(RoundedRectangle(cornerRadius: 16))
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(XonTheme.hairline, lineWidth: 1)
        )
    }

    // MARK: - Risk banner

    private var riskBanner: some View {
        HStack {
            Text(XonTheme.riskLabel(decoded.level) + (decoded.level == .critical ? " DANGER" : ""))
                .font(.headline.bold().monospaced())
                .foregroundStyle(.black)
            Spacer()
            Text(decoded.chain.uppercased())
                .font(.caption.bold().monospaced())
                .foregroundStyle(.black.opacity(0.7))
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(XonTheme.riskColor(decoded.level))
        .clipShape(UnevenRoundedRectangle(topLeadingRadius: 16, topTrailingRadius: 16))
    }

    // MARK: - Flow section

    private func flowSection(_ f: FfiAssetFlow) -> some View {
        VStack(spacing: 12) {
            // Directional arrow row: outgoing -> incoming
            HStack(alignment: .center, spacing: 12) {
                assetColumn(f.outgoing, isOutgoing: true)
                Image(systemName: arrowIcon)
                    .font(.title2.bold())
                    .foregroundStyle(XonTheme.textSecondary)
                if let inc = f.incoming {
                    assetColumn(inc, isOutgoing: false)
                } else {
                    assetColumn(nil, isOutgoing: false, placeholder: flowPlaceholder)
                }
            }
            .padding(.horizontal)
            .padding(.top, 16)

            // Protocol + network + fee metadata row
            HStack(spacing: 8) {
                if let p = f.protocolName {
                    badge(p, color: XonTheme.emerald)
                }
                badge(f.networkBadge, color: XonTheme.textSecondary)
                if let fee = f.networkFee {
                    Text("fee \(fee)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(XonTheme.textSecondary)
                }
                Spacer()
            }
            .padding(.horizontal)
            .padding(.bottom, 8)
        }
    }

    private var arrowIcon: String {
        switch flow?.kind {
        case .swap: return "arrow.left.arrow.right"
        case .send: return "arrow.up.right"
        case .tokenApproval, .authorityChange: return "exclamationmark.shield"
        case .nftTransfer: return "photo.stack"
        default: return "arrow.right"
        }
    }

    private var flowPlaceholder: String {
        switch flow?.kind {
        case .swap: return "RECEIVE"
        case .tokenApproval: return "APPROVAL"
        case .nftTransfer: return "NFT CONTROL"
        case .authorityChange: return "AUTHORITY"
        default: return "—"
        }
    }

    private func assetColumn(_ asset: FfiAsset?, isOutgoing: Bool,
                             placeholder: String? = nil) -> some View {
        VStack(alignment: isOutgoing ? .leading : .trailing, spacing: 4) {
            Text(isOutgoing ? "YOU SEND" : (flow?.kind == .swap ? "YOU RECEIVE" : "RESULT"))
                .font(.caption2.bold().monospaced())
                .foregroundStyle(XonTheme.textSecondary)
            if let a = asset {
                Text("\(isOutgoing ? "−" : "+")\(a.formatted.isEmpty ? a.amountRaw : a.formatted) \(a.symbol)")
                    .font(.title3.bold().monospaced())
                    .foregroundStyle(isOutgoing ? XonTheme.crimson : XonTheme.emerald)
                if let c = a.contract {
                    Text(c)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(XonTheme.textSecondary)
                        .lineLimit(1)
                }
            } else {
                Text(placeholder ?? "—")
                    .font(.title3.bold().monospaced())
                    .foregroundStyle(XonTheme.textSecondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: isOutgoing ? .leading : .trailing)
    }

    // MARK: - Fallback actions list (EIP-712 / undecodable flows)

    private var legacyActionsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(Array(decoded.actions.enumerated()), id: \.offset) { _, a in
                VStack(alignment: .leading, spacing: 4) {
                    Text(a.description)
                        .font(.subheadline)
                        .foregroundStyle(XonTheme.textPrimary)
                    if let to = a.toAddress {
                        Text("→ \(to)")
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(XonTheme.emerald)
                            .lineLimit(1)
                    }
                    if let amt = a.amountRaw {
                        Text("amount: \(amt)\(a.token.map { " \($0)" } ?? "")")
                            .font(.caption.monospaced())
                            .foregroundStyle(XonTheme.textSecondary)
                    }
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(XonTheme.surface)
                .clipShape(RoundedRectangle(cornerRadius: 10))
            }
            .padding()
        }
    }

    private func badge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.bold().monospaced())
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

/// Danger acknowledgment checkbox — required before signing CRITICAL txs.
struct DangerAckView: View {
    @Binding var acknowledged: Bool

    var body: some View {
        Button {
            acknowledged.toggle()
        } label: {
            HStack(spacing: 10) {
                Image(systemName: acknowledged ? "checkmark.square.fill" : "square")
                    .foregroundStyle(acknowledged ? XonTheme.crimson : XonTheme.textSecondary)
                Text("I understand this transaction is flagged CRITICAL DANGER and may result in total loss of funds.")
                    .font(.caption)
                    .foregroundStyle(XonTheme.textPrimary)
                    .multilineTextAlignment(.leading)
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(XonTheme.crimson.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(.plain)
    }
}
