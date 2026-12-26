import SwiftUI

/// One-tap watch-only wallet export presets.
///
/// Each preset formats XON's public keys into the exact QR standard the
/// target wallet expects:
///  - MetaMask / Rabby  → ur:crypto-hdkey (EVM, BIP-84 zpub path)
///  - Sparrow / BlueWallet → zpub QR + output descriptor text
///  - Solflare / Phantom → ed25519 pubkey QR (ur:bytes)
struct ExportWalletSheet: View {
    @EnvironmentObject var session: XonSession
    @Environment(\.dismiss) private var dismiss

    enum Preset: String, CaseIterable, Identifiable {
        case metamask, sparrow, solana
        var id: String { rawValue }
        var title: String {
            switch self {
            case .metamask: return "MetaMask / Rabby"
            case .sparrow: return "Sparrow / BlueWallet"
            case .solana: return "Solflare / Phantom"
            }
        }
        var subtitle: String {
            switch self {
            case .metamask: return "EVM · crypto-hdkey QR"
            case .sparrow: return "Bitcoin · zpub descriptor"
            case .solana: return "Solana · ed25519 key"
            }
        }
        var icon: String {
            switch self {
            case .metamask: return "bolt.shield"
            case .sparrow: return "bitcoinsign.circle"
            case .solana: return "sun.max"
            }
        }
    }

    @State private var selected: Preset?
    @State private var fragments: [String] = []
    @State private var descriptor: String?
    @State private var error: String?
    @State private var qrIndex = 0
    @State private var showNonceGuide = false
    @State private var showTestScan = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    Text("Pair a watch-only wallet")
                        .font(.title3.bold())
                        .foregroundStyle(XonTheme.textPrimary)
                    Text("Pick your online wallet — XON shows the exact QR format it scans.")
                        .font(.subheadline)
                        .foregroundStyle(XonTheme.textSecondary)
                        .multilineTextAlignment(.center)

                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 12) {
                        ForEach(Preset.allCases) { p in
                            presetCard(p)
                        }
                    }

                    if !fragments.isEmpty {
                        QRDisplayView(payload: fragments[qrIndex % fragments.count])
                            .frame(width: 260, height: 260)
                        if fragments.count > 1 {
                            Text("\(qrIndex + 1) / \(fragments.count) — scan all frames")
                                .font(.caption.monospaced())
                                .foregroundStyle(XonTheme.textSecondary)
                            HStack {
                                Button("Prev") { qrIndex = max(0, qrIndex - 1) }
                                Button("Next") { qrIndex = min(fragments.count - 1, qrIndex + 1) }
                            }
                            .buttonStyle(.bordered)
                        }
                    }

                    if let descriptor {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("OUTPUT DESCRIPTOR")
                                .font(.caption2.bold().monospaced())
                                .foregroundStyle(XonTheme.textSecondary)
                            Text(descriptor)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(XonTheme.textPrimary)
                                .textSelection(.enabled)
                        }
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(XonTheme.surface)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                    }

                    if let error { Text(error).foregroundStyle(XonTheme.crimson).font(.caption) }

                    Button("Test Scan Loop") { showTestScan = true }
                        .font(.callout)
                        .foregroundStyle(XonTheme.emerald)

                    Spacer()
                }
                .padding(20)
            }
            .background(XonTheme.obsidian)
            .navigationTitle("Export Wallet")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
            .sheet(isPresented: $showNonceGuide) { NonceGuideSheet() }
            .sheet(isPresented: $showTestScan) { TestScanSheet() }
        }
    }

    private func presetCard(_ p: Preset) -> some View {
        Button {
            select(p)
        } label: {
            VStack(spacing: 8) {
                Image(systemName: p.icon)
                    .font(.title2)
                    .foregroundStyle(selected == p ? XonTheme.emerald : XonTheme.textSecondary)
                Text(p.title)
                    .font(.callout.bold())
                    .foregroundStyle(XonTheme.textPrimary)
                Text(p.subtitle)
                    .font(.caption2)
                    .foregroundStyle(XonTheme.textSecondary)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 18)
            .background(selected == p ? XonTheme.emerald.opacity(0.1) : XonTheme.surface)
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(selected == p ? XonTheme.emerald : XonTheme.hairline, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Preset generation

    private func select(_ p: Preset) {
        selected = p
        fragments = []
        descriptor = nil
        error = nil
        qrIndex = 0
        Task { await generate(p) }
    }

    private func generate(_ p: Preset) async {
        guard let vault = session.vault else { return }
        do {
            switch p {
            case .metamask:
                // EVM account as crypto-hdkey at m/44'/60'/0'/0/0 equivalent —
                // we export the account-level zpub at m/84'/0'/0' for broad
                // wallet compatibility (MetaMask accepts any secp256k1 hdkey).
                let xpub = try await XonBridge.run {
                    try vault.extendedPubkey(path: "m/44'/60'/0'", keyType: .xpub)
                }
                fragments = try await XonBridge.run {
                    try urEncodeHdkey(xpub: xpub, ed25519: false, fragmentLen: QrDensity.current.fragmentLen)
                }

            case .sparrow:
                let zpub = try await XonBridge.run {
                    try vault.extendedPubkey(path: "m/84'/0'/0'", keyType: .zpub)
                }
                fragments = try await XonBridge.run {
                    try urEncodeHdkey(xpub: zpub, ed25519: false, fragmentLen: QrDensity.current.fragmentLen)
                }
                descriptor = "wpkh([00000000/84'/0'/0']\(zpub)/0/*)"

            case .solana:
                let addr = try await XonBridge.run { try vault.solanaAddress() }
                // ed25519 pubkey QR as ur:bytes of the base58 string.
                fragments = try await XonBridge.run {
                    try urEncodeBytes(data: Data(addr.utf8), fragmentLen: QrDensity.current.fragmentLen)
                }
                if session.watchdog.isAirGapped {
                    // Offer the durable-nonce explainer when relevant.
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                        showNonceGuide = true
                    }
                }
            }
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// Quick-guide sheet explaining Solana Durable Nonce setup.
struct NonceGuideSheet: View {
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("Durable Nonce on Solana")
                        .font(.title3.bold())
                    Text("Solana transactions normally expire after ~60 seconds (recent blockhash). When scanning QRs offline, your signed tx may arrive too late and fail.")
                        .font(.subheadline)
                        .foregroundStyle(XonTheme.textSecondary)
                    Text("XON detects Durable Nonce instructions automatically — they never expire. To use them:")
                        .font(.subheadline)
                    ForEach([
                        "In Phantom/Solflare, enable 'Durable Nonce' / 'Nonce account' in settings.",
                        "The wallet creates a nonce account once; subsequent txs reference it instead of a blockhash.",
                        "XON's decoder flags these with a green shield — no expiry risk.",
                    ], id: \.self) { s in
                        HStack(alignment: .top, spacing: 8) {
                            Text("•").foregroundStyle(XonTheme.emerald)
                            Text(s).font(.callout).foregroundStyle(XonTheme.textPrimary)
                        }
                    }
                    Spacer()
                }
                .padding(20)
            }
            .background(XonTheme.obsidian)
            .navigationTitle("Nonce Guide")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }
}

/// One-tap camera/screen diagnostic: verifies the scanner works and the
/// screen is bright enough before users deposit real funds.
struct TestScanSheet: View {
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                Text("Test Scan Loop")
                    .font(.title3.bold())
                Text("Point your daily phone's camera at the QR below. If it locks and stays sharp at arm's length, your scanner setup is good.")
                    .font(.subheadline)
                    .foregroundStyle(XonTheme.textSecondary)
                    .multilineTextAlignment(.center)
                QRDisplayView(payload: "ur:bytes/test-xon-scanner-check")
                    .frame(width: 240, height: 240)
                Text("Brightness tip: max screen brightness + dark room = fastest scans")
                    .font(.caption)
                    .foregroundStyle(XonTheme.textSecondary)
                Spacer()
            }
            .padding(20)
            .background(XonTheme.obsidian)
            .navigationTitle("Scanner Test")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }
}
