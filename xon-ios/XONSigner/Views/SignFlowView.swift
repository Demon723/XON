import SwiftUI
import LocalAuthentication

/// Sign flow: human-readable decoded summary -> Face ID -> animated UR QR
/// output for the watch-only wallet to scan.
struct SignFlowView: View {
    @EnvironmentObject var session: XonSession
    @State private var authenticating = false
    @State private var qrIndex = 0
    @State private var density = QrDensity.current
    @State private var fps = QrFrameRate.current
    @State private var timer = Timer.publish(every: 0.1, on: .main, in: .common).autoconnect()

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                if let output = session.pendingSignedOutput {
                    signedView(output)
                } else if let decoded = session.pendingDecoded {
                    verificationCard(decoded)
                    authorizeButton
                } else {
                    ProgressView().tint(XonTheme.emerald)
                }
            }
            .padding(16)
        }
        .background(XonTheme.obsidian)
        .navigationTitle("Review & Sign")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { session.phase = .unlocked }
            }
        }
        .onReceive(timer) { _ in
            guard !session.qrFragments.isEmpty else { return }
            qrIndex = (qrIndex + 1) % session.qrFragments.count
        }
    }

    // MARK: - Verification card

    private func verificationCard(_ d: FfiDecodedTx) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(d.chain.uppercased())
                    .font(.headline.monospaced())
                    .foregroundStyle(XonTheme.textPrimary)
                Spacer()
                Text(XonTheme.riskLabel(d.level))
                    .font(.caption.bold().monospaced())
                    .padding(6)
                    .background(XonTheme.riskColor(d.level).opacity(0.15))
                    .foregroundStyle(XonTheme.riskColor(d.level))
                    .clipShape(Capsule())
            }

            if d.durableNonce {
                Label("Durable nonce — immune to blockhash expiry", systemImage: "checkmark.shield")
                    .font(.caption)
                    .foregroundStyle(XonTheme.emerald)
            }

            ForEach(Array(d.actions.enumerated()), id: \.offset) { _, a in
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

            ForEach(Array(d.risks.enumerated()), id: \.offset) { _, r in
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(XonTheme.riskColor(r.level))
                    Text(r.message)
                        .font(.caption)
                        .foregroundStyle(XonTheme.textSecondary)
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(XonTheme.riskColor(r.level).opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 10))
            }
        }
    }

    private var authorizeButton: some View {
        Button {
            authenticateAndSign()
        } label: {
            Text(authenticating ? "Authenticating…" : "Authorize with Face ID")
                .font(.headline)
                .frame(maxWidth: .infinity)
                .padding()
                .background(session.watchdog.isAirGapped ? XonTheme.emerald : XonTheme.surfaceRaised)
                .foregroundStyle(session.watchdog.isAirGapped ? .black : XonTheme.textSecondary)
                .clipShape(RoundedRectangle(cornerRadius: 12))
        }
        .disabled(authenticating || !session.watchdog.isAirGapped)
    }

    // MARK: - Signed output + QR

    private func signedView(_ output: String) -> some View {
        VStack(spacing: 16) {
            Label("Signed", systemImage: "checkmark.circle.fill")
                .font(.title3.bold())
                .foregroundStyle(XonTheme.emerald)

            Text(output.prefix(96) + (output.count > 96 ? "…" : ""))
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(XonTheme.textSecondary)
                .lineLimit(4)
                .textSelection(.enabled)

            if !session.qrFragments.isEmpty {
                QRDisplayView(
                    payload: session.qrFragments[qrIndex % session.qrFragments.count],
                    fragments: [],
                    frameRate: fps
                )
                .frame(width: 260, height: 260)

                HStack {
                    Picker("Density", selection: $density) {
                        ForEach(QrDensity.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .onChange(of: density) { QrDensity.current = density }
                    Picker("FPS", selection: $fps) {
                        ForEach(QrFrameRate.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .onChange(of: fps) { QrFrameRate.current = fps }
                }
                Text("\(session.qrFragments.count) fragments · UR-encoded · scan with your watch wallet")
                    .font(.caption2)
                    .foregroundStyle(XonTheme.textSecondary)
            }

            Button("Done") {
                session.pendingSignedOutput = nil
                session.qrFragments = []
                session.phase = .unlocked
            }
            .buttonStyle(.borderedProminent)
            .tint(XonTheme.emerald)
        }
    }

    // MARK: - Auth + sign

    private func authenticateAndSign() {
        guard session.watchdog.isAirGapped else {
            session.errorMessage = "Signing is disabled until Airplane Mode is on and Bluetooth is off."
            return
        }
        authenticating = true
        let context = LAContext()
        context.localizedReason = "Authorize transaction signature"
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            session.errorMessage = "Biometrics unavailable: \(error?.localizedDescription ?? "unknown")"
            authenticating = false
            return
        }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: context.localizedReason) { ok, authError in
            Task { @MainActor in
                authenticating = false
                if ok {
                    await session.authorizeAndSign()
                } else {
                    session.errorMessage = authError?.localizedDescription ?? "Authentication failed"
                }
            }
        }
    }
}
