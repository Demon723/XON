import SwiftUI
import Security

enum OnboardingStep {
    case airgap
    case entropy
    case words
    case duress
}

/// Onboarding: entropy gathering -> mnemonic backup -> quiz -> optional
/// duress PIN -> vault adopted into the session.
struct OnboardingView: View {
    @EnvironmentObject var session: XonSession
    @State private var step: OnboardingStep = .airgap
    @State private var busy = false
    @State private var decoyPin = ""
    @State private var error: String?

    private var words: [String] {
        session.candidateMnemonic.split(separator: " ").map(String.init)
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                switch step {
                case .airgap: airgapStep
                case .entropy: entropyStep
                case .words: wordsStep
                case .duress: duressStep
                }
                if let error {
                    Text(error)
                        .foregroundStyle(XonTheme.crimson)
                        .font(.caption)
                        .padding()
                        .background(XonTheme.surfaceRaised)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(24)
        }
        .background(XonTheme.obsidian)
    }

    // MARK: - Step 0: live air-gap checklist

    private var airgapStep: some View {
        VStack(spacing: 20) {
            OnboardingAirGapView()
            Button {
                step = .entropy
            } label: {
                Text("Continue to Entropy Setup")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(session.canOperate ? XonTheme.emerald : XonTheme.surfaceRaised)
                    .foregroundStyle(session.canOperate ? .black : XonTheme.textSecondary)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            .disabled(!session.canOperate)
        }
    }

    // MARK: - Step 1: entropy

    private var entropyStep: some View {
        VStack(spacing: 20) {
            EntropyCollectorView { osRandom, motionNoise, diceHex in
                gatherEntropy(osRandom: osRandom, motionNoise: motionNoise, diceHex: diceHex)
            }
            if busy {
                ProgressView()
                    .progressViewStyle(CircularProgressViewStyle(tint: XonTheme.emerald))
            }
        }
    }

    private func gatherEntropy(osRandom: Data, motionNoise: Data, diceHex: String) {
        busy = true
        error = nil
        Task {
            do {
                // fromEntropy() mixes OS random + sensor noise + dice hex.
                let vault = try await XonBridge.run {
                    try XonVault.fromEntropy(
                        osRandom: osRandom,
                        cameraNoise: motionNoise,
                        diceRollsHex: diceHex,
                        ephemeral: false
                    )
                }
                let mnemonic = vault.mnemonic()
                guard !mnemonic.isEmpty else { throw NSError(domain: "XON", code: 1, userInfo: [NSLocalizedDescriptionKey: "Empty mnemonic"]) }
                session.stageVault(vault, mnemonic: mnemonic)
                step = .words
            } catch {
                self.error = "Failed to create wallet: \(error.localizedDescription)"
            }
            busy = false
        }
    }

    // MARK: - Step 2: show mnemonic

    private var wordsStep: some View {
        VStack(spacing: 16) {
            Text("Write These Down")
                .font(.largeTitle.bold())
                .foregroundStyle(XonTheme.textPrimary)
            Text("Write the 12 words on paper, in order. They are the ONLY way to recover this vault. Never photograph or type them anywhere.")
                .font(.subheadline)
                .foregroundStyle(XonTheme.amber)
                .multilineTextAlignment(.center)

            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                ForEach(Array(words.enumerated()), id: \.offset) { i, w in
                    Text("\(i + 1). \(w)")
                        .font(.system(.callout, design: .monospaced))
                        .frame(maxWidth: .infinity)
                        .padding(8)
                        .background(XonTheme.surfaceRaised)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .foregroundStyle(XonTheme.textPrimary)
                }
            }
            .textSelection(.enabled)

            Button("I have written them down — continue") { step = .duress }
                .buttonStyle(.borderedProminent)
                .tint(XonTheme.emerald)
        }
    }

    // MARK: - Step 3: optional duress PIN

    private var duressStep: some View {
        VStack(spacing: 16) {
            Text("Duress PIN (Optional)")
                .font(.title.bold())
                .foregroundStyle(XonTheme.textPrimary)
            Text("Set a PIN that opens a separate, functional decoy wallet — useful under coercion. Leave blank to skip.")
                .font(.subheadline)
                .foregroundStyle(XonTheme.textSecondary)
                .multilineTextAlignment(.center)

            SecureField("Duress PIN (min 4 digits)", text: $decoyPin)
                .textFieldStyle(.roundedBorder)
                .keyboardType(.numberPad)

            Button("Finish Setup") { finish() }
                .buttonStyle(.borderedProminent).tint(XonTheme.emerald)
                .disabled(decoyPin.count > 0 && decoyPin.count < 4)

            Button("Skip") { decoyPin = ""; finish() }
                .foregroundStyle(XonTheme.textSecondary)
        }
    }

    private func finish() {
        guard let staged = session.stagedVault else { return }
        if !decoyPin.isEmpty {
            do {
                let decoy = try staged.duressVault(duressPin: decoyPin)
                let decoyMnemonic = decoy.mnemonic()
                try XonVaultStorage.saveDecoy(mnemonic: decoyMnemonic, pin: decoyPin)
            } catch {
                self.error = "Decoy setup failed: \(error.localizedDescription)"
            }
        }
        do {
            try session.adoptVault(staged, mnemonic: session.candidateMnemonic, persist: true)
            session.candidateMnemonic = ""
        } catch {
            self.error = error.localizedDescription
        }
    }
}
