import SwiftUI
import Security

enum OnboardingStep {
    case airgap
    case entropy
    case words
    case quiz
    case duress
}

/// Onboarding: entropy gathering -> mnemonic backup -> quiz -> optional
/// duress PIN -> vault adopted into the session.
struct OnboardingView: View {
    @EnvironmentObject var session: XonSession
    @State private var step: OnboardingStep = .airgap
    @State private var busy = false
    @State private var quizIndices: [Int] = []
    @State private var quizCorrect = 0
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
                case .quiz: quizStep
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

            Button("I have written them down — continue") { startQuiz() }
                .buttonStyle(.borderedProminent)
                .tint(XonTheme.emerald)
        }
    }

    // MARK: - Step 3: quiz

    private var quizStep: some View {
        VStack(spacing: 16) {
            Text("Verify Your Backup")
                .font(.title.bold())
                .foregroundStyle(XonTheme.textPrimary)
            Text("Select the correct word for each position.")
                .foregroundStyle(XonTheme.textSecondary)
            Text("Progress: \(quizCorrect)/\(quizIndices.count)")
                .font(.caption)
                .foregroundStyle(XonTheme.emerald)

            ForEach(quizIndices.indices, id: \.self) { qi in
                let idx = quizIndices[qi]
                let isSelected = answered.contains(qi)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Word \(idx + 1)")
                        .font(.caption.monospaced())
                        .foregroundStyle(XonTheme.textSecondary)
                    HStack(spacing: 8) {
                        ForEach(0..<4, id: \.self) { oi in
                            let candidate = quizOptions(qi: qi, oi: oi)
                            Button {
                                answer(qi: qi, word: candidate)
                            } label: {
                                Text(candidate)
                                    .font(.callout.monospaced())
                                    .frame(maxWidth: .infinity)
                                    .padding(8)
                                    .background(isSelected ? XonTheme.emerald : XonTheme.surfaceRaised)
                                    .clipShape(RoundedRectangle(cornerRadius: 8))
                                    .foregroundStyle(isSelected ? .black : XonTheme.textPrimary)
                            }
                        }
                    }
                }
            }
            if quizCorrect == quizIndices.count && !quizIndices.isEmpty {
                Button("Continue") { step = .duress }
                    .buttonStyle(.borderedProminent).tint(XonTheme.emerald)
            }

            Button("Skip Quiz (for testing)") { step = .duress }
                .font(.caption)
                .foregroundStyle(XonTheme.textSecondary)
        }
    }

    /// Correct answer plus three distractors drawn from other positions.
    private func quizOptions(qi: Int, oi: Int) -> String {
        let idx = quizIndices[qi]
        let correct = words.indices.contains(idx) ? words[idx] : ""
        var distractors = words.enumerated()
            .filter { $0.offset != idx }
            .map(\.element)
            .shuffled()
            .prefix(3)
            .map { $0 }
        while distractors.count < 3 { distractors.append("abandon") }
        var all = [correct] + distractors
        all.shuffle()
        return all[oi]
    }

    @State private var answered = Set<Int>()

    private func startQuiz() {
        quizIndices = Array(words.indices.shuffled().prefix(3))
        quizCorrect = 0
        answered = []
        print("[XON] Quiz started with indices: \(quizIndices)")
        step = .quiz
    }

    private func answer(qi: Int, word: String) {
        guard !answered.contains(qi) else { return }
        answered.insert(qi)
        let idx = quizIndices[qi]
        let correct = words[idx]
        let isCorrect = word == correct
        if isCorrect { quizCorrect += 1 }
        print("[XON] Answered qi=\(qi) word=\(word) correct=\(correct) isCorrect=\(isCorrect) score=\(quizCorrect)/\(quizIndices.count)")
    }

    // MARK: - Step 4: optional duress PIN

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
