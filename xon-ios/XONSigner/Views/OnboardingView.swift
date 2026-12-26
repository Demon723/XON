import SwiftUI
import Security

enum OnboardingStep {
    case entropy
    case words
    case quiz
    case duress
}

/// Onboarding: entropy gathering -> mnemonic backup -> quiz -> optional
/// duress PIN -> vault adopted into the session.
struct OnboardingView: View {
    @EnvironmentObject var session: XonSession
    @State private var step: OnboardingStep = .entropy
    @State private var osRandom = Data()
    @State private var diceHex = ""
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
                case .entropy: entropyStep
                case .words: wordsStep
                case .quiz: quizStep
                case .duress: duressStep
                }
            }
            .padding(24)
        }
        .background(XonTheme.obsidian)
    }

    // MARK: - Step 1: entropy

    private var entropyStep: some View {
        VStack(spacing: 16) {
            Text("Create Vault")
                .font(.largeTitle.bold())
                .foregroundStyle(XonTheme.textPrimary)
            Text("XON mixes OS CSPRNG entropy with optional physical entropy (dice rolls). This device must stay offline forever after setup.")
                .font(.subheadline)
                .foregroundStyle(XonTheme.textSecondary)
                .multilineTextAlignment(.center)

            TextField("Optional: dice-roll hex (e.g. 4a9f…)", text: $diceHex)
                .textFieldStyle(.roundedBorder)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)

            Button {
                gatherEntropy()
            } label: {
                Text(busy ? "Generating…" : "Generate 128-bit Entropy")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(XonTheme.emerald)
                    .foregroundStyle(.black)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            .disabled(busy)
            if let error {
                Text(error).foregroundStyle(XonTheme.crimson).font(.caption)
            }
        }
    }

    private func gatherEntropy() {
        busy = true
        error = nil
        Task {
            do {
                var rnd = [UInt8](repeating: 0, count: 16)
                let status = SecRandomCopyBytes(kSecRandomDefault, rnd.count, &rnd)
                guard status == errSecSuccess else { throw NSError(domain: "SecRandom", code: Int(status)) }
                osRandom = Data(rnd)

                // fromEntropy() mixes OS random + camera noise + dice hex.
                let vault = try await XonBridge.run {
                    try XonVault.fromEntropy(
                        osRandom: osRandom,
                        cameraNoise: Data(),
                        diceRollsHex: diceHex.trimmingCharacters(in: .whitespaces),
                        ephemeral: false
                    )
                }
                let mnemonic = vault.mnemonic()
                guard !mnemonic.isEmpty else { throw NSError(domain: "XON", code: 1, userInfo: [NSLocalizedDescriptionKey: "Empty mnemonic"]) }
                session.stageVault(vault, mnemonic: mnemonic)
                step = .words
            } catch {
                self.error = error.localizedDescription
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

            ForEach(quizIndices.indices, id: \.self) { qi in
                let idx = quizIndices[qi]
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
                                    .background(XonTheme.surfaceRaised)
                                    .clipShape(RoundedRectangle(cornerRadius: 8))
                                    .foregroundStyle(XonTheme.textPrimary)
                            }
                        }
                    }
                }
            }
            if quizCorrect == quizIndices.count && !quizIndices.isEmpty {
                Button("Continue") { step = .duress }
                    .buttonStyle(.borderedProminent).tint(XonTheme.emerald)
            }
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
        quizIndices = Array(words.indices.shuffled().prefix(min(3, words.count)))
        quizCorrect = 0
        answered = []
        step = .quiz
    }

    private func answer(qi: Int, word: String) {
        guard !answered.contains(qi) else { return }
        answered.insert(qi)
        let idx = quizIndices[qi]
        if word == words[idx] { quizCorrect += 1 }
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
