import SwiftUI
import LocalAuthentication

/// Lock screen — biometric unlock of the persisted vault, or duress PIN for
/// the decoy vault (no biometric, by design).
struct LockedView: View {
    @EnvironmentObject var session: XonSession
    @State private var authenticating = false
    @State private var showDecoy = false
    @State private var decoyPin = ""

    private var hasDecoy: Bool { XonVaultStorage.hasDecoy() }

    var body: some View {
        VStack(spacing: 24) {
            Spacer()
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 56))
                .foregroundStyle(XonTheme.emerald)
            Text("XON")
                .font(.largeTitle.bold())
                .foregroundStyle(XonTheme.textPrimary)
            Text("Vault locked. Authenticate to continue.")
                .foregroundStyle(XonTheme.textSecondary)

            Button {
                authenticate()
            } label: {
                Text(authenticating ? "Authenticating…" : "Unlock with Face ID")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(XonTheme.emerald)
                    .foregroundStyle(.black)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            .disabled(authenticating || !session.canOperate)
            .padding(.horizontal, 32)

            if hasDecoy {
                Button("Decoy access") { showDecoy.toggle() }
                    .font(.caption)
                    .foregroundStyle(XonTheme.textSecondary)

                if showDecoy {
                    SecureField("Duress PIN", text: $decoyPin)
                        .textFieldStyle(.roundedBorder)
                        .keyboardType(.numberPad)
                        .frame(width: 200)
                    Button("Open decoy vault") {
                        session.unlockDecoy(pin: decoyPin)
                        decoyPin = ""
                        showDecoy = false
                    }
                    .font(.callout)
                    .disabled(decoyPin.count < 4)
                }
            }

            if !session.canOperate {
                Label("Enable Airplane Mode and disable Bluetooth to unlock",
                      systemImage: "airplane")
                    .font(.caption)
                    .foregroundStyle(XonTheme.amber)
            }

            Toggle(isOn: Binding(
                get: { session.allowNonAirGap },
                set: { session.allowNonAirGap = $0 }
            )) {
                Text("Skip air-gap (developer)")
                    .font(.caption.bold())
            }
            .tint(XonTheme.amber)
            Spacer()
        }
    }

    private func authenticate() {
        // XonVaultStorage.load triggers the Secure-Enclave biometric prompt
        // internally — no separate LAContext evaluation needed here.
        authenticating = true
        Task.detached {
            // unlock() is MainActor; hop back after the blocking storage call.
            await MainActor.run {
                session.unlock()
                authenticating = false
            }
        }
    }
}
