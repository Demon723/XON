import SwiftUI
import LocalAuthentication
import Security

/// Settings → About & Security: reproducible-build verification surface.
/// Shows the compiled xon_core version, git commit, Rust toolchain, and a
/// live Secure Enclave / Keychain attestation check.
struct AboutSecurityView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject var session: XonSession
    @State private var enclaveOK = false
    @State private var enclaveDetail = "Checking…"
    @State private var biometryAvailable = false
    @State private var biometryName = "None"

    var body: some View {
        NavigationStack {
            List {
                Section("Build Identity") {
                    row("App", "XON \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?") (\(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"))")
                    row("Git Commit", BuildInfo.gitCommit + (BuildInfo.gitDirty ? " (dirty)" : ""))
                    row("xon_core", BuildInfo.xonCoreVersion)
                    row("Rust Toolchain", BuildInfo.rustcVersion)
                    row("Bundle ID", Bundle.main.bundleIdentifier ?? "?")
                }

                Section("Hardware Attestation") {
                    row("Secure Enclave", enclaveOK ? "ACTIVE" : "UNAVAILABLE")
                        .foregroundStyle(enclaveOK ? XonTheme.emerald : XonTheme.crimson)
                    Text(enclaveDetail)
                        .font(.caption)
                        .foregroundStyle(XonTheme.textSecondary)
                    row("Biometrics", biometryAvailable ? biometryName : "Not Available")
                }

                Section("Air-Gap Guarantee") {
                    Text("XON declares no network entitlements and ships zero network usage descriptions. Signing is impossible while any radio is active — enforced by XonRadioWatchdog at runtime.")
                        .font(.callout)
                        .foregroundStyle(XonTheme.textSecondary)
                }

                Section("Developer") {
                    Toggle(isOn: $session.allowNonAirGap) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Allow Non-Air-Gapped Use")
                                .font(.callout.bold())
                            Text("Disables radio enforcement for testing. NEVER enable on a device holding real funds.")
                                .font(.caption2)
                                .foregroundStyle(XonTheme.amber)
                        }
                    }
                    .tint(XonTheme.amber)
                }
            }
            .scrollContentBackground(.hidden)
            .background(XonTheme.obsidian)
            .navigationTitle("About & Security")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .onAppear { attest() }
        }
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).foregroundStyle(XonTheme.textSecondary)
            Spacer()
            Text(value)
                .font(.system(.callout, design: .monospaced))
                .foregroundStyle(XonTheme.textPrimary)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
    }

    /// Probe: try to create a throwaway Secure Enclave key. If the device
    /// lacks an SE (simulator, old hardware) or it's disabled, report it.
    private func attest() {
        let tag = "xon.attestation.probe".data(using: .utf8)!
        // Ephemeral probe key — never persisted, no cleanup needed.
        let access: [String: Any] = [
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrIsPermanent as String: false,
        ]
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: access,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            enclaveOK = false
            enclaveDetail = "Secure Enclave key creation failed: \(error?.takeRetainedValue().localizedDescription ?? "unsupported")"
            return
        }
        enclaveOK = true
        enclaveDetail = "256-bit P-256 key created in Secure Enclave (ephemeral probe, never persisted). Vault seed is wrapped by an SE-backed key requiring biometric auth."
        _ = key

        let context = LAContext()
        var bioError: NSError?
        biometryAvailable = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &bioError)
        switch context.biometryType {
        case .faceID: biometryName = "Face ID"
        case .touchID: biometryName = "Touch ID"
        case .opticID: biometryName = "Optic ID"
        default: biometryName = "Device Passcode"
        }
    }
}
