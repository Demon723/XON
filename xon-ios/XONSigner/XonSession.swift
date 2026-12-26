import Foundation
import SwiftUI

/// What the watch-only wallet asked us to sign.
enum PendingRequest {
    case evmTxHex(String)
    case solanaTx(Data)
    case psbtBase64(String)
    case eip712Json(String)
}

/// Central app state: vault lifecycle, onboarding, signing session.
@MainActor
final class XonSession: ObservableObject {
    enum Phase: Equatable {
        case booting
        case onboarding
        case locked        // vault exists, awaiting biometric unlock
        case unlocked      // vault loaded into RAM
        case signing       // a decoded tx is awaiting authorization
    }

    @Published var phase: Phase = .booting
    @Published var errorMessage: String?

    /// Live vault handle — nil unless phase == .unlocked.
    private(set) var vault: XonVault?
    private(set) var isDecoy = false

    /// Watch-only addresses for the Vault screen.
    @Published var addresses: FfiBtcAddresses?
    @Published var evmAddress: String?
    @Published var solanaAddress: String?

    /// Onboarding state.
    @Published var candidateMnemonic: String = ""
    @Published var entropyReady = false

    /// Vault created during onboarding but not yet adopted (backup quiz and
    /// duress PIN still pending). Cleared by `adoptVault`/`lock`.
    private(set) var stagedVault: XonVault?

    /// Signing flow state.
    @Published var pendingRequest: PendingRequest?
    @Published var pendingDecoded: FfiDecodedTx?
    @Published var pendingFlow: FfiAssetFlow?
    @Published var pendingSignedOutput: String?
    @Published var pendingSignedOutputIsHex = false
    @Published var qrFragments: [String] = []
    @Published var qrFragmentIndex = 0

    let watchdog = XonRadioWatchdog()

    /// Developer escape hatch: allow signing while radios are active.
    /// Persisted; OFF by default. When ON the watchdog still reports real
    /// radio state but does not lock the UI or block signing.
    @Published var allowNonAirGap: Bool {
        didSet {
            UserDefaults.standard.set(allowNonAirGap, forKey: "xon.allowNonAirGap")
            watchdog.setBypass(allowNonAirGap)
        }
    }

    /// True when the app may scan/sign: genuinely air-gapped OR dev bypass.
    var canOperate: Bool { watchdog.isAirGapped || allowNonAirGap }

    init() {
        allowNonAirGap = UserDefaults.standard.bool(forKey: "xon.allowNonAirGap")
        watchdog.onViolation = { [weak self] in
            Task { @MainActor in self?.lock() }
        }
        watchdog.setBypass(allowNonAirGap)
    }

    func boot() {
        watchdog.start()
        phase = XonVaultStorage.hasVault(isDecoy: false) ? .locked : .onboarding
    }

    // MARK: - Vault lifecycle

    /// Stash a freshly generated vault while onboarding continues (mnemonic
    /// display, backup quiz, duress PIN). Does NOT change phase.
    func stageVault(_ v: XonVault, mnemonic: String) {
        stagedVault?.wipe()
        stagedVault = v
        candidateMnemonic = mnemonic
    }

    /// Called after onboarding completes (or SLIP-39 combine / entropy flow).
    func adoptVault(_ v: XonVault, mnemonic: String, persist: Bool, decoy: Bool = false) throws {
        if persist {
            try XonVaultStorage.save(mnemonic: mnemonic, passphrase: "", isDecoy: decoy)
        }
        vault = v
        isDecoy = decoy
        phase = .unlocked
        Task { await refreshAddresses() }
    }

    /// Biometric unlock of a persisted vault.
    func unlock() {
        do {
            let stored = try XonVaultStorage.load(isDecoy: isDecoy)
            let v = try XonVault.fromMnemonic(
                mnemonic: stored.mnemonic,
                passphrase: stored.passphrase,
                ephemeral: false
            )
            vault = v
            phase = .unlocked
            Task { await refreshAddresses() }
        } catch {
            errorMessage = "Unlock failed: \(error.localizedDescription)"
        }
    }

    /// Duress-PIN unlock: opens the decoy vault WITHOUT biometrics. The
    /// decoy mnemonic is stored encrypted under a PIN-derived key.
    func unlockDecoy(pin: String) {
        guard let mnemonic = try? XonVaultStorage.loadDecoy(pin: pin), !mnemonic.isEmpty else {
            errorMessage = "Invalid PIN"
            return
        }
        do {
            let v = try XonVault.fromMnemonic(mnemonic: mnemonic, passphrase: "", ephemeral: false)
            vault = v
            isDecoy = true
            phase = .unlocked
            Task { await refreshAddresses() }
        } catch {
            errorMessage = "Decoy unlock failed: \(error.localizedDescription)"
        }
    }

    /// Lock: wipe key material from RAM and return to the lock screen.
    func lock() {
        stagedVault?.wipe()
        stagedVault = nil
        vault?.wipe()
        vault = nil
        pendingRequest = nil
        pendingDecoded = nil
        pendingFlow = nil
        pendingSignedOutput = nil
        urParts = []
        qrFragments = []
        addresses = nil
        evmAddress = nil
        solanaAddress = nil
        phase = XonVaultStorage.hasVault(isDecoy: false) ? .locked : .onboarding
    }

    func wipeVault() {
        vault?.wipe()
        vault = nil
        XonVaultStorage.wipe(isDecoy: false)
        XonVaultStorage.wipe(isDecoy: true)
        phase = .onboarding
    }

    // MARK: - Address refresh

    func refreshAddresses() async {
        guard let vault else { return }
        do {
            async let evm = Task { try vault.evmAddress(path: nil) }.value
            async let btc = Task { try vault.btcAddresses() }.value
            async let sol = Task { try vault.solanaAddress() }.value
            evmAddress = try await evm
            addresses = try await btc
            solanaAddress = try await sol
        } catch {
            errorMessage = "Address derivation failed"
        }
    }

    // MARK: - Signing flow

    /// Accumulated UR fragments while a fountain stream is being scanned.
    @Published var urParts: [String] = []

    /// Route a scanned UR payload into the sign flow.
    func handleScannedPayload(_ payload: Data, urType: String) {
        do {
            guard let vault else {
                errorMessage = "Vault locked — unlock before scanning."
                return
            }
            let (request, decoded, flow) = try IncomingDecoder.decode(vault, payload: payload, urType: urType)
            pendingRequest = request
            pendingDecoded = decoded
            pendingFlow = flow
            pendingSignedOutput = nil
            qrFragments = []
            phase = .signing
        } catch {
            errorMessage = "Could not decode payload: \(error.localizedDescription)"
        }
    }

    /// Authorize + sign the pending transaction. Caller must have completed
    /// biometric auth (Face ID prompt) already.
    func authorizeAndSign() async {
        guard let vault, let request = pendingRequest, let decoded = pendingDecoded else { return }
        do {
            let (output, isHex) = try await sign(request: request, vault: vault)
            pendingSignedOutput = output
            pendingSignedOutputIsHex = isHex
            let density = QrDensity.current
            qrFragments = try XonBridge.urEncode(data: Data(output.utf8), fragmentLen: density.fragmentLen)
            qrFragmentIndex = 0
        } catch {
            errorMessage = "Signing failed: \(error.localizedDescription)"
        }
    }

    private func sign(request: PendingRequest, vault: XonVault) async throws -> (String, Bool) {
        switch request {
        case .evmTxHex(let hex):
            let signed = try await Task { try vault.signEvmTx(txHex: hex, path: nil) }.value
            return (signed, true)
        case .solanaTx(let bytes):
            let signed = try await Task { try vault.signSolanaTx(txBytes: bytes, path: nil) }.value
            return (Data(signed).base64EncodedString(), false)
        case .psbtBase64(let b64):
            let tx = try await Task { try vault.signPsbt(psbtBase64: b64, keyPaths: []) }.value
            return (Data(tx).base64EncodedString(), false)
        case .eip712Json(let json):
            let sig = try await Task { try vault.signEip712(typedDataJson: json) }.value
            // Return EIP-712 signature as 65-byte r||s||v hex for the watch wallet.
            var raw = sig.r + sig.s
            raw.append(UInt8(truncatingIfNeeded: sig.v))
            return (raw.map { String(format: "%02x", $0) }.joined(), true)
        }
    }
}
