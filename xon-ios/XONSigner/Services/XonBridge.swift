import Foundation

/// Async wrappers around the synchronous UniFFI surface. All FFI calls are
/// CPU-bound and blocking; they run on the cooperative thread pool via
/// `Task.detached`-style unstructured tasks so the main actor stays responsive.
enum XonBridge {

    /// FFI functions are synchronous; call them from a detached task.
    static func run<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) {
            try work()
        }.value
    }

    // MARK: - Entropy / mnemonic helpers

    // Wrapper names intentionally differ from the UniFFI globals to avoid
    // self-recursive resolution inside the `run` closures.

    static func mnemonicFromEntropy(_ entropy: Data) async throws -> String {
        try await run { try bip39FromEntropy(entropy: entropy) }
    }

    static func validateMnemonic(_ mnemonic: String) async throws -> UInt32 {
        try await run { try bip39Validate(mnemonic: mnemonic) }
    }

    static func slip39Shares(
        groupThreshold: UInt32,
        groups: [FfiGroupSpec],
        masterSecret: Data,
        passphrase: String,
        extendable: Bool,
        iterationExponent: UInt32,
        osRandom: Data
    ) async throws -> [[String]] {
        try await run {
            try slip39Generate(
                groupThreshold: groupThreshold,
                groups: groups,
                masterSecret: masterSecret,
                passphrase: passphrase,
                extendable: extendable,
                iterationExponent: iterationExponent,
                osRandom: osRandom
            )
        }
    }

    static func combineSlip39(shares: [String], passphrase: String) async throws -> Data {
        try await run { try slip39Combine(shares: shares, passphrase: passphrase) }
    }

    static func urEncode(data: Data, fragmentLen: UInt32) throws -> [String] {
        // Called on background contexts already; kept sync for convenience.
        try urEncodeBytes(data: data, fragmentLen: fragmentLen)
    }

    static func urDecode(parts: [String]) async throws -> FfiDecodedUr {
        try await run { try urDecodeParts(parts: parts) }
    }

    static func registryVerify(payload: Data, signature: Data) async throws -> Bool {
        try await run { try registryVerifyUpdate(payload: payload, signature: signature) }
    }
}

/// QR output density settings mapped to fountain fragment sizes.
enum QrDensity: String, CaseIterable, Identifiable {
    case low, medium, high

    var id: String { rawValue }

    /// Bytes per UR fragment (pre-base32). Smaller = more fragments = denser QR.
    var fragmentLen: UInt32 {
        switch self {
        case .low: return 180
        case .medium: return 280
        case .high: return 400
        }
    }

    var label: String {
        switch self {
        case .low: return "Low"
        case .medium: return "Medium"
        case .high: return "High"
        }
    }

    static var current: QrDensity {
        get {
            QrDensity(rawValue: UserDefaults.standard.string(forKey: "xon.qrDensity") ?? "") ?? .medium
        }
        set {
            UserDefaults.standard.set(newValue.rawValue, forKey: "xon.qrDensity")
        }
    }
}

enum QrFrameRate: Int, CaseIterable, Identifiable {
    case five = 5, ten = 10, fifteen = 15
    var id: Int { rawValue }
    var label: String { "\(rawValue) FPS" }

    static var current: QrFrameRate {
        get {
            QrFrameRate(rawValue: UserDefaults.standard.integer(forKey: "xon.qrFps")) ?? .ten
        }
        set {
            UserDefaults.standard.set(newValue.rawValue, forKey: "xon.qrFps")
        }
    }
}
