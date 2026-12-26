import Foundation
import CryptoKit
import Security
import LocalAuthentication
import CommonCrypto

/// Secure Enclave–backed vault storage.
///
/// Layout:
///   1. A P-256 keypair lives inside the Secure Enclave with
///      `.biometryCurrentSet` access control — every unwrap requires Face ID /
///      Touch ID (device passcode fallback via `.deviceOwnerAuthentication`).
///   2. A random 256-bit AES-GCM key `K` encrypts the mnemonic UTF-8 bytes.
///   3. `K` is ECIES-wrapped to the SE public key (ephemeral ECDH + HKDF +
///      AES-GCM).
///   4. Only the wrapped key + ciphertext live in the Keychain
///      (`WhenUnlockedThisDeviceOnly`); `K` is useless without the SE key,
///      which enforces biometrics on every use.
enum XonVaultStorage {

    enum StorageError: Error {
        case keychain(OSStatus)
        case secureEnclaveUnavailable
        case cryptoFailed
        case biometricFailed(LAError.Code)
        case notFound
    }

    private static let service = "io.xonsigner.app.vault"
    private static let accountPrimary = "vault.primary"
    private static let accountDecoy = "vault.decoy"
    private static let seTag = "io.xonsigner.app.se.wrapkey".data(using: .utf8)!

    // MARK: - Public API

    /// Persist a vault's mnemonic. Passphrase is folded into the AES-GCM AAD.
    static func save(mnemonic: String, passphrase: String, isDecoy: Bool) throws {
        let blob = try encrypt(plaintext: Data(mnemonic.utf8), context: passphrase)
        try store(blob: blob, account: account(isDecoy))
    }

    /// Load and decrypt the stored mnemonic. Triggers biometric auth.
    static func load(isDecoy: Bool) throws -> (mnemonic: String, passphrase: String) {
        guard let blob = try loadBlob(account: account(isDecoy)) else {
            throw StorageError.notFound
        }
        let plaintext = try decrypt(blob: blob, context: "")
        return (String(decoding: plaintext, as: UTF8.self), "")
    }

    static func wipe(isDecoy: Bool) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account(isDecoy),
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func hasVault(isDecoy: Bool) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account(isDecoy),
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        return SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess
    }

    private static func account(_ isDecoy: Bool) -> String {
        isDecoy ? accountDecoy : accountPrimary
    }

    // MARK: - Crypto

    private struct VaultBlob: Codable {
        let wrappedKey: Data
        let ciphertext: Data
    }

    private static func encrypt(plaintext: Data, context: String) throws -> Data {
        let sePrivate = try sePrivateKey()
        guard let sePubKey = SecKeyCopyPublicKey(sePrivate),
              let sePubData = SecKeyCopyExternalRepresentation(sePubKey, nil) as Data? else {
            throw StorageError.secureEnclaveUnavailable
        }

        let aesKey = SymmetricKey(size: .bits256)
        let wrapped = try eciesWrap(aesKey: aesKey, recipientPub: sePubData)

        let box = try AES.GCM.seal(plaintext, using: aesKey,
                                   authenticating: Data(context.utf8))
        guard let combined = box.combined else { throw StorageError.cryptoFailed }

        return try JSONEncoder().encode(VaultBlob(wrappedKey: wrapped, ciphertext: combined))
    }

    private static func decrypt(blob: Data, context: String) throws -> Data {
        let parsed = try JSONDecoder().decode(VaultBlob.self, from: blob)
        let aesKey = try eciesUnwrap(wrapped: parsed.wrappedKey)
        let box = try AES.GCM.SealedBox(combined: parsed.ciphertext)
        return try AES.GCM.open(box, using: aesKey,
                                authenticating: Data(context.utf8))
    }

    // MARK: - Secure Enclave key

    private static func sePrivateKey() throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: seTag,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
           let key = item as! SecKey? {
            return key
        }

        var accessError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.biometryCurrentSet, .privateKeyUsage],
            &accessError
        ) else {
            throw StorageError.secureEnclaveUnavailable
        }

        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: seTag,
                kSecAttrAccessControl as String: access,
            ],
        ]
        var err: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
            throw StorageError.secureEnclaveUnavailable
        }
        return key
    }

    // MARK: - ECDH key wrap (Secure Enclave <-> software key)

    /// Static ECDH between the Secure Enclave P-256 key and a software P-256
    /// keypair whose private half is stored inside the vault blob. An attacker
    /// who steals the blob still cannot unwrap without the SE private key,
    /// which is biometric-gated and non-exportable.
    ///
    /// blob.ciphertext layout:
    ///   softwarePubX963(65) || softwarePrivX963(32) || ecdh_wrapped( nonce||ct||tag )
    private static func eciesWrap(aesKey: SymmetricKey, recipientPub: Data) throws -> Data {
        // recipientPub is the SE *public* key (x963). Build a SecKey for it.
        guard let sePubKey = secKeyFromPublicX963(recipientPub) else {
            throw StorageError.cryptoFailed
        }

        // Fresh ephemeral software P-256 keypair for this wrap.
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var err: Unmanaged<CFError>?
        guard let swPriv = SecKeyCreateRandomKey(attrs as CFDictionary, &err),
              let swPub = SecKeyCopyPublicKey(swPriv),
              let swPubData = SecKeyCopyExternalRepresentation(swPub, nil) as Data? else {
            throw StorageError.cryptoFailed
        }

        // shared = ECDH(swPriv, sePub)
        guard let shared = SecKeyCopyKeyExchangeResult(
            swPriv, .ecdhKeyExchangeStandard, sePubKey, [:] as CFDictionary, nil
        ) as Data? else { throw StorageError.cryptoFailed }

        let wrapKey = hkdf(key: shared)
        let box = try AES.GCM.seal(
            aesKey.withUnsafeBytes { Data($0) },
            using: wrapKey,
            authenticating: swPubData
        )
        guard let combined = box.combined else { throw StorageError.cryptoFailed }

        // wrapped = swPubX963(65) || aesGCM_combined — the software private
        // key is discarded immediately after wrapping.
        var out = swPubData
        out.append(contentsOf: combined)
        return out
    }

    private static func eciesUnwrap(wrapped: Data) throws -> SymmetricKey {
        try evaluateBiometrics()
        guard wrapped.count > 65 + 28 else { throw StorageError.cryptoFailed }

        let swPubData = Data(wrapped.prefix(65))
        let combined = Data(wrapped.dropFirst(65))

        guard let swPubKey = secKeyFromPublicX963(swPubData) else {
            throw StorageError.cryptoFailed
        }
        let sePriv = try sePrivateKey()

        // shared = ECDH(sePriv, swPub) — must equal wrap-side shared secret.
        guard let shared = SecKeyCopyKeyExchangeResult(
            sePriv, .ecdhKeyExchangeStandard, swPubKey, [:] as CFDictionary, nil
        ) as Data? else { throw StorageError.cryptoFailed }

        let wrapKey = hkdf(key: shared)
        let box = try AES.GCM.SealedBox(combined: combined)
        let aesBytes = try AES.GCM.open(box, using: wrapKey,
                                        authenticating: swPubData)
        return SymmetricKey(data: aesBytes)
    }

    private static func hkdf(key: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: key),
            salt: Data("XON-ECIES-v1".utf8),
            info: Data("key-wrap".utf8),
            outputByteCount: 32
        )
    }

    private static func secKeyFromPublicX963(_ data: Data) -> SecKey? {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        return SecKeyCreateWithData(data as CFData, attrs as CFDictionary, nil)
    }

    /// Face ID / Touch ID with device-passcode fallback.
    private static func evaluateBiometrics() throws {
        let context = LAContext()
        context.localizedReason = "Unlock XON vault"
        let semaphore = DispatchSemaphore(value: 0)
        var failure: LAError.Code?
        context.evaluatePolicy(.deviceOwnerAuthentication,
                               localizedReason: "Unlock XON vault") { ok, error in
            if !ok {
                failure = (error as? LAError)?.code ?? .authenticationFailed
            }
            semaphore.signal()
        }
        semaphore.wait()
        if let failure { throw StorageError.biometricFailed(failure) }
    }


    // MARK: - Decoy vault (duress PIN, no biometric)

    /// The decoy mnemonic is encrypted with a key derived from the duress PIN
    /// via PBKDF2-HMAC-SHA256. It can be opened without biometrics — that is
    /// the point of a duress credential.
    static func saveDecoy(mnemonic: String, pin: String) throws {
        let key = try pinKey(pin)
        let nonce = AES.GCM.Nonce()
        let box = try AES.GCM.seal(Data(mnemonic.utf8), using: key, nonce: nonce)
        guard let combined = box.combined else { throw StorageError.cryptoFailed }
        try store(blob: combined, account: accountDecoy + ".pin")
    }

    static func loadDecoy(pin: String) throws -> String? {
        guard let blob = try loadBlob(account: accountDecoy + ".pin") else { return nil }
        do {
            let key = try pinKey(pin)
            let box = try AES.GCM.SealedBox(combined: blob)
            let pt = try AES.GCM.open(box, using: key)
            return String(decoding: pt, as: UTF8.self)
        } catch {
            return nil // wrong PIN
        }
    }

    static func hasDecoy() -> Bool {
        (try? loadBlob(account: accountDecoy + ".pin")) != nil
    }

    private static func pinKey(_ pin: String) throws -> SymmetricKey {
        var salt = Data("XON-DURESS-SALT-v1".utf8)
        salt.append(Data("io.xonsigner.app".utf8))
        var derived = [UInt8](repeating: 0, count: 32)
        let status = pin.withCString { pinPtr in
            salt.withUnsafeBytes { saltPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    pinPtr, pin.utf8.count,
                    saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    210_000,
                    &derived, derived.count
                )
            }
        }
        guard status == kCCSuccess else { throw StorageError.cryptoFailed }
        return SymmetricKey(data: derived)
    }

    // MARK: - Trusted contacts (address -> label)

    /// Contact labels aren't secret, but they live in the Keychain alongside
    /// the vault so they share the same "this device only" accessibility.
    private static let accountContacts = "contacts.v1"

    static func saveContacts(_ contacts: [String: String]) throws {
        let data = try JSONEncoder().encode(contacts)
        try store(blob: data, account: accountContacts)
    }

    static func loadContacts() -> [String: String] {
        guard let d = try? loadBlob(account: accountContacts),
              let c = try? JSONDecoder().decode([String: String].self, from: d)
        else { return [:] }
        return c
    }

    // MARK: - Keychain blob storage

    private static func store(blob: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = blob
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw StorageError.keychain(status) }
    }

    private static func loadBlob(account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw StorageError.keychain(status)
        }
        return data
    }
}
