import Foundation

/// Turns a scanned `ur:bytes` payload into a (PendingRequest, decoded-summary,
/// asset-flow) triple for the sign flow. Requires the unlocked vault because
/// the UniFFI decode methods live on `XonVault`.
///
/// Detection order:
///   1. UTF-8 JSON            -> EIP-712 typed data
///   2. ASCII hex             -> EVM transaction
///   3. base64                -> PSBT (magic `psbt\xff`) or raw Solana tx
///   4. raw bytes             -> Solana transaction
struct IncomingDecoder {

    struct DecodeFailure: Error, CustomStringConvertible {
        let description: String
        init(_ s: String) { description = s }
    }

    /// - Returns: (request to sign, human-readable summary, Clear-Signing flow)
    static func decode(_ vault: XonVault, payload: Data, urType: String) throws
        -> (PendingRequest, FfiDecodedTx, FfiAssetFlow?)
    {
        if let text = String(data: payload, encoding: .utf8) {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("{") {
                return (.eip712Json(trimmed),
                        try eip712Summary(json: trimmed),
                        nil)
            }
            if looksLikeHex(trimmed), let tx = try? vault.decodeEvmTx(txHex: trimmed) {
                let flow = try? vault.evmFlow(txHex: trimmed)
                return (.evmTxHex(trimmed), tx, flow)
            }
            if let b64 = Data(base64Encoded: trimmed), !b64.isEmpty {
                return try decodeBinary(vault, b64)
            }
        }
        return try decodeBinary(vault, payload)
    }

    private static func decodeBinary(_ vault: XonVault, _ data: Data) throws
        -> (PendingRequest, FfiDecodedTx, FfiAssetFlow?)
    {
        // PSBT magic: "psbt" + 0xff
        if data.count > 5 && data.prefix(5).elementsEqual([0x70, 0x73, 0x62, 0x74, 0xff]) {
            let b64 = data.base64EncodedString()
            let summary = try vault.decodePsbt(psbtBase64: b64)
            let flow = try? vault.psbtFlow(psbtBase64: b64)
            return (.psbtBase64(b64), summary, flow)
        }
        if let tx = try? vault.decodeSolanaTx(txBytes: data) {
            let flow = try? vault.solanaFlow(txBytes: data)
            return (.solanaTx(data), tx, flow)
        }
        throw DecodeFailure("Unrecognized payload (not EVM hex, PSBT, or Solana tx)")
    }

    private static func looksLikeHex(_ s: String) -> Bool {
        s.count >= 20 && s.count % 2 == 0 && s.allSatisfy { $0.isHexDigit }
    }

    /// Synthetic summary card for EIP-712 payloads (no calldata analyzer yet).
    private static func eip712Summary(json: String) throws -> FfiDecodedTx {
        var kind = "eip712_typed_data"
        var desc = "EIP-712 structured data signature request"
        if let data = json.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let primary = obj["primaryType"] as? String {
            kind = "eip712_\(primary.lowercased())"
            desc = "EIP-712 \(primary) signature — verify domain, message and spender carefully"
        }
        return FfiDecodedTx(
            chain: "ethereum",
            level: .warning,
            durableNonce: false,
            actions: [
                FfiAction(kind: kind, description: desc, toAddress: nil, amountRaw: nil, token: nil),
            ],
            risks: [
                FfiRisk(level: .warning, code: "eip712_review",
                        message: "EIP-712 signatures can authorize token transfers or approvals without an on-chain transaction. Review the full typed data before signing."),
            ]
        )
    }
}
