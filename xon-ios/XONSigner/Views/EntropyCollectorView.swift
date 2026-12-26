import SwiftUI
import UIKit
import CoreMotion
import CryptoKit
import Security

/// Tactile entropy mixer: mixes `SecRandomCopyBytes` OS entropy with live
/// accelerometer/gyroscope micro-jitter sampled while the user tilts the
/// phone for ~3 seconds. Produces `Data` entropy for `XonVault.fromEntropy`.
///
/// "Dice Roll Mode" lets power users enter physical D6 rolls instead — the
/// hex string is forwarded as `diceRollsHex`.
struct EntropyCollectorView: View {
    /// Called with (osRandom, motionNoise, diceRollsHex) on completion.
    /// diceRollsHex is empty unless Dice Roll Mode was used.
    var onComplete: (Data, Data, String) -> Void

    @State private var collecting = false
    @State private var progress: Double = 0
    @State private var diceMode = false
    @State private var diceHex = ""
    @State private var error: String?

    @State private var motionManager = CMMotionManager()
    @State private var jitterHash = SHA256Hasher()
    @State private var haptic = UINotificationFeedbackGenerator()

    private let collectSeconds: Double = 3.0

    var body: some View {
        VStack(spacing: 20) {
            Text("Gather Entropy")
                .font(.title2.bold())
                .foregroundStyle(XonTheme.textPrimary)

            // Entropy progress ring
            ZStack {
                Circle()
                    .stroke(XonTheme.surfaceRaised, lineWidth: 10)
                    .frame(width: 140, height: 140)
                Circle()
                    .trim(from: 0, to: progress)
                    .stroke(XonTheme.emerald, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                    .frame(width: 140, height: 140)
                    .rotationEffect(.degrees(-90))
                    .animation(.linear(duration: 0.1), value: progress)
                Image(systemName: collecting ? "waveform.path.ecg" : "lock.shield")
                    .font(.system(size: 34))
                    .foregroundStyle(collecting ? XonTheme.emerald : XonTheme.textSecondary)
            }

            Text(collecting ? "Tilting… move your phone naturally" : "Hold still, then tilt for 3 seconds")
                .font(.subheadline)
                .foregroundStyle(XonTheme.textSecondary)

            Toggle("Dice Roll Mode (manual)", isOn: $diceMode)
                .font(.callout)
                .tint(XonTheme.emerald)

            if diceMode {
                TextField("Dice rolls hex (e.g. 4a9f31…)", text: $diceHex)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            }

            if let error {
                Text(error).foregroundStyle(XonTheme.crimson).font(.caption)
            }

            Button {
                if diceMode { finishWithDice() } else { startCollecting() }
            } label: {
                Text(collecting ? "Collecting…" : (diceMode ? "Use Dice Entropy" : "Start Entropy Mix"))
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(canContinue ? XonTheme.emerald : XonTheme.surfaceRaised)
                    .foregroundStyle(canContinue ? .black : XonTheme.textSecondary)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            .disabled(collecting || !canContinue)
        }
        .padding(24)
        .onDisappear { stopMotion() }
    }

    private var canContinue: Bool {
        diceMode ? !diceHex.trimmingCharacters(in: .whitespaces).isEmpty : true
    }

    // MARK: - Motion collection

    private func startCollecting() {
        guard motionManager.isDeviceMotionAvailable else {
            error = "Motion sensors unavailable — use Dice Roll Mode."
            return
        }
        error = nil
        collecting = true
        progress = 0
        jitterHash = SHA256Hasher()
        haptic.prepare()

        motionManager.deviceMotionUpdateInterval = 1.0 / 60.0
        motionManager.startDeviceMotionUpdates(to: OperationQueue()) { [self] motion, _ in
            guard let motion else { return }
            // Mix accelerometer + gyroscope + attitude into the hash.
            var bytes = Data()
            withUnsafeBytes(of: motion.userAcceleration) { bytes.append(contentsOf: $0) }
            withUnsafeBytes(of: motion.rotationRate) { bytes.append(contentsOf: $0) }
            withUnsafeBytes(of: motion.gravity) { bytes.append(contentsOf: $0) }
            Task { @MainActor in
                jitterHash.update(bytes)
                // Drive progress by elapsed samples (~60Hz * 3s = 180).
                progress = min(1.0, Double(jitterHash.sampleCount) / 180.0)
                if progress >= 1.0 { finishMotion() }
            }
        }

        // Fallback timer in case motion updates stall.
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: UInt64(collectSeconds * 1e9))
            if collecting { finishMotion() }
        }
    }

    private func finishMotion() {
        guard collecting else { return }
        collecting = false
        stopMotion()
        haptic.notificationOccurred(.success)
        let osRandom = secureRandom(16)
        onComplete(osRandom, jitterHash.finalize(), "")
    }

    private func finishWithDice() {
        haptic.notificationOccurred(.success)
        onComplete(secureRandom(16), Data(), diceHex.trimmingCharacters(in: .whitespaces))
    }

    private func stopMotion() {
        motionManager.stopDeviceMotionUpdates()
    }

    private func secureRandom(_ n: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &bytes)
        return Data(bytes)
    }
}

/// Incremental SHA-256 hasher used to fold motion samples into noise.
final class SHA256Hasher {
    private var hasher = SHA256()
    private(set) var sampleCount = 0

    func update(_ data: Data) {
        hasher.update(data: data)
        sampleCount += 1
    }

    func finalize() -> Data {
        Data(hasher.finalize())
    }
}
