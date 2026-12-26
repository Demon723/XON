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
    @State private var sampler = MotionEntropySampler()
    @State private var haptic = UINotificationFeedbackGenerator()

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
        .onDisappear { sampler.stop() }
    }

    private var canContinue: Bool {
        diceMode ? !diceHex.trimmingCharacters(in: .whitespaces).isEmpty : true
    }

    // MARK: - Motion collection

    private func startCollecting() {
        guard sampler.isAvailable else {
            error = "Motion sensors unavailable — use Dice Roll Mode."
            return
        }
        error = nil
        collecting = true
        progress = 0
        haptic.prepare()

        sampler.onProgress = { [self] fraction in
            Task { @MainActor in
                progress = fraction
                if fraction >= 1.0 { finishMotion() }
            }
        }
        sampler.start()

        // Fallback timer in case motion updates stall.
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: UInt64(3.0 * 1e9))
            if collecting { finishMotion() }
        }
    }

    private func finishMotion() {
        guard collecting else { return }
        collecting = false
        sampler.stop()
        haptic.notificationOccurred(.success)
        let osRandom = secureRandom(16)
        onComplete(osRandom, sampler.noiseDigest(), "")
    }

    private func finishWithDice() {
        haptic.notificationOccurred(.success)
        sampler.stop()
        onComplete(secureRandom(16), Data(), diceHex.trimmingCharacters(in: .whitespaces))
    }

    private func secureRandom(_ n: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &bytes)
        return Data(bytes)
    }
}

/// Nonisolated motion sampler — deliberately NOT a View and NOT
/// @MainActor-isolated. CMMotionManager delivers updates on a background
/// OperationQueue; keeping this class isolation-free avoids the
/// main-actor executor trap that crashed the first implementation.
final class MotionEntropySampler {
    private let manager = CMMotionManager()
    private var hasher = SHA256()
    private var samples = 0
    private let queue = OperationQueue()
    private let lock = NSLock()

    /// Fraction 0...1 of the ~180 samples (3s @ 60Hz) collected so far.
    var onProgress: (@Sendable (Double) -> Void)?

    var isAvailable: Bool { manager.isDeviceMotionAvailable }

    func start() {
        lock.lock()
        samples = 0
        hasher = SHA256()
        lock.unlock()
        queue.qualityOfService = .userInitiated
        manager.deviceMotionUpdateInterval = 1.0 / 60.0
        manager.startDeviceMotionUpdates(to: queue) { [weak self] motion, _ in
            guard let self, let motion else { return }
            var bytes = Data()
            withUnsafeBytes(of: motion.userAcceleration) { bytes.append(contentsOf: $0) }
            withUnsafeBytes(of: motion.rotationRate) { bytes.append(contentsOf: $0) }
            withUnsafeBytes(of: motion.gravity) { bytes.append(contentsOf: $0) }
            var fraction: Double = 0
            self.lock.lock()
            self.hasher.update(data: bytes)
            self.samples += 1
            fraction = min(1.0, Double(self.samples) / 180.0)
            self.lock.unlock()
            self.onProgress?(fraction)
        }
    }

    func stop() {
        manager.stopDeviceMotionUpdates()
    }

    func noiseDigest() -> Data {
        lock.lock()
        defer { lock.unlock() }
        // Pad short collections so the digest is always well-formed.
        if samples < 180 {
            let pad = Data(repeating: 0x5A, count: 180 - samples)
            hasher.update(data: pad)
        }
        return Data(hasher.finalize())
    }
}
