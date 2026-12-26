import SwiftUI
import AVFoundation

/// Live QR scanner: AVCaptureMetadataOutput, feeds decoded UR payloads into
/// XonSession. Fountain fragments accumulate in `session.urParts` until the
/// stream completes. Includes a viewfinder reticle, fountain progress
/// indicator, torch toggle, and completion haptics.
struct ScannerView: View {
    @EnvironmentObject var session: XonSession
    @Environment(\.dismiss) private var dismiss

    @State private var torchOn = false
    @State private var completionHaptic = UINotificationFeedbackGenerator()

    var body: some View {
        NavigationStack {
            ZStack {
                ScannerRepresentable { payload in
                    handle(payload: payload)
                }
                .ignoresSafeArea()

                // Viewfinder reticle + fountain progress ring.
                VStack {
                    Spacer()
                    ZStack {
                        // Dim outside the reticle.
                        Rectangle()
                            .fill(.black.opacity(0.45))
                            .mask(
                                Rectangle()
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 20)
                                            .frame(width: 260, height: 260)
                                            .blendMode(.destinationOut)
                                    )
                            )
                        // Corner brackets.
                        ReticleView()
                            .frame(width: 260, height: 260)
                        // Fountain progress arc around the reticle.
                        if session.urParts.count > 1 {
                            FountainProgressView(captured: session.urParts.count)
                                .frame(width: 300, height: 300)
                        }
                    }
                    .frame(height: 320)

                    VStack(spacing: 8) {
                        if session.urParts.count > 1 {
                            Text("Frames captured: \(session.urParts.count)")
                                .font(.caption.monospaced())
                                .foregroundStyle(XonTheme.emerald)
                        } else {
                            Text("Point at a ur: QR from your watch wallet")
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.8))
                        }
                    }
                    .padding(.bottom, 40)
                }
            }
            .navigationTitle("Scan Transaction")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        toggleTorch()
                    } label: {
                        Image(systemName: torchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                            .foregroundStyle(torchOn ? XonTheme.amber : .white)
                    }
                }
            }
        }
    }

    private func toggleTorch() {
        guard let device = AVCaptureDevice.default(for: .video),
              device.hasTorch else { return }
        do {
            try device.lockForConfiguration()
            device.torchMode = torchOn ? .off : .on
            torchOn.toggle()
            device.unlockForConfiguration()
        } catch {}
    }

    private func handle(payload: String) {
        let s = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return }
        guard s.lowercased().hasPrefix("ur:") else {
            // Raw payload convenience path (hex/base64/JSON test vectors).
            session.urParts = []
            if let data = s.data(using: .utf8) {
                session.handleScannedPayload(data, urType: "bytes")
                completionHaptic.notificationOccurred(.success)
                dismiss()
            }
            return
        }
        session.urParts.append(s)
        let parts = session.urParts
        Task {
            do {
                let decoded = try await XonBridge.urDecode(parts: parts)
                session.urParts = []
                session.handleScannedPayload(decoded.payload, urType: decoded.urType)
                completionHaptic.notificationOccurred(.success)
                dismiss()
            } catch {
                // Incomplete fountain stream — keep scanning.
            }
        }
    }
}

/// Corner-bracket viewfinder reticle.
struct ReticleView: View {
    var body: some View {
        Canvas { ctx, size in
            let w = size.width, h = size.height
            let arm: CGFloat = 28
            let lw: CGFloat = 4
            let color = Color.white.opacity(0.9)
            func corner(_ x: CGFloat, _ y: CGFloat, _ dx: CGFloat, _ dy: CGFloat) {
                var p = Path()
                p.move(to: CGPoint(x: x + dx * arm, y: y))
                p.addLine(to: CGPoint(x: x, y: y))
                p.addLine(to: CGPoint(x: x, y: y + dy * arm))
                ctx.stroke(p, with: .color(color), style: StrokeStyle(lineWidth: lw, lineCap: .round))
            }
            corner(0, 0, 1, 1)
            corner(w, 0, -1, 1)
            corner(0, h, 1, -1)
            corner(w, h, -1, -1)
        }
    }
}

/// Indeterminate progress arc around the reticle while fountain frames
/// accumulate (total count is only known once the stream completes).
struct FountainProgressView: View {
    let captured: Int
    @State private var spin = false

    var body: some View {
        Circle()
            .trim(from: 0, to: 0.28)
            .stroke(XonTheme.emerald, style: StrokeStyle(lineWidth: 3, lineCap: .round))
            .rotationEffect(.degrees(spin ? 360 : 0))
            .animation(.linear(duration: 1.2).repeatForever(autoreverses: false), value: spin)
            .onAppear { spin = true }
            .overlay(
                Text("\(captured)")
                    .font(.caption2.bold().monospaced())
                    .foregroundStyle(XonTheme.emerald)
            )
    }
}

/// AVCaptureSession wrapper with metadata output delegate.
struct ScannerRepresentable: UIViewControllerRepresentable {
    let onScan: (String) -> Void

    func makeUIViewController(context: Context) -> ScannerVC {
        let vc = ScannerVC()
        vc.onScan = onScan
        return vc
    }

    func updateUIViewController(_ uiViewController: ScannerVC, context: Context) {}
}

@MainActor
final class ScannerVC: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onScan: ((String) -> Void)?
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private var lastScan = ""
    private var lastScanTime = Date.distantPast

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        setupCamera()
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        if !session.isRunning { session.startRunning() }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if session.isRunning { session.stopRunning() }
    }

    private func setupCamera() {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else { return }
        session.addInput(input)
        session.sessionPreset = .high

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        preview = layer
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    nonisolated func metadataOutput(_ output: AVCaptureMetadataOutput,
                                    didOutput metadataObjects: [AVMetadataObject],
                                    from connection: AVCaptureConnection) {
        guard let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              let value = obj.stringValue else { return }
        // Delegate queue is .main, but hop explicitly to satisfy Swift 6.
        Task { @MainActor in self.deliverScan(value) }
    }

    private func deliverScan(_ value: String) {
        // Debounce: same code within 1.5s is a re-read of the same frame.
        let now = Date()
        if value == lastScan && now.timeIntervalSince(lastScanTime) < 1.5 { return }
        lastScan = value
        lastScanTime = now
        onScan?(value)
    }
}
