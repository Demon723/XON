import SwiftUI
import AVFoundation

/// Live QR scanner: AVCaptureMetadataOutput, feeds decoded UR payloads into
/// XonSession. Fountain fragments accumulate in `session.urParts` until the
/// stream completes.
struct ScannerView: View {
    @EnvironmentObject var session: XonSession
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScannerRepresentable { payload in
                handle(payload: payload)
            }
            .ignoresSafeArea()
            .navigationTitle("Scan Transaction")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }

    private func handle(payload: String) {
        let s = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return }
        guard s.lowercased().hasPrefix("ur:") else {
            // Raw payload convenience path (hex/base64/JSON test vectors).
            session.urParts = []
            if let data = s.data(using: .utf8) {
                session.handleScannedPayload(data, urType: "bytes")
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
                dismiss()
            } catch {
                // Incomplete fountain stream — keep scanning.
            }
        }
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
