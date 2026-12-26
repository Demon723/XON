import SwiftUI
import CoreImage.CIFilterBuiltins

/// Static/animated QR renderer backed by CIQRCodeGenerator.
/// `payload` is a single UR fragment string; animated mode cycles fragments.
struct QRDisplayView: View {
    let payload: String
    var fragments: [String] = []
    var frameRate: QrFrameRate = .current

    @State private var image: UIImage?
    @State private var index = 0
    @State private var timer = Timer.publish(every: 1.0, on: .main, in: .common).autoconnect()

    private var currentPayload: String {
        fragments.isEmpty ? payload : fragments[index % fragments.count]
    }

    var body: some View {
        Group {
            if let image {
                Image(uiImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
            } else {
                Color.clear
            }
        }
        .background(XonTheme.obsidian)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .onAppear { render() }
        .onChange(of: currentPayload) { _ in render() }
        .onReceive(timer) { _ in
            guard !fragments.isEmpty else { return }
            index = (index + 1) % fragments.count
        }
    }

    private func render() {
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(currentPayload.utf8)
        filter.correctionLevel = "M"
        guard let ci = filter.outputImage else { return }
        let scaled = ci.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        if let cg = context.createCGImage(scaled, from: scaled.extent) {
            image = UIImage(cgImage: cg)
        }
    }
}
