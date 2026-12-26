import SwiftUI

/// Interactive 90-second air-gap onboarding: a live 3-step pre-flight
/// checklist driven by XonRadioWatchdog. Each row auto-checks as the
/// corresponding radio state is confirmed off.
struct OnboardingAirGapView: View {
    @EnvironmentObject var session: XonSession

    private enum Step: Int, CaseIterable {
        case airplane, wifi, bluetooth
        var title: String {
            switch self {
            case .airplane: return "Enable Airplane Mode"
            case .wifi: return "Disable Wi-Fi in Control Center"
            case .bluetooth: return "Turn Off Bluetooth in Settings"
            }
        }
        var hint: String {
            switch self {
            case .airplane: return "Swipe down → tap the airplane icon"
            case .wifi: return "Airplane Mode alone isn't enough — toggle Wi-Fi off too"
            case .bluetooth: return "Settings → Bluetooth → Off"
            }
        }
        var icon: String {
            switch self {
            case .airplane: return "airplane"
            case .wifi: return "wifi.slash"
            case .bluetooth: return "antenna.radiowaves.left.and.right.slash"
            }
        }
    }

    private var networkDown: Bool { session.watchdog.networkDown }
    private var btOff: Bool { session.watchdog.bluetoothOff }

    var body: some View {
        VStack(spacing: 16) {
            Text("Go Air-Gapped")
                .font(.title2.bold())
                .foregroundStyle(XonTheme.textPrimary)
            Text("XON signs only while fully offline. Complete all three steps — they check themselves automatically.")
                .font(.subheadline)
                .foregroundStyle(XonTheme.textSecondary)
                .multilineTextAlignment(.center)

            VStack(spacing: 12) {
                ForEach(Step.allCases, id: \.rawValue) { step in
                    checklistRow(step)
                }
            }
            .padding(16)
            .background(XonTheme.surface)
            .clipShape(RoundedRectangle(cornerRadius: 14))

            if session.watchdog.isAirGapped {
                Label("Air-gapped — safe to continue", systemImage: "checkmark.seal.fill")
                    .font(.callout.bold())
                    .foregroundStyle(XonTheme.emerald)
            } else {
                Label("Waiting for radios to power down…", systemImage: "hourglass")
                    .font(.caption)
                    .foregroundStyle(XonTheme.amber)
            }

            // Developer escape hatch — visible during onboarding so users
            // can test without airplane mode. Off by default.
            Toggle(isOn: Binding(
                get: { session.allowNonAirGap },
                set: { session.allowNonAirGap = $0 }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Skip air-gap (developer)")
                        .font(.callout.bold())
                        .foregroundStyle(XonTheme.textPrimary)
                    Text("Allows use while Wi-Fi/cellular/BT are on. Never enable with real funds.")
                        .font(.caption2)
                        .foregroundStyle(XonTheme.amber)
                }
            }
            .tint(XonTheme.amber)
            .padding(12)
            .background(XonTheme.amber.opacity(0.06))
            .clipShape(RoundedRectangle(cornerRadius: 10))
        }
        .padding(24)
    }

    private func checklistRow(_ step: Step) -> some View {
        let done = isDone(step)
        return HStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(done ? XonTheme.emerald : XonTheme.surfaceRaised)
                    .frame(width: 44, height: 44)
                if done {
                    Image(systemName: "checkmark")
                        .foregroundStyle(.black)
                        .font(.callout.bold())
                } else {
                    Image(systemName: step.icon)
                        .foregroundStyle(XonTheme.textSecondary)
                }
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(step.title)
                    .font(.callout.bold())
                    .foregroundStyle(done ? XonTheme.emerald : XonTheme.textPrimary)
                Text(step.hint)
                    .font(.caption2)
                    .foregroundStyle(XonTheme.textSecondary)
            }
            Spacer()
            if done {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(XonTheme.emerald)
            }
        }
        .padding(12)
        .background(done ? XonTheme.emerald.opacity(0.06) : Color.clear)
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .animation(.easeInOut(duration: 0.3), value: done)
    }

    /// Best-effort mapping of watchdog state to checklist steps:
    /// - airplane/wifi both fold into "network down"; we can't distinguish
    ///   cellular-vs-wifi, so step 1 checks on !networkUp, step 2 checks on
    ///   the same signal once step 1 is done (guidance text explains why).
    /// - bluetooth checks on btReady && !poweredOn.
    private func isDone(_ step: Step) -> Bool {
        switch step {
        case .airplane, .wifi:
            // NWPathMonitor reports one aggregated path status; cellular and
            // Wi-Fi both fold into "network down". Airplane Mode is the
            // intended first action, Wi-Fi-off is belt-and-braces.
            return networkDown
        case .bluetooth:
            return btOff
        }
    }
}
