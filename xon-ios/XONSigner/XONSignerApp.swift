import SwiftUI

@main
struct XONSignerApp: App {
    @StateObject private var session = XonSession()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(session)
                .preferredColorScheme(.dark)
                .onAppear { session.boot() }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var session: XonSession

    var body: some View {
        ZStack {
            XonTheme.obsidian.ignoresSafeArea()
            switch session.phase {
            case .booting:
                ProgressView().tint(XonTheme.emerald)
            case .onboarding:
                OnboardingView()
            case .locked:
                LockedView()
            case .unlocked:
                VaultView()
            case .signing:
                SignFlowView()
            }
        }
        .alert("Error", isPresented: Binding(
            get: { session.errorMessage != nil },
            set: { if !$0 { session.errorMessage = nil } }
        )) {
            Button("OK") { session.errorMessage = nil }
        } message: {
            Text(session.errorMessage ?? "")
        }
    }
}

/// Air-gap status banner + lock state.
struct AirGapBanner: View {
    @EnvironmentObject var session: XonSession

    var body: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(session.watchdog.isAirGapped ? XonTheme.emerald : XonTheme.crimson)
                .frame(width: 8, height: 8)
            Text(session.watchdog.isAirGapped
                 ? (session.isDecoy ? "DECOY VAULT · AIR-GAPPED" : "AIR-GAPPED")
                 : "NOT AIR-GAPPED — SIGNING DISABLED")
                .font(.caption.monospaced())
                .foregroundStyle(session.watchdog.isAirGapped ? XonTheme.emerald : XonTheme.crimson)
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(XonTheme.surface)
    }
}
