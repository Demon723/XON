import Foundation
import Network
import CoreBluetooth
import Combine

/// Air-gap enforcement: monitors network paths and Bluetooth state.
/// If Wi-Fi, Cellular, or Bluetooth is active the app locks and refuses to
/// sign until the device is fully offline (Airplane Mode + BT off).
@MainActor
final class XonRadioWatchdog: NSObject, ObservableObject {
    enum RadioState: Equatable {
        case unknown
        case online      // some network path is up
        case offline     // no network, BT state confirmed off
        case bluetoothOn // BT radio is on (even if network is down)
    }

    @Published private(set) var state: RadioState = .unknown
    @Published private(set) var isLocked = false

    /// Developer bypass: when true the watchdog still reports real radio
    /// state but never locks the UI. Persisted by XonSession.
    @Published private(set) var bypassEnabled = false

    /// Called when the watchdog decides the device is not air-gapped.
    var onViolation: (() -> Void)?

    private var pathMonitor: NWPathMonitor?
    private var centralManager: CBCentralManager?
    private var btReady = false
    private var btPoweredOn = false
    private var networkSatisfied = false
    private var networkStatusKnown = false

    func start() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                guard let self else { return }
                self.networkStatusKnown = true
                self.networkSatisfied = path.status == .satisfied
                self.recompute()
            }
        }
        monitor.start(queue: DispatchQueue(label: "xon.watchdog.network"))
        pathMonitor = monitor

        // CoreBluetooth state changes are delivered on the main queue.
        centralManager = CBCentralManager(delegate: self, queue: .main)
    }

    func stop() {
        pathMonitor?.cancel()
        pathMonitor = nil
        centralManager?.delegate = nil
        centralManager = nil
    }

    /// True only when we have positive confirmation of air-gap:
    /// no satisfied network path AND Bluetooth powered off.
    var isAirGapped: Bool {
        networkStatusKnown && !networkSatisfied && btReady && !btPoweredOn
    }

    /// Network confirmed down (any radio: Wi-Fi/cellular).
    var networkDown: Bool { networkStatusKnown && !networkSatisfied }

    /// Bluetooth confirmed powered off.
    var bluetoothOff: Bool { btReady && !btPoweredOn }

    /// Toggle the developer bypass and re-evaluate lock state.
    func setBypass(_ enabled: Bool) {
        bypassEnabled = enabled
        recompute()
    }

    private func recompute() {
        let newState: RadioState
        if networkSatisfied {
            newState = .online
        } else if btPoweredOn {
            newState = .bluetoothOn
        } else if btReady && !networkSatisfied {
            newState = .offline
        } else {
            newState = .unknown
        }

        let wasViolation = isLocked
        state = newState
        isLocked = !isAirGapped && !bypassEnabled
        if isLocked && !wasViolation {
            onViolation?()
        }
    }
}

extension XonRadioWatchdog: CBCentralManagerDelegate {
    nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let poweredOn = central.state == .poweredOn
        Task { @MainActor in
            self.btReady = true
            self.btPoweredOn = poweredOn
            self.recompute()
        }
    }
}
