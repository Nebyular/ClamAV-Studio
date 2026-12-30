import AppKit
import Foundation
import IOKit.ps
import SwiftUI

/// How much of ClamAV Studio the user sees.
enum InterfaceMode: String, CaseIterable, Identifiable {
    /// Three scan buttons, a plain-language status and nothing technical.
    case simple
    /// Every engine, profile, schedule, exclusion and diagnostic control.
    case advanced

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .simple: return "Simple"
        case .advanced: return "Advanced"
        }
    }

    var summary: String {
        switch self {
        case .simple:
            return "Quick, Folder and Full scans with plain-language results. Recommended for most people."
        case .advanced:
            return "Scan engines, profiles, schedules, exclusions, YARA and diagnostics."
        }
    }
}

/// How long the private scanning engine stays loaded (it holds about 1 GB of
/// signatures in memory) after the last scan.
enum EngineKeepAlive: String, CaseIterable, Identifiable {
    case duringScans
    case fifteenMinutes
    case whileOpen

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .duringScans: return "Only during scans"
        case .fifteenMinutes: return "For 15 minutes after a scan"
        case .whileOpen: return "While ClamAV Studio is open"
        }
    }

    var idleSeconds: TimeInterval? {
        switch self {
        case .duringScans: return 0
        case .fifteenMinutes: return 15 * 60
        case .whileOpen: return nil
        }
    }
}

/// Battery, Low Power Mode and thermal state, used to postpone background scans.
struct PowerMonitor {
    struct Status: Equatable {
        var isOnBattery: Bool
        var batteryLevel: Double?
        var lowPowerMode: Bool
        var thermalStateIsSerious: Bool

        /// Why background work should wait, or nil when it can run now.
        var deferralReason: String? {
            if lowPowerMode {
                return "Low Power Mode is on"
            }
            if thermalStateIsSerious {
                return "the Mac is running hot"
            }
            if isOnBattery, let batteryLevel, batteryLevel < 0.2 {
                return "the battery is below 20%"
            }
            return nil
        }
    }

    func current() -> Status {
        var onBattery = false
        var level: Double?
        if let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
           let list = IOPSCopyPowerSourcesList(info)?.takeRetainedValue() as? [CFTypeRef] {
            for source in list {
                guard let description = IOPSGetPowerSourceDescription(info, source)?
                    .takeUnretainedValue() as? [String: Any] else { continue }
                if description[kIOPSPowerSourceStateKey] as? String == kIOPSBatteryPowerValue {
                    onBattery = true
                }
                if let current = description[kIOPSCurrentCapacityKey] as? Int,
                   let maximum = description[kIOPSMaxCapacityKey] as? Int,
                   maximum > 0 {
                    level = Double(current) / Double(maximum)
                }
            }
        }
        let thermal = ProcessInfo.processInfo.thermalState
        return Status(
            isOnBattery: onBattery,
            batteryLevel: level,
            lowPowerMode: ProcessInfo.processInfo.isLowPowerModeEnabled,
            thermalStateIsSerious: thermal == .serious || thermal == .critical
        )
    }
}

/// Opens the Settings window. `showSettingsWindow:` stopped working for
/// SwiftUI apps in macOS 14, which requires `openSettings`/`SettingsLink`.
@MainActor
enum SettingsOpener {
    /// Set by a view that has the `openSettings` environment action (macOS 14+).
    static var openAction: (() -> Void)?

    static func open() {
        NSApp.activate(ignoringOtherApps: true)
        if let openAction {
            openAction()
            return
        }
        NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
    }
}

/// Captures the `openSettings` action from the SwiftUI environment.
struct SettingsOpenerInstaller: ViewModifier {
    func body(content: Content) -> some View {
        if #available(macOS 14.0, *) {
            content.modifier(ModernSettingsOpenerInstaller())
        } else {
            content
        }
    }
}

@available(macOS 14.0, *)
private struct ModernSettingsOpenerInstaller: ViewModifier {
    @Environment(\.openSettings) private var openSettings

    func body(content: Content) -> some View {
        content.onAppear {
            SettingsOpener.openAction = { openSettings() }
        }
    }
}

extension View {
    func installsSettingsOpener() -> some View {
        modifier(SettingsOpenerInstaller())
    }
}
