import ClamAVCore
import SwiftUI

/// The one status shown at the top of Home, in both interfaces.
struct HomeStatus {
    enum Action {
        case updateDefinitions
        case showHistory
        case continueFullScan
    }

    var title: String
    var detail: String
    var systemImage: String
    var tint: Color
    var action: Action?
}

extension AppModel {
    /// Setup that stops scans or updates from working. Old definitions are
    /// handled by the status card, because scanning still works.
    var setupIsBlocking: Bool {
        !installation.canScan || !definitionReadiness.canScanWithClamAV || installation.updater == nil
    }

    /// True at launch, before ClamAV has been looked for.
    var isCheckingInstallation: Bool {
        workState == .detecting && !installation.canScan
    }

    func refreshPendingThreats() {
        let threats = ThreatReview.unresolved(
            reports: reports,
            quarantinedPaths: quarantinedOriginalPaths,
            fileExists: ThreatReview.fileMayExist
        )
        if threats != pendingThreats {
            pendingThreats = threats
        }
    }

    var homeStatus: HomeStatus {
        if !pendingThreats.isEmpty {
            return HomeStatus(
                title: pendingThreats.count == 1 ? "1 threat needs a decision" : "\(pendingThreats.count) threats need a decision",
                detail: "Quarantine moves a file somewhere it can't run, and you can restore it later. Ignore leaves it where it is.",
                systemImage: "exclamationmark.shield.fill",
                tint: .red
            )
        }

        if definitionFreshness == .stale {
            return HomeStatus(
                title: "Malware definitions are out of date",
                detail: "Last updated \(definitionLastUpdatedText). Update them so scans can spot newer threats.",
                systemImage: "exclamationmark.triangle.fill",
                tint: .orange,
                action: .updateDefinitions
            )
        }

        guard let report = latestReport else {
            return HomeStatus(
                title: "Ready for your first scan",
                detail: "Quick Scan checks the places malware usually lands. It takes a minute or two.",
                systemImage: "shield.lefthalf.filled",
                tint: .accentColor
            )
        }

        let when = "\(report.displayTitle), \(report.endedAt.formatted(date: .abbreviated, time: .shortened))"
        let symbol = report.outcome.systemImage
        switch report.outcome {
        case .noThreatsFound:
            return HomeStatus(title: "No threats found", detail: "\(when)\n\(report.resultSummaryText)", systemImage: symbol, tint: .green)
        case .threatsFound:
            // Nothing is pending, so each one was quarantined, ignored or removed.
            let found = counted(report.malwareFindings.count, "threat")
            return HomeStatus(
                title: "Nothing left to deal with",
                detail: "\(when)\nFound \(found), since quarantined, ignored or removed.",
                systemImage: "checkmark.shield",
                tint: .secondary,
                action: .showHistory
            )
        case .incomplete:
            return HomeStatus(
                title: "No threats in the files we could check",
                detail: "\(when)\n\(report.resultSummaryText)",
                systemImage: symbol,
                tint: .orange,
                action: .showHistory
            )
        case .failed:
            return HomeStatus(
                title: "The last scan couldn't run",
                detail: "\(when)\n\(report.failureReason)",
                systemImage: symbol,
                tint: .red,
                action: .showHistory
            )
        case .cancelled:
            return HomeStatus(
                title: "The last scan was stopped",
                detail: "\(when)\n\(report.resultSummaryText)",
                systemImage: symbol,
                tint: .secondary,
                action: report.preset == .full && resumableFullScan != nil ? .continueFullScan : nil
            )
        }
    }

    // MARK: - Menu bar

    /// Agrees with Home: a tick means there is nothing to do.
    var menuBarState: MenuBarState {
        if liveScan != nil { return .scanning }
        if !pendingThreats.isEmpty { return .threats }
        guard hasCheckedInstallation else { return .checking }
        if setupIsBlocking || definitionFreshness == .stale { return .needsAttention }
        switch latestReport?.outcome {
        case .incomplete, .failed, nil: return .needsAttention
        case .noThreatsFound, .threatsFound, .cancelled: return .good
        }
    }

    var menuBarTitle: String {
        if let liveScan { return "Scanning \(liveScan.title)" }
        if !pendingThreats.isEmpty { return homeStatus.title }
        guard hasCheckedInstallation else { return "Looking for ClamAV…" }
        if setupIsBlocking { return "Setup isn't finished" }
        return menuBarState == .good ? "Nothing needs your attention" : homeStatus.title
    }

    // MARK: - Automatic scans

    /// Enabled schedules other than the Quick Scan that Simple mode manages.
    var otherEnabledSchedules: [ScanSchedule] {
        schedules.filter { $0.isEnabled && $0.id != simpleSchedule?.id }
    }

    /// Every schedule that will run, so Simple mode never says "Off" while one is active.
    var automaticScanSummary: String {
        let others = otherEnabledSchedules
        if let quick = simpleSchedule, quick.isEnabled {
            let extra = others.isEmpty ? "" : ", plus \(counted(others.count, "other schedule"))"
            return "Quick Scan: \(quick.cadenceDescription)\(extra)"
        }
        if others.count == 1 {
            return "\(others[0].title): \(others[0].cadenceDescription)"
        }
        if !others.isEmpty {
            return "\(others.count) schedules are on"
        }
        return simpleSchedule == nil ? "Off" : "Paused"
    }

    /// Advanced Home's single line for everything on the Automation page.
    var automationSummary: String {
        var parts = [nextScheduledScan.map { "Next scan \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "No scans scheduled"]
        parts.append(downloadsGuardEnabled ? "new downloads checked" : "new downloads not checked")
        if folderWatchEnabled {
            parts.append("Folder Watch on")
        }
        return parts.joined(separator: " · ")
    }

    var engineSummary: String {
        let backend = resolvedBackend(effectiveBackend)
        guard backend == .engine else { return backend.displayName }
        switch engineState {
        case .stopped: return "\(backend.displayName), not loaded. The next scan takes a few seconds to start."
        case .starting: return "\(backend.displayName), loading definitions…"
        case .ready: return "\(backend.displayName), loaded and ready"
        case .failed(let message): return "\(backend.displayName) has a problem: \(message)"
        }
    }
}
