import AppKit
import ClamAVCore
import Foundation

extension AppModel {
    // MARK: - Integrity

    /// Integrity is a full SHA-256 of each quarantined file, so it is worked
    /// out in the background and cached rather than computed while drawing.
    func refreshQuarantineIntegrity() {
        let items = quarantineItems
        let manager = quarantineManager
        Task.detached(priority: .utility) {
            var results: [UUID: QuarantineIntegrity] = [:]
            for item in items {
                results[item.id] = manager.integrity(of: item)
            }
            let finished = results
            await MainActor.run { [weak self] in
                self?.quarantineIntegrityCache = finished
            }
        }
    }

    /// nil while the check is still running.
    func quarantineIntegrity(of item: QuarantineItem) -> QuarantineIntegrity? {
        quarantineIntegrityCache[item.id]
    }

    // MARK: - Quarantine

    func quarantine(_ finding: ThreatFinding) {
        let sourceURL = URL(fileURLWithPath: finding.filePath)
        if quarantinedOriginalPaths.contains(sourceURL.path) {
            addActivity("\(sourceURL.lastPathComponent) is already quarantined.", level: .note)
            return
        }

        guard confirm(
            title: "Move this file to quarantine?",
            button: "Quarantine",
            message: advancedOptionsEnabled
                ? "Move \(sourceURL.lastPathComponent) into locked ClamAV Studio storage. Its SHA-256 checksum and original location are recorded, and it is made non-executable."
                : "\(sourceURL.lastPathComponent) will be moved somewhere safe where it can't run. You can restore it later if you need to."
        ) else {
            return
        }

        if let error = quarantineWithoutConfirmation(finding) {
            fail("Couldn't quarantine \(sourceURL.lastPathComponent): \(error)")
        }
    }

    /// Moves every unreviewed, not-yet-quarantined threat into quarantine with one confirmation.
    func quarantineAll(_ findings: [ThreatFinding]) {
        let pending = findings.filter {
            $0.effectiveKind == .malware && !$0.isIgnored && !quarantinedOriginalPaths.contains($0.filePath)
        }
        guard !pending.isEmpty else { return }
        guard confirm(
            title: "Move \(counted(pending.count, "file")) to quarantine?",
            button: "Quarantine",
            message: "They'll be moved somewhere they can't run. You can restore them later."
        ) else {
            return
        }

        var failures: [String] = []
        for finding in pending {
            if let error = quarantineWithoutConfirmation(finding, notifyEach: false) {
                failures.append("\(URL(fileURLWithPath: finding.filePath).lastPathComponent): \(error)")
            }
        }
        let moved = pending.count - failures.count
        if moved > 0 {
            notify(
                event: .malware,
                title: "Files quarantined",
                body: "Moved \(counted(moved, "file")) to quarantine.",
                route: .quarantine
            )
        }
        if !failures.isEmpty {
            fail("Some files couldn't be quarantined:\n" + failures.joined(separator: "\n"))
        }
    }

    /// Returns an error message, or nil on success.
    @discardableResult
    func quarantineWithoutConfirmation(_ finding: ThreatFinding, notifyEach: Bool = true) -> String? {
        let sourceURL = URL(fileURLWithPath: finding.filePath)
        do {
            let reportID = reports.first {
                $0.findings.contains(where: { $0.id == finding.id })
            }?.id
            let item = try quarantineManager.quarantine(finding: finding, scanReportID: reportID)
            quarantineItems.insert(item, at: 0)
            do {
                try storage.saveQuarantineItems(quarantineItems)
            } catch {
                try? quarantineManager.restore(item, to: sourceURL)
                quarantineItems.removeAll { $0.id == item.id }
                throw error
            }
            quarantineIntegrityCache[item.id] = .verified
            addActivity("Quarantined \(sourceURL.lastPathComponent).", level: .success)
            if notifyEach {
                notify(
                    event: .malware,
                    title: "File quarantined",
                    body: "Moved \(sourceURL.lastPathComponent) to quarantine.",
                    route: .quarantine
                )
            }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    // MARK: - Restore

    /// Puts the file back exactly where it was found.
    func restoreToOriginalLocation(_ item: QuarantineItem) {
        guard checkRestorable(item) else { return }
        let destination = item.originalURL
        if fileManager.fileExists(atPath: destination.path) {
            fail("There's already a file called \(destination.lastPathComponent) in that folder. Move or rename it, then try again.")
            return
        }
        guard confirm(
            title: "Restore \(destination.lastPathComponent)?",
            button: "Restore",
            message: "It will be put back in \(destination.deletingLastPathComponent().path). Only do this if you're sure the file is safe. macOS will check it again before it can run."
        ) else {
            return
        }
        performRestore(item, to: destination)
    }

    /// Restore As…: choose a new location or name.
    func restore(_ item: QuarantineItem) {
        guard checkRestorable(item) else { return }

        let panel = NSSavePanel()
        panel.title = "Restore Quarantined Item"
        panel.prompt = "Restore"
        panel.directoryURL = item.originalURL.deletingLastPathComponent()
        panel.nameFieldStringValue = item.originalURL.lastPathComponent
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let destination = panel.url else { return }
        let verificationDetail = quarantineIntegrity(of: item) == .legacyUnverified
            ? " This older record has no saved checksum, so scan it again after restoring."
            : " Its SHA-256 checksum has been verified."
        guard confirm(
            title: "Restore this file?",
            button: "Restore",
            message: "Restore \(item.originalURL.lastPathComponent) to \(destination.path)?\(verificationDetail) Only do this if you're sure the file is safe."
        ) else {
            return
        }
        performRestore(item, to: destination)
    }

    private func checkRestorable(_ item: QuarantineItem) -> Bool {
        let integrity = quarantineManager.integrity(of: item)
        quarantineIntegrityCache[item.id] = integrity
        switch integrity {
        case .missing:
            removeQuarantineRecord(item)
            fail("That file is no longer in quarantine, so it's been taken off the list.")
            return false
        case .changed:
            fail("This file changed while it was in quarantine, so it can't be restored.")
            return false
        case .verified, .legacyUnverified:
            return true
        }
    }

    private func performRestore(_ item: QuarantineItem, to destination: URL) {
        do {
            guard removeQuarantineRecord(item) else { return }
            do {
                try quarantineManager.restore(item, to: destination)
            } catch {
                quarantineItems.insert(item, at: 0)
                try? storage.saveQuarantineItems(quarantineItems)
                throw error
            }
            quarantineIntegrityCache.removeValue(forKey: item.id)
            addActivity("Restored \(item.originalURL.lastPathComponent) to \(destination.path).", level: .warning)
        } catch {
            fail("Couldn't restore the file: \(error.localizedDescription)")
        }
    }

    // MARK: - Delete

    func deletePermanently(_ item: QuarantineItem) {
        guard confirm(
            title: "Delete this file?",
            button: "Delete",
            message: "\(item.originalURL.lastPathComponent) will be deleted for good. You can't undo this."
        ) else {
            return
        }
        if let error = deleteQuarantined(item) {
            fail("Couldn't delete the file: \(error)")
        }
    }

    func deleteAllQuarantined() {
        let items = quarantineItems
        guard !items.isEmpty else { return }
        guard confirm(
            title: "Delete everything in quarantine?",
            button: "Delete All",
            message: "\(counted(items.count, "file")) will be deleted for good. You can't undo this."
        ) else {
            return
        }
        let failures = items.compactMap { item in deleteQuarantined(item).map { "\(item.originalURL.lastPathComponent): \($0)" } }
        if !failures.isEmpty {
            fail("Some files couldn't be deleted:\n" + failures.joined(separator: "\n"))
        }
    }

    private func deleteQuarantined(_ item: QuarantineItem) -> String? {
        do {
            guard removeQuarantineRecord(item) else { return "The quarantine list couldn't be saved." }
            do {
                try quarantineManager.delete(item)
            } catch {
                quarantineItems.insert(item, at: 0)
                try? storage.saveQuarantineItems(quarantineItems)
                throw error
            }
            quarantineIntegrityCache.removeValue(forKey: item.id)
            addActivity("Deleted from quarantine: \(item.originalURL.lastPathComponent).", level: .warning)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    // MARK: - History

    func deleteReport(_ report: ScanReport) {
        guard confirm(
            title: "Delete this scan from History?",
            button: "Delete",
            message: "\(report.displayTitle), \(report.endedAt.formatted(date: .abbreviated, time: .shortened)). Quarantined files stay where they are."
        ) else {
            return
        }
        reportStateRevision &+= 1
        do {
            try storage.deleteReport(id: report.id)
            reports.removeAll { $0.id == report.id }
            addActivity("Deleted \(report.displayTitle) from History.", level: .note)
        } catch {
            fail("Couldn't delete the scan: \(error.localizedDescription)")
        }
    }

    /// Reports filtered by the History search field.
    var filteredReports: [ScanReport] {
        let query = historySearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return reports }
        return reports.filter { report in
            report.displayTitle.localizedCaseInsensitiveContains(query)
                || report.allTargets.contains { $0.path.localizedCaseInsensitiveContains(query) }
                || report.outcome.displayName.localizedCaseInsensitiveContains(query)
                || (report.source ?? "").localizedCaseInsensitiveContains(query)
                || report.findings.contains {
                    $0.signature.localizedCaseInsensitiveContains(query) || $0.filePath.localizedCaseInsensitiveContains(query)
                }
        }
    }
}
