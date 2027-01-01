import AppKit
import ClamAVCore
import Foundation
import ServiceManagement

extension AppModel {
    // MARK: - Always ignored files

    /// Remembers the file's exact contents. A changed file is reported again.
    func alwaysIgnore(_ finding: ThreatFinding) {
        let url = URL(fileURLWithPath: finding.filePath)
        Task {
            let hash = await Task.detached { try? FileDigest.sha256(of: url) }.value
            guard let hash else {
                fail("Couldn't read \(url.lastPathComponent), so it can't be ignored permanently.")
                return
            }
            guard saveAllowedFiles([AllowedFile(sha256: hash, path: finding.filePath, signature: finding.signature)]
                + allowedFiles.filter { $0.sha256 != hash }) else { return }
            updateIgnoredState(for: finding, ignoredAt: Date())
        }
    }

    func stopAlwaysIgnoring(_ file: AllowedFile) {
        guard saveAllowedFiles(allowedFiles.filter { $0.sha256 != file.sha256 }) else { return }
        addActivity("Scans will report \(URL(fileURLWithPath: file.path).lastPathComponent) again.", level: .note)
    }

    private func saveAllowedFiles(_ files: [AllowedFile]) -> Bool {
        do {
            try AllowedFiles.save(files, to: storage.allowedFilesURL())
            allowedFiles = files
            return true
        } catch {
            fail("Couldn't save the files you always ignore: \(error.localizedDescription)")
            return false
        }
    }

    // MARK: - VirusTotal

    /// Opens VirusTotal's page for the file in the browser. Only the file's
    /// SHA-256 is sent, and only when asked for.
    func lookUpOnVirusTotal(_ finding: ThreatFinding) {
        let url = URL(fileURLWithPath: finding.filePath)
        Task {
            let hash = await Task.detached { try? FileDigest.sha256(of: url) }.value
            guard let hash else {
                fail("Couldn't read \(url.lastPathComponent) to look it up.")
                return
            }
            lookUpOnVirusTotal(sha256: hash)
        }
    }

    func lookUpOnVirusTotal(sha256: String) {
        guard let page = ThreatExplanation.virusTotalURL(sha256: sha256) else { return }
        NSWorkspace.shared.open(page)
    }

    // MARK: - Open at login

    private var isInApplications: Bool {
        let path = Bundle.main.bundleURL.path
        return path.hasPrefix("/Applications/") || path.hasPrefix(homeURL.appendingPathComponent("Applications").path + "/")
    }

    func refreshOpensAtLogin() {
        opensAtLogin = SMAppService.mainApp.status == .enabled
    }

    func setOpensAtLogin(_ enabled: Bool) {
        guard !enabled || isInApplications else {
            fail("Move ClamAV Studio to your Applications folder first.")
            return
        }
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            // macOS also reports an error when it only needs the user's approval.
            if SMAppService.mainApp.status != .requiresApproval {
                fail("Couldn't change whether ClamAV Studio opens at login: \(error.localizedDescription)")
            }
        }
        if enabled, SMAppService.mainApp.status == .requiresApproval {
            SMAppService.openSystemSettingsLoginItems()
        }
        refreshOpensAtLogin()
    }

    /// Asked once, the first time something that needs the app open is turned on.
    func offerOpenAtLogin(reason: String) {
        refreshOpensAtLogin()
        guard !opensAtLogin, isInApplications, !defaults.bool(forKey: DefaultsKey.offeredOpenAtLogin) else { return }
        defaults.set(true, forKey: DefaultsKey.offeredOpenAtLogin)
        if confirm(
            title: "Open ClamAV Studio when you log in?",
            button: "Open at Login",
            message: "\(reason) It can open by itself and wait in the menu bar, without showing its window."
        ) {
            setOpensAtLogin(true)
        }
    }

    // MARK: - Continuing a Full Scan

    /// Saves once a minute, so a crash or power cut loses little.
    func startSavingResumePoint() {
        resumePointSaveTask?.cancel()
        guard activeResumePoint != nil else { return }
        resumePointSaveTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 60_000_000_000)
                guard !Task.isCancelled, let self, let point = self.activeResumePoint,
                      let url = try? self.storage.fullScanResumeURL() else { return }
                await Task.detached(priority: .utility) { try? point.save(to: url) }.value
            }
        }
    }

    func saveResumePoint() {
        guard let point = activeResumePoint, point.count > 0, let url = try? storage.fullScanResumeURL() else { return }
        try? point.save(to: url)
    }

    func finishResumePoint(for report: ScanReport) {
        resumePointSaveTask?.cancel()
        resumePointSaveTask = nil
        guard let point = activeResumePoint else { return }
        if point.count > 0, report.wasCancelled == true || !report.completedSuccessfully {
            saveResumePoint()
            resumableFullScan = point
        } else if let url = try? storage.fullScanResumeURL() {
            try? fileManager.removeItem(at: url)
            resumableFullScan = nil
        }
        activeResumePoint = nil
    }

    // MARK: - Startup items

    /// Off the main thread: checking signatures takes a moment.
    func loadStartupItems() async -> [StartupItem] {
        await Task.detached(priority: .userInitiated) {
            var disabled = Set<String>()
            for domain in ["gui/\(getuid())", "system"] {
                let result = try? await ProcessCommandRunner().run(
                    executable: URL(fileURLWithPath: "/bin/launchctl"),
                    arguments: ["print-disabled", domain]
                )
                disabled.formUnion(StartupItems.disabledLabels(in: result?.transcript ?? ""))
            }
            return StartupItems.load(disabledLabels: disabled)
        }.value
    }
}
