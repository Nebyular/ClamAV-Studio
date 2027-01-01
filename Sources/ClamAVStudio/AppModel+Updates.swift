import AppKit
import ClamAVCore
import Foundation

// Checking for, and installing, new versions of ClamAV Studio.
extension AppModel {
    private static let checkInterval: TimeInterval = 24 * 60 * 60
    private static let retryInterval: TimeInterval = 60 * 60

    var canCheckForAppUpdates: Bool {
        !appUpdateCheckInProgress && !appUpdateInstallInProgress
    }

    /// The new version, if there is one this Mac can install.
    var availableAppUpdate: AppUpdateInfo? {
        guard let update = latestAppUpdate, update.isNewerThanCurrent, update.diskImage != nil else { return nil }
        return update
    }

    private var appLatestReleaseAPIURL: URL? {
        bundleURL(forInfoKey: "CSLatestReleaseAPIURL")
    }

    /// Runs once each time the app opens.
    func checkForAppUpdatesOnLaunch() {
        guard !showsFirstRunAssistant, lastAppUpdateAttempt == nil else { return }
        lastAppUpdateAttempt = Date()
        // Let the first window appear before a question does.
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            checkForAppUpdate(isAutomatic: true)
        }
    }

    /// For when the app stays open. A failed check is tried again after an hour.
    func checkForAppUpdatesIfDue() {
        guard let lastAttempt = lastAppUpdateAttempt else { return }
        let interval = appUpdateCheckFailed ? Self.retryInterval : Self.checkInterval
        guard Date().timeIntervalSince(lastAttempt) >= interval else { return }
        checkForAppUpdate(isAutomatic: true)
    }

    func checkForAppUpdate(isAutomatic: Bool = false) {
        guard canCheckForAppUpdates else { return }
        guard let apiURL = appLatestReleaseAPIURL else {
            appUpdateStatus = "This build can't check for updates."
            if !isAutomatic {
                presentInformation(
                    title: "This build can't check for updates",
                    message: "It was made without an update address."
                )
            }
            return
        }

        appUpdateCheckInProgress = true
        appUpdateStatus = "Checking…"
        lastAppUpdateAttempt = Date()

        Task {
            do {
                let update = try await appUpdateService.fetchLatestRelease(
                    from: apiURL,
                    currentVersion: currentAppVersion
                )
                latestAppUpdate = update
                appUpdateCheckInProgress = false
                appUpdateCheckFailed = false
                appUpdateStatus = update.isNewerThanCurrent
                    ? "Version \(update.displayVersion) is available."
                    : "Up to date. Checked \(Date().formatted(date: .abbreviated, time: .shortened))."
                addActivity("Checked for app updates. \(appUpdateStatus)", level: .note)
                present(update, isAutomatic: isAutomatic)
            } catch {
                appUpdateCheckInProgress = false
                appUpdateCheckFailed = true
                appUpdateStatus = "Couldn't check for updates: \(error.localizedDescription)"
                addActivity(appUpdateStatus, level: .warning)
                if !isAutomatic {
                    presentInformation(title: "Couldn't check for updates", message: error.localizedDescription)
                }
            }
        }
    }

    private func present(_ update: AppUpdateInfo, isAutomatic: Bool) {
        guard update.isNewerThanCurrent else {
            if !isAutomatic {
                presentInformation(
                    title: "ClamAV Studio is up to date",
                    message: "You have version \(update.currentVersion), the latest one."
                )
            }
            return
        }
        if isAutomatic {
            guard defaults.string(forKey: DefaultsKey.skippedAppUpdateVersion) != update.latestVersion else { return }
            notify(
                event: .appUpdate,
                title: "ClamAV Studio \(update.displayVersion) is available",
                body: "Open ClamAV Studio to install it.",
                route: .settings
            )
        }
        askToInstall(update)
    }

    func askToInstall(_ update: AppUpdateInfo) {
        let canInstall = update.diskImage != nil
        let alert = NSAlert()
        alert.messageText = "ClamAV Studio \(update.displayVersion) is available"
        alert.informativeText = [
            canInstall
                ? "You have \(update.currentVersion). ClamAV Studio will close and reopen to finish updating."
                : "You have \(update.currentVersion). This version has no download for Apple silicon Macs, so it can't be installed from here.",
            update.plainReleaseNotes
        ].filter { !$0.isEmpty }.joined(separator: "\n\n")
        alert.addButton(withTitle: canInstall ? "Install and Reopen" : "Open Download Page")
        alert.addButton(withTitle: "Later")
        alert.addButton(withTitle: "Skip This Version")
        NSApp.activate(ignoringOtherApps: true)

        switch alert.runModal() {
        case .alertFirstButtonReturn:
            if canInstall {
                installAppUpdate()
            } else {
                NSWorkspace.shared.open(update.releaseURL)
            }
        case .alertThirdButtonReturn:
            defaults.set(update.latestVersion, forKey: DefaultsKey.skippedAppUpdateVersion)
            appUpdateStatus = "Skipping version \(update.displayVersion)."
        default:
            break
        }
    }

    /// Runs only after the user chooses to install.
    func installAppUpdate() {
        guard !appUpdateInstallInProgress, let update = availableAppUpdate, let asset = update.diskImage else { return }
        let installer = AppUpdateInstaller(
            installedApp: Bundle.main.bundleURL,
            bundleIdentifier: Bundle.main.bundleIdentifier ?? "",
            currentVersion: currentAppVersion
        )
        if let obstacle = installer.obstacle {
            presentInformation(title: "Couldn't install the update", message: obstacle)
            return
        }

        appUpdateInstallInProgress = true
        appUpdateStatus = "Downloading version \(update.displayVersion)…"
        AppWindows.shared.show(.update, model: self)

        Task {
            var staged: URL?
            do {
                let download = try await appUpdateService.download(asset)
                appUpdateStatus = "Checking the download…"
                let prepared: Result<URL, Error>
                do {
                    prepared = .success(try await installer.prepare(
                        diskImage: download,
                        releaseVersion: update.latestVersion
                    ))
                } catch {
                    prepared = .failure(error)
                }
                // Before installing, because the app quits straight after.
                try? fileManager.removeItem(at: download.deletingLastPathComponent())
                let app = try prepared.get()
                staged = app

                while workState.isBusy || quietScanCount > 0 {
                    appUpdateStatus = "Ready. It will install when the current work finishes."
                    try await Task.sleep(nanoseconds: 1_000_000_000)
                }
                appUpdateStatus = "Installing…"
                try installer.install(app)
                try installer.reopenAfterQuitting()
                NSApp.terminate(nil)
            } catch {
                if let staged { try? fileManager.removeItem(at: staged.deletingLastPathComponent()) }
                appUpdateInstallInProgress = false
                appUpdateStatus = "Couldn't install the update: \(error.localizedDescription)"
                addActivity(appUpdateStatus, level: .failure)
                AppWindows.shared.close(.update)
                presentInformation(title: "Couldn't install the update", message: error.localizedDescription)
            }
        }
    }
}
