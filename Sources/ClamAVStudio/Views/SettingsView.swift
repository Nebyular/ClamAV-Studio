import AppKit
import ClamAVCore
import SwiftUI

// MARK: - General

struct GeneralSettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Form {
            Section {
                Picker("Interface", selection: Binding(
                    get: { model.interfaceMode },
                    set: { model.setInterfaceMode($0) }
                )) {
                    ForEach(InterfaceMode.allCases) { mode in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(mode.displayName)
                            Text(mode.summary)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .tag(mode)
                    }
                }
                .pickerStyle(.radioGroup)
            } footer: {
                SettingsFooter("You can also switch from the View menu (⌥⌘A). Your settings stay the same.")
            }

            Section {
                Toggle("Update malware definitions every day", isOn: Binding(
                    get: { model.automaticDefinitionUpdatesEnabled },
                    set: { model.setAutomaticDefinitionUpdates($0) }
                ))
            } footer: {
                SettingsFooter("Definitions tell ClamAV what malware looks like. They update while ClamAV Studio is open, and before scans that run in the background.")
            }

            Section {
                Toggle("Open at login", isOn: Binding(
                    get: { model.opensAtLogin },
                    set: { model.setOpensAtLogin($0) }
                ))
            } footer: {
                SettingsFooter("ClamAV Studio waits in the menu bar without opening its window. New downloads and watched folders are only checked while it's open.")
            }

            // Advanced has these on the Scanning tab.
            if model.interfaceMode == .simple {
                LargeFilesSettingsSection()
                UnwantedAppsSettingsSection()
                AllowedFilesSettingsSection()
            }

            Section("Full Disk Access") {
                SettingSummaryRow(
                    systemImage: model.fullDiskAccessState == .granted ? "checkmark.circle" : "lock.shield",
                    title: model.fullDiskAccessState.displayName,
                    detail: model.fullDiskAccessState.detail
                )
                if model.fullDiskAccessState != .granted {
                    HStack {
                        Button("Open System Settings") { model.openFullDiskAccessSettings() }
                        Button("Check Again") { model.checkFullDiskAccess() }
                    }
                }
            }

            Section("App updates") {
                SettingSummaryRow(
                    systemImage: "app.badge",
                    title: "ClamAV Studio \(model.currentAppVersion) (\(model.currentAppBuild))",
                    detail: model.appUpdateStatus
                )
                HStack {
                    Button("Check for Updates") { model.checkForAppUpdate() }
                        .disabled(!model.canCheckForAppUpdates)

                    if model.latestAppUpdate?.isNewerThanCurrent == true,
                       model.latestAppUpdate?.diskImage != nil {
                        Button("Download Update") { model.downloadLatestAppUpdate() }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.appUpdateDownloadInProgress)
                    }

                    Button("See All Releases") { model.openAppUpdateReleasePage() }
                        .disabled(model.appUpdateReleaseURLToOpen == nil)

                    if model.appUpdateCheckInProgress || model.appUpdateDownloadInProgress {
                        ProgressView().controlSize(.small)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onAppear { model.refreshOpensAtLogin() }
    }
}

// MARK: - Scanning

struct ScanningSettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Form {
            Section {
                Picker("Keep the Fast Engine loaded", selection: Binding(
                    get: { model.engineKeepAlive },
                    set: { model.setEngineKeepAlive($0) }
                )) {
                    ForEach(EngineKeepAlive.allCases) { option in
                        Text(option.displayName).tag(option)
                    }
                }
            } footer: {
                SettingsFooter("Scans start straight away while it's loaded. It uses about 1 GB of memory.")
            }

            Section {
                Toggle("Skip files that are only in iCloud or another cloud service", isOn: Binding(
                    get: { model.skipCloudOnlyFiles },
                    set: { model.skipCloudOnlyFiles = $0; model.saveSettings() }
                ))
                Toggle("Include Photos, Music and TV libraries in Full Scan", isOn: Binding(
                    get: { model.includeMediaLibraries },
                    set: { model.includeMediaLibraries = $0; model.saveSettings() }
                ))
            } footer: {
                SettingsFooter("If you don't skip cloud files, macOS has to download each one before it can be scanned.")
            }

            LargeFilesSettingsSection()

            UnwantedAppsSettingsSection()

            ExclusionsSettingsSection()

            AllowedFilesSettingsSection()
        }
        .formStyle(.grouped)
    }
}

// MARK: - Notifications

struct NotificationSettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Form {
            if model.notificationPermission == .notDetermined || model.notificationPermission == .denied {
                Section {
                    HStack {
                        SettingSummaryRow(
                            systemImage: "bell.slash",
                            title: "Notifications are off",
                            detail: model.notificationPermission == .denied
                                ? "Turn them on for ClamAV Studio in System Settings."
                                : "Turn them on to hear about threats when the window is closed."
                        )
                        Spacer()
                        if model.notificationPermission == .denied {
                            Button("Open System Settings") { model.openNotificationSettings() }
                        } else {
                            Button("Turn On") { model.enableNotifications() }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                }
            }

            Section("Tell me about") {
                notificationToggle("Threats and quarantine", event: .malware)
                notificationToggle("Scans that fail or miss files", event: .failure)
                notificationToggle("Finished scans", event: .scanCompleted)
                notificationToggle("Started scans", event: .scanStarted)
                notificationToggle("Definition updates", event: .definitionUpdate)
                notificationToggle("ClamAV engine updates", event: .engineUpdate)
                notificationToggle("ClamAV Studio updates", event: .appUpdate)
            }

            Section {
                HStack {
                    Button("Send a Test") { model.sendTestNotification() }
                    Text(model.notificationDeliveryStatus)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .onAppear { model.refreshNotificationSettings() }
    }

    private func notificationToggle(_ title: String, event: NotificationEvent) -> some View {
        Toggle(title, isOn: Binding(
            get: { model.notificationIsEnabled(event) },
            set: { model.setNotification(event, enabled: $0) }
        ))
    }
}

// MARK: - Engine

/// Updating ClamAV itself, and where its tools are.
struct EngineSettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Form {
            EngineUpdateSection()

            Section {
                DisclosureGroup("Tool locations") {
                    PathSettingRow(title: "clamscan", placeholder: "Found automatically", detail: "Scans files", text: $model.scannerPath, chooseAction: model.chooseScannerExecutable)
                    PathSettingRow(title: "clamd", placeholder: "Found automatically", detail: "Runs the Fast Engine", text: $model.daemonPath, chooseAction: model.chooseDaemonExecutable)
                    PathSettingRow(title: "freshclam", placeholder: "Found automatically", detail: "Updates definitions", text: $model.updaterPath, chooseAction: model.chooseUpdaterExecutable)
                    PathSettingRow(title: "Definitions", placeholder: "Found automatically", detail: "Definitions folder", text: $model.databasePath, chooseAction: model.chooseDatabaseDirectory)
                    PathSettingRow(title: "yara", placeholder: "Found automatically", detail: "Runs YARA rules", text: $model.yaraExecutablePath, chooseAction: model.chooseYaraExecutable)

                    HStack {
                        Button("Clear All") { model.resetClamAVPaths() }
                        Spacer()
                        Button("Apply") {
                            model.saveSettings()
                            model.refreshInstallation()
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .padding(.top, 4)
                }
            } footer: {
                SettingsFooter("ClamAV Studio finds these itself. Fill one in only if it picked the wrong one. Diagnostics shows what it's using.")
            }
        }
        .formStyle(.grouped)
    }
}

// MARK: - Pieces

private struct UnwantedAppsSettingsSection: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Section {
            Toggle("Also look for unwanted apps", isOn: Binding(
                get: { model.detectsUnwantedApps },
                set: { model.setDetectsUnwantedApps($0) }
            ))
        } footer: {
            SettingsFooter("Adware, coin miners and similar software that isn't quite malware. Harmless tools get reported more often with this on.")
        }
    }
}

/// Hidden until something has been always ignored.
private struct AllowedFilesSettingsSection: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        if !model.allowedFiles.isEmpty {
            Section {
                ForEach(model.allowedFiles) { file in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(URL(fileURLWithPath: file.path).lastPathComponent)
                            Text("\(file.signature) · added \(file.addedAt.formatted(date: .abbreviated, time: .omitted))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .help(file.path)
                        Spacer()
                        Button("Stop Ignoring") { model.stopAlwaysIgnoring(file) }
                            .controlSize(.small)
                    }
                }
            } header: {
                Text("Always ignored")
            } footer: {
                SettingsFooter("Scans leave these files alone wherever they are. If one changes, it's reported again.")
            }
        }
    }
}

struct SettingsFooter: View {
    var text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct PathSettingRow: View {
    @EnvironmentObject private var model: AppModel
    var title: String
    var placeholder: String
    var detail: String
    @Binding var text: String
    var chooseAction: () -> Void

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .foregroundStyle(.secondary)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .frame(width: 122, alignment: .leading)

            TextField(placeholder, text: $text)
                .textFieldStyle(.roundedBorder)
                .frame(minWidth: 240)
                // Typed paths are saved when editing ends, not on every keystroke.
                .onSubmit { model.saveSettings() }

            Button {
                chooseAction()
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .buttonStyle(.borderless)
            .help("Choose \(title)")
            .accessibilityLabel("Choose \(title)")
        }
    }
}

private struct SettingSummaryRow: View {
    var systemImage: String
    var title: String
    var detail: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: systemImage)
                .foregroundStyle(.secondary)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 2)
    }
}

/// Paths and name patterns that every scan skips.
private struct ExclusionsSettingsSection: View {
    @EnvironmentObject private var model: AppModel
    @State private var newPattern = ""

    var body: some View {
        Section {
            if model.userExclusions.isEmpty {
                Text("Nothing added yet. Scans always skip macOS system files, other drives and ClamAV Studio's own data.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            ForEach(model.userExclusions) { rule in
                HStack {
                    Image(systemName: rule.pattern.contains("/") ? "folder" : "textformat")
                        .foregroundStyle(.secondary)
                    Text(rule.pattern)
                        .font(.body.monospaced())
                        .textSelection(.enabled)
                    Spacer()
                    Button {
                        model.userExclusions.removeAll { $0 == rule }
                        model.saveSettings()
                    } label: {
                        Image(systemName: "minus.circle")
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Remove exclusion \(rule.pattern)")
                }
            }
            HStack {
                TextField("New exclusion", text: $newPattern, prompt: Text("*.vmdk or ~/Projects/build"))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(addPattern)
                Button("Add", action: addPattern)
                    .disabled(newPattern.trimmingCharacters(in: .whitespaces).isEmpty)
                Button("Choose Folder…") {
                    let panel = NSOpenPanel()
                    panel.canChooseDirectories = true
                    panel.canChooseFiles = true
                    panel.allowsMultipleSelection = true
                    panel.prompt = "Exclude"
                    guard panel.runModal() == .OK else { return }
                    for url in panel.urls where !model.userExclusions.contains(where: { $0.pattern == url.path }) {
                        model.userExclusions.append(ExclusionRule(url.path))
                    }
                    model.saveSettings()
                }
            }
        } header: {
            Text("Exclusions")
        } footer: {
            Text("Use a path such as ~/Projects/build, or a name such as *.vmdk to skip it everywhere. Exclusions apply to every scan, including scheduled ones.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func addPattern() {
        let pattern = newPattern.trimmingCharacters(in: .whitespaces)
        guard !pattern.isEmpty, !model.userExclusions.contains(where: { $0.pattern == pattern }) else { return }
        model.userExclusions.append(ExclusionRule(pattern))
        model.saveSettings()
        newPattern = ""
    }
}
