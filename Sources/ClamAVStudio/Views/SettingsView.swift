import ClamAVCore
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var showManualPaths = false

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
            } header: {
                Text("Interface")
            } footer: {
                Text("Switch any time from View › Show Advanced Interface (⌥⌘A). Your settings are kept either way.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            ScanningSettingsSection()

            if model.interfaceMode == .advanced {
                ExclusionsSettingsSection()
            }

            if model.interfaceMode == .advanced {
            Section {
                FieldLabel(
                    "Default mode",
                    helpTitle: "Default Scan Mode",
                    helpMessage: "This is the scanner used by toolbar, menu bar, schedules, and Folder Watch unless a schedule already saved a different mode."
                )

                Picker("", selection: $model.selectedBackend) {
                    ForEach(model.visibleBackends) { backend in
                        Text(backend.displayName).tag(backend)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: model.selectedBackend) { _ in
                    model.selectedBackendDidChange()
                }

                SettingSummaryRow(
                    systemImage: "checkmark.shield",
                    title: model.selectedBackend.displayName,
                    detail: model.selectedBackend.plainLanguageDetail
                )

                if model.selectedBackend != .yara {
                    FieldLabel(
                        model.selectedBackend == .clamdscan ? "Default daemon strategy" : "Default profile",
                        helpTitle: model.selectedBackend == .clamdscan ? "Daemon Strategy" : "Default Profile",
                        helpMessage: model.selectedBackend == .clamdscan
                            ? "Daemon scanning uses limits from clamd.conf. Standard and Multiscan only choose how work is sent to the daemon."
                            : "Balanced is the normal choice. Deep and Archives increase ClamAV's per-scan limits and can take longer."
                    )

                    Picker("", selection: $model.selectedProfile) {
                        ForEach(model.availableProfiles) { profile in
                            Text(profile.displayName(for: model.selectedBackend)).tag(profile)
                        }
                    }
                    .pickerStyle(.segmented)
                    .onChange(of: model.selectedProfile) { _ in
                        model.saveSettings()
                    }

                    SettingSummaryRow(
                        systemImage: "gauge.medium",
                        title: model.selectedProfile.displayName(for: model.selectedBackend),
                        detail: "\(model.selectedProfile.plainLanguageSummary(for: model.selectedBackend)) \(model.selectedProfile.userCaution(for: model.selectedBackend))"
                    )
                }

                if model.selectedBackend != .clamdscan {
                    Toggle(isOn: $model.recursiveScan) {
                        HStack(spacing: 6) {
                            Label("Scan folders inside folders", systemImage: "point.3.connected.trianglepath.dotted")
                            HelpButton(
                                title: "Folder Depth",
                                message: "Leave this on for normal scans. Turning it off checks only files directly inside the selected folder."
                            )
                        }
                    }
                    .onChange(of: model.recursiveScan) { _ in
                        model.saveSettings()
                    }
                }
            } header: {
                FieldLabel(
                    "Advanced Scan Defaults",
                    helpTitle: "Scan Defaults",
                    helpMessage: "These are the everyday choices used when you press Scan. Balanced ClamAV with folder scanning on is the safest default for most people."
                )
            }

            }

            if model.interfaceMode == .advanced {
            Section {
                if model.advancedOptionsEnabled {
                    PathSettingRow(
                        title: "YARA app",
                        placeholder: "Auto-detect yara",
                        detail: "The command-line YARA tool.",
                        text: $model.yaraExecutablePath,
                        chooseAction: model.chooseYaraExecutable
                    )

                    PathSettingRow(
                        title: "YARA rules",
                        placeholder: "Choose a rule file or folder",
                        detail: "Trusted .yar/.yara files are validated before every scan.",
                        text: $model.yaraRulesPath,
                        chooseAction: model.chooseYaraRulesDirectory
                    )

                    SettingSummaryRow(
                        systemImage: model.yaraRulesAreConfigured ? "checkmark.seal" : "exclamationmark.triangle",
                        title: model.yaraRulesAreConfigured
                            ? "\(model.yaraRuleFileCount) YARA rule file(s) ready"
                            : "YARA rules need attention",
                        detail: "A rules error stops the scan and is never reported as malware."
                    )
                }
            } header: {
                FieldLabel(
                    "YARA",
                    helpTitle: "YARA",
                    helpMessage: "YARA is for custom malware research rules. Choose YARA as the engine on the Scan page to use them."
                )
            }
            }

            Section {
                DetectedPathRow(title: "Scanner", value: model.installation.scanner?.path, systemImage: "terminal")
                DetectedPathRow(title: "Daemon scanner", value: model.installation.daemonScanner?.path, systemImage: "server.rack")
                DetectedPathRow(title: "Updater", value: model.installation.updater?.path, systemImage: "arrow.triangle.2.circlepath")
                DetectedPathRow(title: "Definitions", value: model.installation.signatureDatabase?.path, systemImage: "externaldrive")

                HStack {
                    Button {
                        model.refreshInstallation()
                    } label: {
                        Label("Refresh Detection", systemImage: "arrow.clockwise")
                    }
                    .disabled(model.workState.isBusy)

                    Spacer()
                }
            } header: {
                FieldLabel(
                    "Automatic Detection",
                    helpTitle: "Automatic Detection",
                    helpMessage: "ClamAV Studio looks for common Homebrew, MacPorts, and system paths automatically. If these rows look right, leave Manual Overrides alone."
                )
            }

            Section {
                SettingSummaryRow(
                    systemImage: model.definitionFreshness == .stale ? "exclamationmark.triangle" : "externaldrive",
                    title: model.definitionReadiness.statusMessage,
                    detail: "Last updated \(model.definitionLastUpdatedText). \(model.definitionReadiness.signatureFiles.count) signature database file(s) detected."
                )

                Toggle(isOn: Binding(
                    get: { model.automaticDefinitionUpdatesEnabled },
                    set: { model.setAutomaticDefinitionUpdates($0) }
                )) {
                    Label("Check definitions automatically each day", systemImage: "clock.arrow.2.circlepath")
                }

                Button {
                    model.updateDefinitions()
                } label: {
                    Label("Update Now", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)
            } header: {
                FieldLabel(
                    "Malware Definitions",
                    helpTitle: "Malware Definitions",
                    helpMessage: "Definitions tell ClamAV what to recognise. ClamAV Studio checks them daily by default, shows their exact update time, and asks a running daemon to reload after an update."
                )
            }

            Section {
                SettingSummaryRow(
                    systemImage: "bell.badge",
                    title: model.notificationPermission.displayName,
                    detail: model.notificationDeliveryStatus
                )

                if model.notificationPermission == .notDetermined {
                    Button {
                        model.enableNotifications()
                    } label: {
                        Label("Enable Notifications", systemImage: "bell.badge")
                    }
                    .buttonStyle(.borderedProminent)
                } else if model.notificationPermission == .denied {
                    Button {
                        model.openNotificationSettings()
                    } label: {
                        Label("Open Notification Settings", systemImage: "gearshape")
                    }
                }

                notificationToggle("Malware and quarantine alerts", event: .malware)
                notificationToggle("Failures and incomplete scans", event: .failure)
                notificationToggle("Scan started", event: .scanStarted)
                notificationToggle("Scan completed", event: .scanCompleted)
                notificationToggle("Definition updates", event: .definitionUpdate)
                notificationToggle("Engine updates", event: .engineUpdate)
                notificationToggle("App updates", event: .appUpdate)

                Button {
                    model.sendTestNotification()
                } label: {
                    Label("Send Test Notification", systemImage: "paperplane")
                }
            } header: {
                FieldLabel(
                    "Notifications",
                    helpTitle: "Notifications",
                    helpMessage: "Permission is requested only when you choose Enable or send a test. Malware and failures remain enabled by default; scan-start alerts are optional to reduce noise."
                )
            }

            Section {
                SettingSummaryRow(
                    systemImage: model.fullDiskAccessState == .granted ? "checkmark.circle" : "lock.shield",
                    title: model.fullDiskAccessState.displayName,
                    detail: model.fullDiskAccessState.detail
                )

                HStack {
                    Button {
                        model.checkFullDiskAccess()
                    } label: {
                        Label("Check Again", systemImage: "arrow.clockwise")
                    }

                    if model.fullDiskAccessState != .granted {
                        Button {
                            model.openFullDiskAccessSettings()
                        } label: {
                            Label("Open Privacy Settings", systemImage: "gearshape")
                        }
                    }
                    Spacer()
                }
            } header: {
                FieldLabel(
                    "Protected Files",
                    helpTitle: "Protected Files",
                    helpMessage: "Normal selected files work without Full Disk Access. macOS requires this optional permission to scan protected Mail, Messages, backups, and some system data."
                )
            }

            Section {
                SettingSummaryRow(
                    systemImage: "app.badge",
                    title: "ClamAV Studio \(model.currentAppVersion) (\(model.currentAppBuild))",
                    detail: model.appUpdateStatus
                )

                SettingSummaryRow(
                    systemImage: "globe",
                    title: "Update source",
                    detail: model.appUpdateSourceDescription
                )

                HStack {
                    Button {
                        model.checkForAppUpdate()
                    } label: {
                        Label(
                            model.appUpdateCheckInProgress ? "Checking..." : "Check Now",
                            systemImage: "arrow.down.circle"
                        )
                    }
                    .disabled(!model.canCheckForAppUpdates)

                    Button {
                        model.openAppUpdateReleasePage()
                    } label: {
                        Label("Open Releases", systemImage: "arrow.up.forward.app")
                    }
                    .disabled(model.appUpdateReleaseURLToOpen == nil)

                    if model.appUpdateCheckInProgress {
                        ProgressView()
                            .controlSize(.small)
                    }

                    if model.latestAppUpdate?.isNewerThanCurrent == true,
                       model.latestAppUpdate?.diskImage != nil {
                        Button {
                            model.downloadLatestAppUpdate()
                        } label: {
                            Label("Download & Verify", systemImage: "arrow.down.circle")
                        }
                        .disabled(model.appUpdateDownloadInProgress)
                    }

                    if model.appUpdateDownloadInProgress {
                        ProgressView()
                            .controlSize(.small)
                    }

                    Spacer()
                }
            } header: {
                FieldLabel(
                    "App Updates",
                    helpTitle: "App Updates",
                    helpMessage: "This checks GitHub Releases and opens the download page when a newer DMG is available. It does not silently replace the app."
                )
            }

            Section {
                DisclosureGroup(isExpanded: $showManualPaths) {
                    SettingSummaryRow(
                        systemImage: "exclamationmark.triangle",
                        title: "Only change these when auto-detection is wrong.",
                        detail: "Blank fields mean ClamAV Studio will keep finding the best installed path automatically."
                    )

                    PathSettingRow(
                        title: "Scanner",
                        placeholder: "Auto-detect clamscan",
                        detail: "Normal ClamAV scanner.",
                        text: $model.scannerPath,
                        chooseAction: model.chooseScannerExecutable
                    )

                    PathSettingRow(
                        title: "Daemon scan",
                        placeholder: "Auto-detect clamdscan",
                        detail: "Client used for daemon scans.",
                        text: $model.daemonScannerPath,
                        chooseAction: model.chooseDaemonScannerExecutable
                    )

                    PathSettingRow(
                        title: "Daemon",
                        placeholder: "Auto-detect clamd",
                        detail: "Background ClamAV service.",
                        text: $model.daemonPath,
                        chooseAction: model.chooseDaemonExecutable
                    )

                    PathSettingRow(
                        title: "Updater",
                        placeholder: "Auto-detect freshclam",
                        detail: "Tool that updates definitions.",
                        text: $model.updaterPath,
                        chooseAction: model.chooseUpdaterExecutable
                    )

                    PathSettingRow(
                        title: "Definitions",
                        placeholder: "Auto-detect signatures",
                        detail: "Folder containing .cvd/.cld signature databases.",
                        text: $model.databasePath,
                        chooseAction: model.chooseDatabaseDirectory
                    )

                    PathSettingRow(
                        title: "Daemon config",
                        placeholder: "Optional clamd.conf",
                        detail: "Config file used by daemon mode.",
                        text: $model.clamdConfigPath,
                        chooseAction: model.chooseClamdConfiguration
                    )

                    HStack {
                        Button {
                            model.resetClamAVPaths()
                        } label: {
                            Label("Reset Overrides", systemImage: "arrow.uturn.backward")
                        }

                        Spacer()

                        Button {
                            model.saveSettings()
                            model.refreshInstallation()
                        } label: {
                            Label("Apply Overrides", systemImage: "checkmark")
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .padding(.top, 4)
                } label: {
                    FieldLabel(
                        "Executable and config paths",
                        helpTitle: "Manual Overrides",
                        helpMessage: "These fields are for unusual installs. Most Homebrew and MacPorts installs should work with every field blank."
                    )
                }
            } header: {
                FieldLabel(
                    "Manual Overrides",
                    helpTitle: "Manual Overrides",
                    helpMessage: "This is the troubleshooting area for custom installs. Leaving a field blank means the app keeps using automatic detection."
                )
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
    }

    @ViewBuilder
    private func notificationToggle(
        _ title: String,
        event: NotificationEvent
    ) -> some View {
        Toggle(title, isOn: Binding(
            get: { model.notificationIsEnabled(event) },
            set: { model.setNotification(event, enabled: $0) }
        ))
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
                .frame(minWidth: 280)
                // Typed paths are saved when editing ends, not on every keystroke.
                .onSubmit { model.saveSettings() }

            Button {
                chooseAction()
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .buttonStyle(.borderless)
            .help("Choose \(title.lowercased()) path")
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

private struct DetectedPathRow: View {
    var title: String
    var value: String?
    var systemImage: String

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: systemImage)
                .foregroundStyle(value == nil ? .orange : .secondary)
                .frame(width: 22)

            Text(title)
                .frame(width: 118, alignment: .leading)
                .foregroundStyle(.secondary)

            Text(value ?? "Not detected")
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)

            Spacer(minLength: 0)
        }
    }
}

/// Engine, cloud files and media libraries: settings both interfaces share.
private struct ScanningSettingsSection: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Section {
            Picker("Keep the scanning engine loaded", selection: Binding(
                get: { model.engineKeepAlive },
                set: { model.setEngineKeepAlive($0) }
            )) {
                ForEach(EngineKeepAlive.allCases) { option in
                    Text(option.displayName).tag(option)
                }
            }
            Toggle("Skip files that are only stored in iCloud or other cloud services", isOn: Binding(
                get: { model.skipCloudOnlyFiles },
                set: { model.skipCloudOnlyFiles = $0; model.saveSettings() }
            ))
            Toggle("Include Photos, Music and TV libraries in Full Scans", isOn: Binding(
                get: { model.includeMediaLibraries },
                set: { model.includeMediaLibraries = $0; model.saveSettings() }
            ))
        } header: {
            Text("Scanning")
        } footer: {
            Text("The engine keeps about 1 GB of signatures in memory so scans start instantly. Skipping cloud-only files avoids downloading them just to scan them.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

/// Paths and name patterns that every scan skips.
private struct ExclusionsSettingsSection: View {
    @EnvironmentObject private var model: AppModel
    @State private var newPattern = ""

    var body: some View {
        Section {
            if model.userExclusions.isEmpty {
                Text("No custom exclusions. macOS system files, other drives and ClamAV Studio's own data are always skipped.")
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
            Text("A pattern with a / matches a path (~ is your home folder); without one it matches a file or folder name anywhere. Exclusions apply to every scan, including background schedules.")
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
