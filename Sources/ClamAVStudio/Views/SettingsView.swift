import ClamAVCore
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var showManualPaths = false

    var body: some View {
        Form {
            Section {
                FieldLabel(
                    "Default mode",
                    helpTitle: "Default Scan Mode",
                    helpMessage: "This is the scanner used by toolbar, menu bar, schedules, and real-time watch unless a schedule already saved a different mode."
                )

                Picker("", selection: $model.selectedBackend) {
                    ForEach(model.visibleBackends) { backend in
                        Text(backend.displayName).tag(backend)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: model.selectedBackend) { _ in
                    model.saveSettings()
                }

                SettingSummaryRow(
                    systemImage: "checkmark.shield",
                    title: model.selectedBackend.displayName,
                    detail: model.selectedBackend.plainLanguageDetail
                )

                FieldLabel(
                    "Default profile",
                    helpTitle: "Default Profile",
                    helpMessage: "Balanced is the normal choice. Deep, Archives, and Multiscan are useful when you want more thorough checks or daemon-specific behavior."
                )

                Picker("", selection: $model.selectedProfile) {
                    ForEach(ScanProfile.allCases) { profile in
                        Text(profile.displayName).tag(profile)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: model.selectedProfile) { _ in
                    model.saveSettings()
                }

                SettingSummaryRow(
                    systemImage: "gauge.medium",
                    title: model.selectedProfile.displayName,
                    detail: "\(model.selectedProfile.plainLanguageSummary) \(model.selectedProfile.userCaution)"
                )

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
            } header: {
                FieldLabel(
                    "Scan Defaults",
                    helpTitle: "Scan Defaults",
                    helpMessage: "These are the everyday choices used when you press Scan. Balanced ClamAV with folder scanning on is the safest default for most people."
                )
            }

            Section {
                Toggle(isOn: Binding(
                    get: { model.advancedOptionsEnabled },
                    set: { model.setAdvancedOptionsEnabled($0) }
                )) {
                    HStack(spacing: 6) {
                        Label("Show YARA scanning", systemImage: "slider.horizontal.3")
                        HelpButton(
                            title: "YARA",
                            message: "YARA is for custom malware research rules. Most users should leave this off unless they have rules from a trusted source."
                        )
                    }
                }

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
                        placeholder: "Optional YARA rules folder",
                        detail: "A folder of trusted .yar or .yara rule files.",
                        text: $model.yaraRulesPath,
                        chooseAction: model.chooseYaraRulesDirectory
                    )
                }
            } header: {
                FieldLabel(
                    "Specialist Options",
                    helpTitle: "Specialist Options",
                    helpMessage: "These are hidden by default because they are for researchers or unusual workflows. Normal ClamAV scanning does not need them."
                )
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
        .padding(24)
        .navigationTitle("Settings")
    }
}

private struct PathSettingRow: View {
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
