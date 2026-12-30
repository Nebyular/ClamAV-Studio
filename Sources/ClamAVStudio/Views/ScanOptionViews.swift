import ClamAVCore
import SwiftUI

struct ScanProfileDetail: View {
    var profile: ScanProfile
    var backend: ScanBackend

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(.secondary)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 4) {
                Text(profile.plainLanguageSummary(for: backend))
                    .font(.subheadline.weight(.medium))
                    .fixedSize(horizontal: false, vertical: true)
                Text(profile.userCaution(for: backend))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 0)
        }
        .padding(10)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var icon: String {
        switch profile {
        case .balanced:
            return "gauge.medium"
        case .deep:
            return "magnifyingglass.circle"
        case .archives:
            return "archivebox"
        case .multiscan:
            return "square.stack.3d.up"
        }
    }
}

struct DaemonReadinessView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: icon)
                    .font(.title3)
                    .foregroundStyle(color)
                    .frame(width: 22)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(title)
                            .font(.subheadline.weight(.medium))
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                        HelpButton(
                            title: "ClamAV Daemon",
                            message: "Daemon mode keeps ClamAV running in the background. It can be quicker for repeat scans, but it needs a working clamd configuration first."
                        )
                    }

                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .textSelection(.enabled)

                    if let limits = model.daemonReadiness.scanLimits {
                        Text("Active daemon limits: \(limits.summary)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                Spacer(minLength: 12)

                if model.workState == .configuring {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            if !model.daemonReadiness.canScan {
                HStack(spacing: 8) {
                    if model.daemonSetupServiceManagers.isEmpty {
                        Text("Service: manual")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Picker("Service", selection: Binding(
                            get: { model.selectedDaemonServicePackageManager ?? model.daemonSetupServiceManagers.first?.kind },
                            set: { model.selectedDaemonServicePackageManager = $0 }
                        )) {
                            ForEach(model.daemonSetupServiceManagers) { manager in
                                Text(manager.kind.displayName).tag(Optional(manager.kind))
                            }
                        }
                        .pickerStyle(.menu)
                        .frame(width: 150)
                    }

                    Button {
                        model.setupDaemon()
                    } label: {
                        Label(model.daemonSetupButtonTitle, systemImage: "wrench.and.screwdriver")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!model.canRunDaemonSetup)

                    Button {
                        model.useClamAVMode()
                    } label: {
                        Label("Use ClamAV", systemImage: "checkmark.shield")
                    }
                    .controlSize(.small)

                    Spacer(minLength: 8)

                    Button {
                        model.chooseClamdConfiguration()
                    } label: {
                        Image(systemName: "doc.badge.gearshape")
                    }
                    .buttonStyle(.borderless)
                    .help("Choose clamd.conf")
                    .disabled(model.workState.isBusy)

                    Button {
                        model.refreshInstallation()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .buttonStyle(.borderless)
                    .help("Refresh daemon status")
                    .disabled(model.workState.isBusy)
                }

                if !setupDetail.isEmpty {
                    Text(setupDetail)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var title: String {
        model.daemonReadiness.canScan ? "Daemon ready" : model.daemonReadiness.statusMessage
    }

    private var detail: String {
        if let configurationPath = model.daemonReadiness.configurationPath {
            return configurationPath.path
        }

        if let sampleConfigurationPath = model.daemonReadiness.sampleConfigurationPath {
            return "Sample: \(sampleConfigurationPath.path)"
        }

        return "Use ClamAV mode until clamd is configured and running."
    }

    private var setupDetail: String {
        model.daemonSetupTranscript
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .suffix(2)
            .joined(separator: "\n")
    }

    private var icon: String {
        if model.daemonReadiness.canScan {
            return "checkmark.seal.fill"
        }

        switch model.daemonReadiness.configurationState {
        case .unavailable:
            return "xmark.octagon.fill"
        case .missing, .sampleOnly, .exampleTemplate:
            return "exclamationmark.triangle.fill"
        case .ready:
            return "server.rack"
        }
    }

    private var color: Color {
        if model.daemonReadiness.canScan {
            return .green
        }

        return model.daemonReadiness.configurationState == .unavailable ? .red : .orange
    }
}

struct YaraReadinessView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: model.yaraRulesAreConfigured ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(model.yaraRulesAreConfigured ? .green : .orange)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 4) {
                Text(model.yaraRulesAreConfigured
                    ? "\(model.yaraRuleFileCount) rule file(s) ready"
                    : "Choose trusted YARA rules")
                    .font(.subheadline.weight(.medium))
                Text(model.yaraRulesPath.isEmpty
                    ? "YARA scans cannot start until a .yar/.yara file or a folder containing rules is selected."
                    : model.yaraRulesPath)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }

            Spacer(minLength: 12)

            Button {
                model.chooseYaraRulesDirectory()
            } label: {
                Label("Choose Rules", systemImage: "doc.badge.plus")
            }
            .controlSize(.small)
            .disabled(model.workState.isBusy)
        }
        .padding(10)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }
}

struct BackendDetailView: View {
    var backend: ScanBackend

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(.secondary)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(backend.shortDescription)
                        .font(.subheadline.weight(.medium))
                    HelpButton(
                        title: backend.displayName,
                        message: backend.plainLanguageDetail
                    )
                    Text(backend.commandName)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.tertiary, in: Capsule())
                }

                Text(backend.description)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 0)
        }
        .padding(10)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var icon: String {
        backend.systemImage
    }
}
