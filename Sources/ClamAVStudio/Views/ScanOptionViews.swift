import ClamAVCore
import SwiftUI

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
                    Text(title)
                        .font(.subheadline.weight(.medium))
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)

                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .textSelection(.enabled)

                    if let limits = model.daemonReadiness.scanLimits {
                        Text("Limits: \(limits.summary)")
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
                        Text("Start clamd yourself")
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
                        Text("Use Fast Engine Instead")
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
                    .accessibilityLabel("Choose clamd.conf")
                    .disabled(model.workState.isBusy)

                    Button {
                        model.refreshInstallation()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .buttonStyle(.borderless)
                    .help("Check the daemon again")
                    .accessibilityLabel("Check the daemon again")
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
        model.daemonReadiness.canScan ? "The daemon is ready" : model.daemonReadiness.statusMessage
    }

    private var detail: String {
        if let configurationPath = model.daemonReadiness.configurationPath {
            return configurationPath.path
        }

        if let sampleConfigurationPath = model.daemonReadiness.sampleConfigurationPath {
            return "Sample: \(sampleConfigurationPath.path)"
        }

        return "Use the Fast Engine until clamd is set up and running."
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
                    ? "\(counted(model.yaraRuleFileCount, "rule file")) ready"
                    : "Choose YARA rules you trust")
                    .font(.subheadline.weight(.medium))
                Text(model.yaraRulesPath.isEmpty
                    ? "Choose a .yar or .yara file, or a folder of them."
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
                Text("Choose Rules…")
            }
            .controlSize(.small)
            .disabled(model.workState.isBusy)
        }
        .padding(10)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }
}
