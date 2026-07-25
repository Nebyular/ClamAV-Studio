import SwiftUI

struct AutomationView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        Toggle(isOn: Binding(
                            get: { model.folderWatchEnabled },
                            set: { model.setFolderWatch($0) }
                        )) {
                            HStack(spacing: 6) {
                                Label("Watch selected target for changes", systemImage: "eye")
                                HelpButton(
                                    title: "Folder Watch",
                                    message: "This recursively watches the selected target while ClamAV Studio is open. It waits for writes to settle, queues changes during a scan, and then rescans."
                                )
                            }
                        }
                        .toggleStyle(.switch)

                        Text(model.watchedURL?.path ?? model.scanTarget?.path ?? "Choose a scan target first.")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                        Text(model.folderWatchStatus)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Folder Watch",
                        helpTitle: "Folder Watch",
                        helpMessage: "This is not always-on antivirus protection. It is a recursive app-level watcher that works only while ClamAV Studio is running."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 14) {
                        HStack {
                            Stepper(value: $model.newScheduleIntervalMinutes, in: 15...10080, step: 15) {
                                HStack(spacing: 6) {
                                    Text("Every \(model.newScheduleIntervalMinutes) minute(s)")
                                    HelpButton(
                                        title: "Schedule Interval",
                                        message: "This controls how often the selected target is scanned. Short intervals can make large folders feel busy."
                                    )
                                }
                            }

                            Spacer()

                            Button {
                                model.addScheduleFromCurrentTarget()
                            } label: {
                                Label("Add", systemImage: "plus")
                            }
                            .disabled(model.scanTarget == nil)
                        }

                        if model.schedules.isEmpty {
                            EmptyStateView(
                                systemImage: "calendar.badge.clock",
                                title: "No Schedules",
                                detail: "Add a schedule from the current scan target."
                            )
                            .frame(maxWidth: .infinity, minHeight: 170)
                        } else {
                            VStack(spacing: 0) {
                                ForEach(model.schedules) { schedule in
                                    ScheduleRow(
                                        schedule: schedule,
                                        launchAgentStatus: model.launchAgentStatus(for: schedule),
                                        toggleAction: { model.toggleSchedule(schedule) },
                                        runAction: { model.runScheduleNow(schedule) },
                                        installLaunchAgentAction: { model.installLaunchAgent(for: schedule) },
                                        uninstallLaunchAgentAction: { model.uninstallLaunchAgent(for: schedule) },
                                        deleteAction: { model.deleteSchedule(schedule) }
                                    )
                                    if schedule.id != model.schedules.last?.id {
                                        Divider()
                                    }
                                }
                            }
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Schedules",
                        helpTitle: "Schedules",
                        helpMessage: "In-app schedules run while ClamAV Studio is open. Installing a background agent lets macOS run the schedule without keeping the window open."
                    )
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Automation")
    }
}

private struct ScheduleRow: View {
    var schedule: ScanSchedule
    var launchAgentStatus: LaunchAgentStatus?
    var toggleAction: () -> Void
    var runAction: () -> Void
    var installLaunchAgentAction: () -> Void
    var uninstallLaunchAgentAction: () -> Void
    var deleteAction: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: schedule.isEnabled ? "calendar.badge.clock" : "calendar")
                .foregroundStyle(schedule.isEnabled ? Color.accentColor : Color.secondary)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 5) {
                Text(schedule.title)
                    .font(.headline)
                    .lineLimit(1)
                Text(schedule.targetPath)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                Text(schedule.isEnabled
                    ? "Next run \(schedule.nextRunAt.formatted(date: .abbreviated, time: .shortened)) - \(schedule.backend.displayName)"
                    : "Paused - \(schedule.backend.displayName)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(backgroundStatus)
                    .font(.caption)
                    .foregroundStyle(launchAgentStatus?.isLoaded == true ? .green : .secondary)
            }

            Spacer(minLength: 12)

            Button {
                toggleAction()
            } label: {
                Label(schedule.isEnabled ? "Disable" : "Enable", systemImage: schedule.isEnabled ? "pause" : "play")
            }
            .controlSize(.small)

            Button {
                runAction()
            } label: {
                Label("Run", systemImage: "play.fill")
            }
            .controlSize(.small)

            Button {
                if launchAgentStatus?.isInstalled == true {
                    uninstallLaunchAgentAction()
                } else {
                    installLaunchAgentAction()
                }
            } label: {
                Label(launchAgentStatus?.isInstalled == true ? "Uninstall Agent" : "Install Agent", systemImage: "paperplane")
            }
            .controlSize(.small)
            .help("A background agent lets macOS run this schedule even when ClamAV Studio is not open.")

            Button(role: .destructive) {
                deleteAction()
            } label: {
                Label("Delete", systemImage: "trash")
            }
            .controlSize(.small)
        }
        .padding(.vertical, 10)
    }

    private var backgroundStatus: String {
        guard let launchAgentStatus, launchAgentStatus.isInstalled else {
            return "Runs in-app only"
        }
        return launchAgentStatus.isLoaded
            ? "Background schedule loaded"
            : "Background schedule installed and paused"
    }
}
