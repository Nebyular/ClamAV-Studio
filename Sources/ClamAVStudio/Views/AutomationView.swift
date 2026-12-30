import ClamAVCore
import SwiftUI

struct AutomationView: View {
    @EnvironmentObject private var model: AppModel
    @State private var editingSchedule: ScanSchedule?
    @State private var isAddingSchedule = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox {
                    VStack(alignment: .leading, spacing: 14) {
                        AutomationToggleRow(
                            title: "Check new downloads",
                            detail: "Files downloaded by browsers, Mail, AirDrop and Messages are scanned as soon as they finish. Only threats are reported.",
                            systemImage: "arrow.down.circle",
                            status: model.downloadsGuardStatus,
                            isOn: Binding(get: { model.downloadsGuardEnabled }, set: { model.setDownloadsGuard($0) })
                        )
                        Divider()
                        AutomationToggleRow(
                            title: "Watch the selected target",
                            detail: model.watchedURL?.path ?? model.scanTarget?.path ?? "Choose a scan target on the Scan page first.",
                            systemImage: "eye",
                            status: model.folderWatchStatus,
                            isOn: Binding(get: { model.folderWatchEnabled }, set: { model.setFolderWatch($0) })
                        )
                        Divider()
                        AutomationToggleRow(
                            title: "Offer to scan connected drives",
                            detail: "When a USB drive or disk image is connected, a notification offers to scan it. Drives are never scanned automatically.",
                            systemImage: "externaldrive.badge.plus",
                            status: nil,
                            isOn: Binding(
                                get: { model.externalDrivePromptEnabled },
                                set: { model.externalDrivePromptEnabled = $0; model.saveSettings() }
                            )
                        )
                        Divider()
                        AutomationToggleRow(
                            title: "Pause background scans on low battery",
                            detail: "Scheduled scans, Folder Watch and download checks wait while in Low Power Mode, below 20% battery or when the Mac is hot.",
                            systemImage: "battery.25",
                            status: nil,
                            isOn: Binding(
                                get: { model.pauseBackgroundScansOnBattery },
                                set: { model.pauseBackgroundScansOnBattery = $0; model.saveSettings() }
                            )
                        )
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "While ClamAV Studio Is Open",
                        helpTitle: "Watching",
                        helpMessage: "These checks run while the app is open (it can stay in the menu bar). Only changed files are scanned, using the fast engine, so they cost very little."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            Text(model.schedules.isEmpty ? "No schedules yet." : "\(model.schedules.count) schedule(s)")
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button {
                                isAddingSchedule = true
                            } label: {
                                Label("New Schedule…", systemImage: "plus")
                            }
                        }

                        if model.schedules.isEmpty {
                            EmptyStateView(
                                systemImage: "calendar.badge.clock",
                                title: "No Schedules",
                                detail: "A daily Quick Scan is a good start."
                            )
                            .frame(maxWidth: .infinity, minHeight: 150)
                        } else {
                            ForEach(model.schedules) { schedule in
                                ScheduleRow(
                                    schedule: schedule,
                                    launchAgentStatus: model.launchAgentStatus(for: schedule),
                                    editAction: { editingSchedule = schedule }
                                )
                                if schedule.id != model.schedules.last?.id {
                                    Divider()
                                }
                            }
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Schedules",
                        helpTitle: "Schedules",
                        helpMessage: "Schedules run while ClamAV Studio is open. Choose Run in Background so macOS runs them even when the app is closed, including a missed run after the Mac wakes."
                    )
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Automation")
        .sheet(isPresented: $isAddingSchedule) {
            ScheduleEditor(schedule: nil) { isAddingSchedule = false }
                .environmentObject(model)
        }
        .sheet(item: $editingSchedule) { schedule in
            ScheduleEditor(schedule: schedule) { editingSchedule = nil }
                .environmentObject(model)
        }
    }
}

private struct AutomationToggleRow: View {
    var title: String
    var detail: String
    var systemImage: String
    var status: String?
    @Binding var isOn: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: systemImage)
                .foregroundStyle(isOn ? Color.accentColor : Color.secondary)
                .frame(width: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.headline)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .lineLimit(3)
                if let status, isOn {
                    Text(status)
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }
            Spacer()
            Toggle(title, isOn: $isOn)
                .labelsHidden()
                .toggleStyle(.switch)
        }
    }
}

private struct ScheduleRow: View {
    @EnvironmentObject private var model: AppModel
    var schedule: ScanSchedule
    var launchAgentStatus: LaunchAgentStatus?
    var editAction: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: schedule.effectivePreset.systemImage)
                .foregroundStyle(schedule.isEnabled ? Color.accentColor : Color.secondary)
                .frame(width: 24)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 4) {
                Text(schedule.title)
                    .font(.headline)
                Text(schedule.cadenceDescription)
                    .font(.subheadline)
                if schedule.effectivePreset == .custom {
                    Text(schedule.targetPath)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Text(statusLine)
                    .font(.caption)
                    .foregroundStyle(launchAgentStatus?.isLoaded == true ? .green : .secondary)
            }

            Spacer(minLength: 12)

            Button {
                model.runScheduleNow(schedule)
            } label: {
                Label("Run Now", systemImage: "play.fill")
            }
            .controlSize(.small)
            .disabled(model.workState.isBusy)

            Menu {
                Button("Edit…", action: editAction)
                Button(schedule.isEnabled ? "Pause" : "Resume") { model.toggleSchedule(schedule) }
                Divider()
                if launchAgentStatus?.isInstalled == true {
                    Button("Run Only While App Is Open") { model.uninstallLaunchAgent(for: schedule) }
                } else {
                    Button("Run in Background…") { model.installLaunchAgent(for: schedule) }
                }
                Divider()
                Button("Delete…", role: .destructive) { model.deleteSchedule(schedule) }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .accessibilityLabel("More actions for \(schedule.title)")
        }
        .padding(.vertical, 6)
    }

    private var statusLine: String {
        let next = schedule.isEnabled
            ? "Next: \(schedule.nextRunAt.formatted(date: .abbreviated, time: .shortened))"
            : "Paused"
        let mode: String
        if let launchAgentStatus, launchAgentStatus.isInstalled {
            mode = launchAgentStatus.isLoaded ? "runs in the background" : "background agent paused"
        } else {
            mode = "runs while the app is open"
        }
        return "\(next) · \(mode)"
    }
}

/// Create or edit a schedule: what to scan and when.
private struct ScheduleEditor: View {
    @EnvironmentObject private var model: AppModel
    var schedule: ScanSchedule?
    var dismiss: () -> Void

    @State private var preset: ScanPreset = .quick
    @State private var kind: ScheduleKind = .daily
    @State private var intervalHours = 6
    @State private var time = Calendar.current.date(from: DateComponents(hour: 2, minute: 0)) ?? Date()
    @State private var weekday = 2

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(schedule == nil ? "New Schedule" : "Edit Schedule")
                .font(.title2.weight(.semibold))

            Form {
                Picker("Scan", selection: $preset) {
                    Text("Quick Scan").tag(ScanPreset.quick)
                    Text("Full Scan").tag(ScanPreset.full)
                    Text(model.scanTarget.map { "Target: \($0.lastPathComponent)" } ?? "Selected target").tag(ScanPreset.custom)
                }
                .disabled(schedule != nil)

                Picker("Repeat", selection: $kind) {
                    ForEach(ScheduleKind.allCases) { kind in
                        Text(kind.displayName).tag(kind)
                    }
                }
                .pickerStyle(.segmented)

                switch kind {
                case .interval:
                    Picker("Every", selection: $intervalHours) {
                        ForEach([1, 2, 3, 4, 6, 8, 12, 24, 48], id: \.self) { hours in
                            Text(ScanSchedule.intervalText(minutes: hours * 60)).tag(hours)
                        }
                    }
                case .daily:
                    DatePicker("At", selection: $time, displayedComponents: .hourAndMinute)
                case .weekly:
                    Picker("On", selection: $weekday) {
                        ForEach(1...7, id: \.self) { day in
                            Text(Calendar.current.weekdaySymbols[day - 1]).tag(day)
                        }
                    }
                    DatePicker("At", selection: $time, displayedComponents: .hourAndMinute)
                }
            }
            .formStyle(.grouped)

            if preset == .custom, model.scanTarget == nil, schedule == nil {
                Text("Choose a target on the Scan page first.")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: dismiss)
                    .keyboardShortcut(.cancelAction)
                Button(schedule == nil ? "Add Schedule" : "Save") {
                    save()
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(preset == .custom && model.scanTarget == nil && schedule == nil)
            }
        }
        .padding(20)
        .frame(width: 440)
        .onAppear(perform: load)
    }

    private func load() {
        guard let schedule else { return }
        preset = schedule.effectivePreset
        kind = schedule.effectiveKind
        intervalHours = max(schedule.intervalMinutes / 60, 1)
        weekday = schedule.weekday ?? 2
        time = Calendar.current.date(from: DateComponents(hour: schedule.hour ?? 2, minute: schedule.minute ?? 0)) ?? time
    }

    private func save() {
        let components = Calendar.current.dateComponents([.hour, .minute], from: time)
        let hour = components.hour ?? 2
        let minute = components.minute ?? 0
        if var updated = schedule {
            updated.kind = kind
            updated.intervalMinutes = intervalHours * 60
            updated.hour = hour
            updated.minute = minute
            updated.weekday = weekday
            model.updateSchedule(updated)
        } else {
            model.addSchedule(
                preset: preset,
                target: preset == .custom ? model.scanTarget : nil,
                kind: kind,
                intervalMinutes: intervalHours * 60,
                hour: hour,
                minute: minute,
                weekday: weekday
            )
        }
    }
}
