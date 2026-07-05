import SwiftUI

struct ActivityView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            GroupBox {
                if model.activity.isEmpty {
                    EmptyStateView(
                        systemImage: "list.bullet.rectangle",
                        title: "No Activity",
                        detail: "Operational events will appear here."
                    )
                    .frame(maxWidth: .infinity, minHeight: 220)
                } else {
                    VStack(spacing: 0) {
                        ForEach(model.activity) { entry in
                            ActivityRow(entry: entry)
                            if entry.id != model.activity.last?.id {
                                Divider()
                            }
                        }
                    }
                }
            } label: {
                FieldLabel(
                    "Activity",
                    helpTitle: "Activity",
                    helpMessage: "Activity is a local event log for installs, updates, scans, quarantines, and setup problems."
                )
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Activity")
    }
}

private struct ActivityRow: View {
    var entry: ActivityEntry

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: entry.level.systemImage)
                .foregroundStyle(color)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 3) {
                Text(entry.message)
                    .lineLimit(2)
                Text(entry.date.formatted(date: .abbreviated, time: .standard))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 0)
        }
        .padding(.vertical, 10)
    }

    private var color: Color {
        switch entry.level {
        case .note:
            return .secondary
        case .success:
            return .green
        case .warning:
            return .orange
        case .failure:
            return .red
        }
    }
}
