import SwiftUI

/// The app's own event log, shown at the end of Diagnostics.
struct ActivityList: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        GroupBox {
            LazyVStack(spacing: 0) {
                ForEach(model.activity) { entry in
                    ActivityRow(entry: entry)
                    if entry.id != model.activity.last?.id {
                        Divider()
                    }
                }
            }
        } label: {
            Text("Recent activity")
        }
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
