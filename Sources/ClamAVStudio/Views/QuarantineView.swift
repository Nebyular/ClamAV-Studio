import SwiftUI

struct QuarantineView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox {
                    if model.quarantineItems.isEmpty {
                        EmptyStateView(
                            systemImage: "shippingbox",
                            title: "No Quarantined Items",
                            detail: "Reviewed findings can be moved here."
                        )
                        .frame(maxWidth: .infinity, minHeight: 220)
                    } else {
                        VStack(spacing: 0) {
                            ForEach(model.quarantineItems) { item in
                                QuarantineRow(
                                    item: item,
                                    revealAction: { model.reveal(item) },
                                    restoreAction: { model.restore(item) },
                                    deleteAction: { model.deletePermanently(item) }
                                )
                                if item.id != model.quarantineItems.last?.id {
                                    Divider()
                                }
                            }
                        }
                    }
                } label: {
                    FieldLabel(
                        "Quarantine",
                        helpTitle: "Quarantine",
                        helpMessage: "Quarantine moves a detected file into ClamAV Studio storage so it cannot be opened from its original location. Restore puts it back; Delete removes the quarantined copy."
                    )
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Quarantine")
    }
}

private struct QuarantineRow: View {
    var item: QuarantineItem
    var revealAction: () -> Void
    var restoreAction: () -> Void
    var deleteAction: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "shippingbox.fill")
                .foregroundStyle(.orange)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 5) {
                Text(item.signature)
                    .font(.headline)
                    .lineLimit(1)
                Text(item.originalPath)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                Text(item.quarantinedAt.formatted(date: .abbreviated, time: .shortened))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 12)

            Button {
                revealAction()
            } label: {
                Label("Reveal", systemImage: "finder")
            }
            .controlSize(.small)

            Button {
                restoreAction()
            } label: {
                Label("Restore", systemImage: "arrow.uturn.backward")
            }
            .controlSize(.small)
            .help("Move the item back to its original location.")

            Button(role: .destructive) {
                deleteAction()
            } label: {
                Label("Delete", systemImage: "trash")
            }
            .controlSize(.small)
            .help("Permanently remove the quarantined copy.")
        }
        .padding(.vertical, 10)
    }
}
