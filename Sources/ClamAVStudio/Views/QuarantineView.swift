import ClamAVCore
import SwiftUI

struct QuarantineView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .firstTextBaseline) {
                    if !model.quarantineItems.isEmpty {
                        Text("These files are locked away and can't run. Restore one only if you're sure it's safe.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    if model.interfaceMode == .advanced, model.quarantineItems.count > 1 {
                        Button(role: .destructive) {
                            model.deleteAllQuarantined()
                        } label: {
                            Text("Delete All…")
                        }
                    }
                }
                .padding(.bottom, 4)

                if model.quarantineItems.isEmpty {
                    EmptyStateView(
                        systemImage: "shippingbox",
                        title: "Quarantine is empty",
                        detail: "Files you quarantine are kept here, where they can't run."
                    )
                    .frame(maxWidth: .infinity, minHeight: 220)
                } else {
                    ForEach(model.quarantineItems) { item in
                        QuarantineRow(item: item, integrity: model.quarantineIntegrity(of: item))
                            .panelBackground(padding: 14)
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Quarantine")
        .onAppear { model.refreshQuarantineIntegrity() }
    }
}

private struct QuarantineRow: View {
    @EnvironmentObject private var model: AppModel
    var item: QuarantineItem
    var integrity: QuarantineIntegrity?

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "doc.badge.ellipsis")
                .font(.title3)
                .foregroundStyle(.red)
                .frame(width: 24)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 4) {
                Text(item.originalURL.lastPathComponent)
                    .font(.headline)
                    .lineLimit(1)
                Text("Found in \(item.originalURL.deletingLastPathComponent().lastPathComponent) · quarantined \(item.quarantinedAt.formatted(date: .abbreviated, time: .shortened))")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                HStack(spacing: 6) {
                    Text("\(ThreatExplanation(signature: item.signature).title) · \(item.signature)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    ThreatInfoButton(signature: item.signature, lookUp: item.sha256.map { hash in
                        { model.lookUpOnVirusTotal(sha256: hash) }
                    })
                }

                if model.interfaceMode == .advanced {
                    Text(item.originalPath)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                    HStack(spacing: 8) {
                        integrityLabel
                        if let size = item.fileSize {
                            Text(ByteCountFormatter.string(fromByteCount: size, countStyle: .file))
                        }
                        if let sha = item.sha256 {
                            Text("SHA-256 \(sha.prefix(12))…")
                                .font(.caption.monospaced())
                            Button {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(sha, forType: .string)
                            } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                            .help("Copy the full checksum")
                            .accessibilityLabel("Copy checksum")
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                } else {
                    integrityLabel
                        .font(.caption)
                }
            }

            Spacer(minLength: 12)

            VStack(alignment: .trailing, spacing: 6) {
                Button {
                    model.restoreToOriginalLocation(item)
                } label: {
                    Text("Restore…")
                }
                .disabled(integrity == .changed || integrity == .missing)
                .help("Put the file back where it was")

                if model.interfaceMode == .advanced {
                    Button {
                        model.restore(item)
                    } label: {
                        Text("Restore To…")
                    }
                    .disabled(integrity == .changed || integrity == .missing)
                }

                Button(role: .destructive) {
                    model.deletePermanently(item)
                } label: {
                    Text("Delete…")
                }
            }
            .controlSize(.small)
            .fixedSize()
        }
    }

    @ViewBuilder
    private var integrityLabel: some View {
        switch integrity {
        case .none:
            Label("Checking…", systemImage: "hourglass")
                .foregroundStyle(.secondary)
        case .verified:
            Label("Unchanged", systemImage: "checkmark.seal")
                .foregroundStyle(.green)
        case .legacyUnverified:
            Label("Can't tell if it changed", systemImage: "questionmark.circle")
                .foregroundStyle(.secondary)
        case .changed:
            Label("Changed since it was quarantined", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
        case .missing:
            Label("File missing", systemImage: "xmark.octagon")
                .foregroundStyle(.red)
        }
    }
}
