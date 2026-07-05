import ClamAVCore
import SwiftUI

struct FindingsList: View {
    var findings: [ThreatFinding]
    var quarantinedPaths: Set<String> = []
    var quarantineAction: ((ThreatFinding) -> Void)?

    var body: some View {
        if findings.isEmpty {
            EmptyStateView(
                systemImage: "checkmark.shield",
                title: "No Findings",
                detail: "The latest result set is clean."
            )
            .frame(maxWidth: .infinity, minHeight: 112)
        } else {
            VStack(alignment: .leading, spacing: 10) {
                ForEach(findings) { finding in
                    FindingRow(
                        finding: finding,
                        isQuarantined: quarantinedPaths.contains(finding.filePath),
                        quarantineAction: quarantineAction
                    )
                    if finding.id != findings.last?.id {
                        Divider()
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }
}

private struct FindingRow: View {
    var finding: ThreatFinding
    var isQuarantined: Bool
    var quarantineAction: ((ThreatFinding) -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: isQuarantined ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(isQuarantined ? .green : .orange)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 5) {
                Text(finding.signature)
                    .font(.headline)
                    .lineLimit(1)
                Text(finding.filePath)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                if isQuarantined {
                    Label("Moved to quarantine", systemImage: "shippingbox.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }

            Spacer(minLength: 0)

            if isQuarantined {
                Label("Quarantined", systemImage: "checkmark.circle.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.green)
                    .controlSize(.small)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(.green.opacity(0.14), in: Capsule())
            } else if let quarantineAction {
                Button {
                    quarantineAction(finding)
                } label: {
                    Label("Quarantine", systemImage: "shippingbox")
                }
                .controlSize(.small)
                .help("Move this detected file into ClamAV Studio quarantine.")
            }
        }
    }
}
