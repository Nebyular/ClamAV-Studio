import ClamAVCore
import SwiftUI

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
