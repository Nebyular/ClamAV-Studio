import ClamAVCore
import SwiftUI

/// Explains a detection in plain words, with an optional second opinion.
struct ThreatInfoButton: View {
    var signature: String
    /// Nil when there is no file left to look up.
    var lookUp: (() -> Void)?
    @State private var isPresented = false

    var body: some View {
        let explanation = ThreatExplanation(signature: signature)
        Button {
            isPresented.toggle()
        } label: {
            Image(systemName: "info.circle")
        }
        .buttonStyle(.borderless)
        .help("What is this?")
        .accessibilityLabel("About \(explanation.title)")
        .popover(isPresented: $isPresented, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 10) {
                Text(explanation.title)
                    .font(.headline)
                Group {
                    Text(explanation.detail)
                    if let note = explanation.platformNote {
                        Text(note)
                    }
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

                if let lookUp {
                    Divider()
                    Button("Look Up on VirusTotal") {
                        isPresented = false
                        lookUp()
                    }
                    Text("Shows what other antivirus apps say, in your browser. Only the file's fingerprint (its SHA-256) is sent, not the file or its name.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(16)
            .frame(width: 320, alignment: .leading)
        }
    }
}
