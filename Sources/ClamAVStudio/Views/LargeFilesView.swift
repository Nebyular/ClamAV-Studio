import ClamAVCore
import SwiftUI

/// The size limit setting, with the explanation one click away.
struct LargeFilesSettingsSection: View {
    var body: some View {
        Section {
            ScanSizeLimitPicker()
            LargeFilesWarningToggle()
            LabeledContent("Why is there a limit?") {
                LargeFilesInfoButton(title: "Learn More")
            }
        } footer: {
            SettingsFooter("Bigger files are passed over and listed in the scan's details. A higher limit checks more, but scans can take much longer. You're always told if a file you pick, or a new download, is too large.")
        }
    }
}

struct ScanSizeLimitPicker: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Picker("Scan files up to", selection: Binding(
            get: { model.scanSizeLimit },
            set: { model.setScanSizeLimit($0) }
        )) {
            ForEach(ScanSizeLimit.allCases) { limit in
                Text(limit.displayName).tag(limit)
            }
        }
    }
}

struct LargeFilesWarningToggle: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Toggle("Warn me when a scan passes over large files", isOn: Binding(
            get: { model.warnsAboutLargeFiles },
            set: { model.setWarnsAboutLargeFiles($0) }
        ))
    }
}

struct LargeFilesInfoButton: View {
    var title: String
    /// Settings already shows the picker next to this button.
    var showsPicker = false
    @EnvironmentObject private var model: AppModel
    @State private var isPresented = false

    var body: some View {
        Button(title) { isPresented.toggle() }
            .controlSize(.small)
            .popover(isPresented: $isPresented, arrowEdge: .bottom) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("About large files")
                        .font(.headline)
                    Group {
                        Text("ClamAV reads through the whole of a file, so very large ones are slow. In our test, a 540 MB file took about 50 seconds.")
                        Text("Files over the limit are usually videos, games and disk images. Most malware is much smaller, so the standard limit suits most people.")
                        Text("If you don't trust a large file, raise the limit and scan that file on its own. ClamAV can't check files over 2 GB.")
                        if model.interfaceMode == .advanced {
                            Text("This applies to the Fast Engine and ClamAV. ClamAV Daemon uses the limits in clamd.conf, and the Archives profile always allows at least 1 GB.")
                        }
                    }
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                    if showsPicker {
                        Divider()
                        ScanSizeLimitPicker()
                        Text("A new limit applies from the next scan.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        LargeFilesWarningToggle()
                    }
                }
                .padding(16)
                .frame(width: 360, alignment: .leading)
            }
    }
}
