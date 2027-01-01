import AppKit
import ClamAVCore
import ServiceManagement
import SwiftUI

/// What opens by itself on this Mac. It only shows things: turning them off
/// happens in System Settings or in the app they belong to.
struct StartupItemsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var items: [StartupItem]?

    private var programs: [URL] {
        let paths = (items ?? []).filter { $0.signer != .missing }.compactMap(\.programPath)
        return Set(paths.filter { $0.hasPrefix("/") }).sorted().map(URL.init(fileURLWithPath:))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .top, spacing: 12) {
                    Text("Apps add these so parts of them can run in the background. Malware does too, so look for anything you don't recognise. Apps that open at login are listed in System Settings.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 12)
                    Button("Open Login Items Settings") { SMAppService.openSystemSettingsLoginItems() }
                        .fixedSize()
                }

                if let items {
                    if items.isEmpty {
                        EmptyStateView(
                            systemImage: "power",
                            title: "Nothing here",
                            detail: "No apps have added startup items."
                        )
                        .frame(maxWidth: .infinity, minHeight: 200)
                    }
                    ForEach(StartupItem.Location.allCases) { location in
                        let group = items.filter { $0.location == location }
                        if !group.isEmpty {
                            GroupBox {
                                VStack(alignment: .leading, spacing: 0) {
                                    ForEach(group) { item in
                                        StartupItemRow(item: item)
                                        if item.id != group.last?.id { Divider() }
                                    }
                                }
                                .padding(.vertical, 2)
                            } label: {
                                Text(location.title)
                            }
                        }
                    }
                    if !programs.isEmpty {
                        HStack {
                            Button("Scan These Programs") { model.scanItems(programs, source: "Startup items") }
                                .disabled(!model.canStartQuickScan)
                            Button("Refresh") { Task { await load() } }
                        }
                    }
                } else {
                    HStack(spacing: 10) {
                        ProgressView().controlSize(.small)
                        Text("Looking…")
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, minHeight: 200)
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Startup Items")
        .task { await load() }
    }

    private func load() async {
        items = await model.loadStartupItems()
    }
}

private struct StartupItemRow: View {
    @EnvironmentObject private var model: AppModel
    var item: StartupItem

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(item.signer == .unsigned || item.signer == .script ? Color.orange : Color.secondary)
                .frame(width: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(item.label)
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                Text(detail)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Text(item.signer == .script ? item.command : item.programPath ?? item.command)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 12)
            Button("Show in Finder") {
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.plistPath)])
            }
            .controlSize(.small)
        }
        .padding(.vertical, 8)
    }

    /// Anything can put a file there, so it stays marked as unsigned.
    private var isInHomebrewFolder: Bool {
        guard let path = item.programPath else { return false }
        return path.hasPrefix("/opt/homebrew/") || path.hasPrefix("/usr/local/opt/") || path.hasPrefix("/usr/local/Cellar/")
    }

    private var symbol: String {
        switch item.signer {
        case .apple, .developer: return "checkmark.seal"
        case .script: return "terminal"
        case .unsigned: return "questionmark.circle"
        case .missing: return "doc.badge.ellipsis"
        }
    }

    private var detail: String {
        let maker: String
        switch item.signer {
        case .apple: maker = "From Apple"
        case .developer(let name): maker = "From \(name)"
        case .script: maker = "Runs a script"
        case .unsigned where isInHomebrewFolder: maker = "Not signed, which is normal for Homebrew"
        case .unsigned: maker = "Not signed, so there's no telling who made it"
        case .missing: maker = "The program it opens is gone, so it does nothing"
        }
        if item.isTurnedOff { return "\(maker) · turned off" }
        return item.opensAtLogin
            ? "\(maker) · \(item.location == .system ? "starts with your Mac" : "starts when you log in")"
            : "\(maker) · runs when needed"
    }
}
