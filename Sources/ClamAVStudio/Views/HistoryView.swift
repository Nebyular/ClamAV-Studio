import ClamAVCore
import SwiftUI

enum HistoryFilter: String, CaseIterable, Identifiable {
    case all
    case threats
    case problems
    case clean

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: return "All"
        case .threats: return "Threats"
        case .problems: return "Incomplete or Failed"
        case .clean: return "Clean"
        }
    }

    func includes(_ report: ScanReport) -> Bool {
        switch self {
        case .all: return true
        case .threats: return report.outcome == .threatsFound
        case .problems: return [.incomplete, .failed, .cancelled].contains(report.outcome)
        case .clean: return report.outcome == .noThreatsFound
        }
    }
}

struct HistoryView: View {
    @EnvironmentObject private var model: AppModel
    @State private var filter: HistoryFilter = .all
    @State private var expanded: Set<UUID> = []

    private var visibleReports: [ScanReport] {
        model.filteredReports.filter(filter.includes)
    }

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 12) {
                header

                if model.reports.isEmpty {
                    EmptyStateView(
                        systemImage: "clock.arrow.circlepath",
                        title: "No Scans Yet",
                        detail: "Each finished scan is listed here so you can review it later."
                    )
                    .frame(maxWidth: .infinity, minHeight: 220)
                } else if visibleReports.isEmpty {
                    EmptyStateView(
                        systemImage: "magnifyingglass",
                        title: "No Matching Scans",
                        detail: "Try a different search or filter."
                    )
                    .frame(maxWidth: .infinity, minHeight: 160)
                } else {
                    ForEach(visibleReports) { report in
                        HistoryRow(
                            report: report,
                            isExpanded: expandedBinding(for: report)
                        )
                        .panelBackground(padding: 14)
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .searchable(text: $model.historySearchText, placement: .toolbar, prompt: "Search scans, files or threats")
        .navigationTitle("History")
    }

    private var header: some View {
        HStack {
            Picker("Show", selection: $filter) {
                ForEach(HistoryFilter.allCases) { filter in
                    Text(filter.title).tag(filter)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: 420)
            .accessibilityLabel("Show scans")

            Spacer()

            Button(role: .destructive) {
                model.clearHistory()
            } label: {
                Label("Clear All", systemImage: "trash")
            }
            .disabled(!model.canClearHistory)
            .help("Remove every saved scan report. Quarantine is not affected.")
        }
    }

    private func expandedBinding(for report: ScanReport) -> Binding<Bool> {
        Binding(
            get: { expanded.contains(report.id) || (report.id == visibleReports.first?.id && report.outcome == .threatsFound) },
            set: { isOn in
                if isOn { expanded.insert(report.id) } else { expanded.remove(report.id) }
            }
        )
    }
}

private struct HistoryRow: View {
    @EnvironmentObject private var model: AppModel
    var report: ScanReport
    @Binding var isExpanded: Bool

    private var hasDetails: Bool {
        !report.findings.isEmpty || report.coverage != nil || report.outcome == .failed
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: report.outcome.systemImage)
                    .foregroundStyle(report.outcome.tint)
                    .font(.title3)
                    .frame(width: 24)
                    .accessibilityLabel(report.outcome.displayName)

                VStack(alignment: .leading, spacing: 3) {
                    Text(report.displayTitle)
                        .font(.headline)
                        .lineLimit(1)
                    Text(report.outcome == .failed ? report.failureReason : report.resultSummaryText)
                        .font(.subheadline)
                        .foregroundStyle(report.outcome == .failed ? Color.red : Color.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(metadata)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer(minLength: 12)

                if hasDetails {
                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) { isExpanded.toggle() }
                    } label: {
                        Label(isExpanded ? "Hide Details" : "Details", systemImage: isExpanded ? "chevron.up" : "chevron.down")
                    }
                    .controlSize(.small)
                }

                Menu {
                    Button("Export Report…") { model.exportReport(report) }
                    if !report.allTargets.isEmpty, report.preset == .custom || report.preset == nil {
                        Button("Scan Again") { model.scanItems(report.allTargets, source: "Manual") }
                            .disabled(!model.canStartQuickScan)
                    }
                    Divider()
                    Button("Delete Report…", role: .destructive) { model.deleteReport(report) }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .accessibilityLabel("More actions for this scan")
            }

            if isExpanded {
                VStack(alignment: .leading, spacing: 12) {
                    if model.interfaceMode == .advanced {
                        Text(report.allTargets.map(\.path).joined(separator: "\n"))
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                            .lineLimit(4)
                    }
                    if !report.malwareFindings.isEmpty {
                        FindingsList(
                            findings: report.malwareFindings,
                            outcome: report.outcome,
                            quarantinedPaths: model.quarantinedOriginalPaths,
                            quarantineAction: model.quarantine,
                            ignoreAction: model.ignoreFinding,
                            reviewAgainAction: model.reviewFindingAgain,
                            quarantineAllAction: model.quarantineAll
                        )
                    }
                    CoverageSummaryView(report: report, friendly: model.interfaceMode == .simple)
                }
                .padding(.leading, 36)
            }
        }
    }

    private var metadata: String {
        var parts: [String] = [report.endedAt.formatted(date: .abbreviated, time: .shortened)]
        if let source = report.source, !source.isEmpty {
            parts.append(source)
        }
        if model.interfaceMode == .advanced {
            parts.append(report.backend.displayName)
            if !ScanProfile.available(for: report.backend).isEmpty {
                parts.append(report.profile.displayName(for: report.backend))
            }
            if let elapsed = report.summary.elapsedSeconds {
                parts.append(Duration.seconds(elapsed).formatted(.units(allowed: [.hours, .minutes, .seconds], width: .abbreviated)))
            }
        }
        return parts.joined(separator: " · ")
    }
}
