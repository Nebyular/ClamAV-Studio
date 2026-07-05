import AppKit
import ClamAVCore
import Darwin
import Foundation
import UserNotifications

enum SidebarItem: String, CaseIterable, Identifiable {
    case setup
    case overview
    case scan
    case engine
    case history
    case quarantine
    case automation
    case diagnostics
    case activity
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .setup:
            return "Setup"
        case .overview:
            return "Overview"
        case .scan:
            return "Scan"
        case .engine:
            return "Engine"
        case .history:
            return "History"
        case .quarantine:
            return "Quarantine"
        case .automation:
            return "Automation"
        case .diagnostics:
            return "Diagnostics"
        case .activity:
            return "Activity"
        case .settings:
            return "Settings"
        }
    }

    var systemImage: String {
        switch self {
        case .setup:
            return "checklist"
        case .overview:
            return "shield.lefthalf.filled"
        case .scan:
            return "waveform.path.ecg.rectangle"
        case .engine:
            return "arrow.down.app"
        case .history:
            return "clock.arrow.circlepath"
        case .quarantine:
            return "shippingbox"
        case .automation:
            return "calendar.badge.clock"
        case .diagnostics:
            return "stethoscope"
        case .activity:
            return "list.bullet.rectangle"
        case .settings:
            return "gearshape"
        }
    }
}

enum WorkState: Equatable {
    case idle
    case detecting
    case configuring
    case installing
    case scanning
    case updating
    case failed(String)

    var isBusy: Bool {
        switch self {
        case .detecting, .configuring, .installing, .scanning, .updating:
            return true
        case .idle, .failed:
            return false
        }
    }

    var statusText: String {
        switch self {
        case .idle:
            return "Ready"
        case .detecting:
            return "Checking"
        case .configuring:
            return "Configuring"
        case .installing:
            return "Installing"
        case .scanning:
            return "Scanning"
        case .updating:
            return "Updating"
        case .failed:
            return "Needs attention"
        }
    }
}

enum SetupStepKind: String, CaseIterable, Identifiable {
    case scanner
    case updater
    case definitions
    case daemon
    case target

    var id: String { rawValue }
}

enum SetupStepState: Equatable {
    case complete
    case actionNeeded
    case blocked

    var systemImage: String {
        switch self {
        case .complete:
            return "checkmark.circle.fill"
        case .actionNeeded:
            return "exclamationmark.triangle.fill"
        case .blocked:
            return "xmark.octagon.fill"
        }
    }
}

struct SetupStep: Identifiable, Equatable {
    var id: SetupStepKind
    var title: String
    var detail: String
    var state: SetupStepState
    var actionTitle: String?
    var systemImage: String

    var isComplete: Bool {
        state == .complete
    }
}

struct SetupProgress: Equatable {
    var completed: Int
    var total: Int

    var fraction: Double {
        guard total > 0 else { return 0 }
        return Double(completed) / Double(total)
    }

    var label: String {
        "\(completed) of \(total)"
    }
}

private struct EnvironmentSnapshot {
    var installation: ClamAVInstallation
    var definitionReadiness: DefinitionReadiness
    var daemonReadiness: DaemonReadiness
    var packageManagers: [PackageManagerInstallation]
    var engineUpdatePlans: [EngineUpdatePlan]
}

struct AppUpdateInfo: Equatable {
    var latestVersion: String
    var currentVersion: String
    var releaseName: String
    var releaseURL: URL
    var publishedAt: String?
    var releaseNotes: String

    var isNewerThanCurrent: Bool {
        VersionComparator.compare(latestVersion, currentVersion) == .orderedDescending
    }
}

// GitHub's releases API uses snake_case keys; keeping this tiny DTO separate
// lets the rest of the app work with plain Swift names.
private struct GitHubReleaseResponse: Decodable {
    var tagName: String
    var name: String?
    var htmlURL: URL
    var body: String?
    var publishedAt: String?

    enum CodingKeys: String, CodingKey {
        case tagName = "tag_name"
        case name
        case htmlURL = "html_url"
        case body
        case publishedAt = "published_at"
    }
}

// Tags are expected to be normal semantic versions such as 0.1.0 or v0.1.1.
// Numeric comparison keeps v0.10.0 correctly newer than v0.2.0.
private enum VersionComparator {
    static func compare(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let leftComponents = numericComponents(from: lhs)
        let rightComponents = numericComponents(from: rhs)

        guard !leftComponents.isEmpty, !rightComponents.isEmpty else {
            return lhs.localizedStandardCompare(rhs)
        }

        let count = max(leftComponents.count, rightComponents.count)
        for index in 0..<count {
            let left = index < leftComponents.count ? leftComponents[index] : 0
            let right = index < rightComponents.count ? rightComponents[index] : 0
            if left > right { return .orderedDescending }
            if left < right { return .orderedAscending }
        }

        return .orderedSame
    }

    private static func numericComponents(from version: String) -> [Int] {
        var trimmed = version
            .trimmingCharacters(in: .whitespacesAndNewlines)
        while let first = trimmed.first, first == "v" || first == "V" {
            trimmed.removeFirst()
        }

        return trimmed
            .split { !$0.isNumber }
            .compactMap { Int($0) }
    }
}

enum NotificationPermissionState: String, Equatable {
    case notDetermined
    case denied
    case authorized
    case provisional
    case unknown

    var displayName: String {
        switch self {
        case .notDetermined:
            return "Not requested"
        case .denied:
            return "Disabled"
        case .authorized:
            return "Allowed"
        case .provisional:
            return "Quietly allowed"
        case .unknown:
            return "Unknown"
        }
    }

    init(_ authorizationStatus: UNAuthorizationStatus) {
        switch authorizationStatus {
        case .notDetermined:
            self = .notDetermined
        case .denied:
            self = .denied
        case .authorized:
            self = .authorized
        case .provisional:
            self = .provisional
        @unknown default:
            self = .unknown
        }
    }
}

private final class NotificationPresenter: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotificationPresenter()

    private override init() {}

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound, .badge])
    }
}

struct ActivityEntry: Identifiable, Equatable {
    enum Level: String {
        case note
        case success
        case warning
        case failure

        var systemImage: String {
            switch self {
            case .note:
                return "info.circle"
            case .success:
                return "checkmark.circle"
            case .warning:
                return "exclamationmark.triangle"
            case .failure:
                return "xmark.octagon"
            }
        }
    }

    var id = UUID()
    var date: Date
    var level: Level
    var message: String
}

@MainActor
final class AppModel: ObservableObject {
    @Published var selection: SidebarItem? = .overview
    @Published var workState: WorkState = .idle
    @Published var installation: ClamAVInstallation = .unknown
    @Published var definitionReadiness: DefinitionReadiness = .unknown
    @Published var daemonReadiness: DaemonReadiness = .unknown
    @Published var packageManagers: [PackageManagerInstallation] = []
    @Published var engineUpdatePlans: [EngineUpdatePlan] = []
    @Published var selectedEnginePackageManager: PackageManagerKind?
    @Published var selectedDaemonServicePackageManager: PackageManagerKind?
    @Published var enginePreviewTranscript = ""
    @Published var engineUpdateTranscript = ""
    @Published var daemonSetupTranscript = ""
    @Published var setupTranscript = ""
    @Published var scanTarget: URL?
    @Published var selectedProfile: ScanProfile = .balanced
    @Published var selectedBackend: ScanBackend = .clamscan
    @Published var advancedOptionsEnabled: Bool
    @Published var recursiveScan = true
    @Published var liveScan: LiveScanState?
    @Published var reports: [ScanReport] = []
    @Published var activity: [ActivityEntry] = []
    @Published var notificationPermission: NotificationPermissionState = .notDetermined
    @Published var notificationDeliveryStatus = "No notifications sent yet."
    @Published var appUpdateCheckInProgress = false
    @Published var appUpdateStatus = "No app update check has run yet."
    @Published var latestAppUpdate: AppUpdateInfo?
    @Published var quarantineItems: [QuarantineItem] = []
    @Published var schedules: [ScanSchedule] = []
    @Published var newScheduleIntervalMinutes = 1440
    @Published var realTimeWatchEnabled = false
    @Published var watchedURL: URL?
    @Published var systemMetrics: SystemMetrics = .empty
    @Published var scannerPath: String
    @Published var daemonScannerPath: String
    @Published var daemonPath: String
    @Published var yaraExecutablePath: String
    @Published var updaterPath: String
    @Published var databasePath: String
    @Published var yaraRulesPath: String
    @Published var clamdConfigPath: String

    private let service: ClamAVService
    private let defaults: UserDefaults
    private let fileManager: FileManager
    private let launchAgentManager: LaunchAgentManager
    private let bookmarkStore: SecurityScopedBookmarkStore
    private var scanTask: Task<Void, Never>?
    private var engineUpdateTask: Task<Void, Never>?
    private var watchSource: DispatchSourceFileSystemObject?
    private var watchDescriptor: CInt = -1
    private var lastWatchScanAt: Date?
    private var scheduleTimer: Timer?
    private var metricsTimer: Timer?
    private var automaticAppUpdateCheckStarted = false

    init(
        service: ClamAVService = ClamAVService(),
        defaults: UserDefaults = .standard,
        fileManager: FileManager = .default,
        launchAgentManager: LaunchAgentManager = LaunchAgentManager(),
        bookmarkStore: SecurityScopedBookmarkStore = SecurityScopedBookmarkStore()
    ) {
        self.service = service
        self.defaults = defaults
        self.fileManager = fileManager
        self.launchAgentManager = launchAgentManager
        self.bookmarkStore = bookmarkStore
        scannerPath = defaults.string(forKey: DefaultsKey.scannerPath) ?? ""
        daemonScannerPath = defaults.string(forKey: DefaultsKey.daemonScannerPath) ?? ""
        daemonPath = defaults.string(forKey: DefaultsKey.daemonPath) ?? ""
        yaraExecutablePath = defaults.string(forKey: DefaultsKey.yaraExecutablePath) ?? ""
        updaterPath = defaults.string(forKey: DefaultsKey.updaterPath) ?? ""
        databasePath = defaults.string(forKey: DefaultsKey.databasePath) ?? ""
        yaraRulesPath = defaults.string(forKey: DefaultsKey.yaraRulesPath) ?? ""
        clamdConfigPath = defaults.string(forKey: DefaultsKey.clamdConfigPath) ?? ""
        if let backend = ScanBackend(rawValue: defaults.string(forKey: DefaultsKey.selectedBackend) ?? "") {
            selectedBackend = backend
        }
        if let profile = ScanProfile(rawValue: defaults.string(forKey: DefaultsKey.selectedProfile) ?? "") {
            selectedProfile = profile
        }
        if let savedRecursiveScan = defaults.object(forKey: DefaultsKey.recursiveScan) as? Bool {
            recursiveScan = savedRecursiveScan
        }
        advancedOptionsEnabled = defaults.bool(forKey: DefaultsKey.advancedOptionsEnabled)
        if selectedBackend == .yara, !advancedOptionsEnabled {
            selectedBackend = .clamscan
        }
        scanTarget = bookmarkStore.resolve(.scanTarget)
        if let databaseBookmark = bookmarkStore.resolve(.databaseDirectory) {
            databasePath = databaseBookmark.path
        }
        if let yaraRulesBookmark = bookmarkStore.resolve(.yaraRulesDirectory) {
            yaraRulesPath = yaraRulesBookmark.path
        }
        reports = Self.loadReports(fileManager: fileManager)
        quarantineItems = Self.loadQuarantineItems(fileManager: fileManager)
        schedules = Self.loadSchedules(fileManager: fileManager)
        systemMetrics = SystemMetrics.current(fileManager: fileManager)

        prepareNotifications()
        addActivity("ClamAV Studio opened.", level: .note)
        startTimers()
    }

    var latestReport: ScanReport? {
        reports.first
    }

    var latestFindings: [ThreatFinding] {
        latestReport?.findings ?? []
    }

    var quarantinedOriginalPaths: Set<String> {
        Set(quarantineItems.map(\.originalPath))
    }

    var canStartScan: Bool {
        !workState.isBusy && selectedScanExecutable != nil && scanTarget != nil && selectedBackendCanScan
    }

    var currentAppVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.0.0"
    }

    var currentAppBuild: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0"
    }

    var appUpdateSourceDescription: String {
        if let releaseURL = appReleasePageURL {
            return releaseURL.absoluteString
        }

        return "GitHub Releases URL is not configured for this build."
    }

    var canCheckForAppUpdates: Bool {
        !appUpdateCheckInProgress
    }

    var appUpdateReleaseURLToOpen: URL? {
        latestAppUpdate?.releaseURL ?? appReleasePageURL
    }

    private var appReleasePageURL: URL? {
        bundleURL(forInfoKey: "CSReleaseURL")
    }

    private var appLatestReleaseAPIURL: URL? {
        bundleURL(forInfoKey: "CSLatestReleaseAPIURL")
    }

    var setupSteps: [SetupStep] {
        var steps = [
            scannerSetupStep,
            updaterSetupStep,
            definitionsSetupStep
        ]

        if selectedBackend == .clamdscan {
            steps.append(daemonSetupStep)
        }

        steps.append(targetSetupStep)
        return steps
    }

    var setupProgress: SetupProgress {
        let steps = setupSteps
        return SetupProgress(
            completed: steps.filter(\.isComplete).count,
            total: steps.count
        )
    }

    var setupNeedsAttention: Bool {
        setupSteps.contains { !$0.isComplete }
    }

    var setupPrimaryActionTitle: String {
        if !installation.canScan {
            return canInstallClamAVWithHomebrew ? "Install ClamAV" : "Copy Install Command"
        }

        if !definitionReadiness.canScanWithClamAV {
            return "Update Definitions"
        }

        if selectedBackend == .clamdscan && !daemonReadiness.canScan {
            return daemonSetupButtonTitle
        }

        if scanTarget == nil {
            return "Choose Target"
        }

        return "Refresh"
    }

    var selectedScanExecutable: URL? {
        installation.executable(for: selectedBackend)
    }

    var visibleBackends: [ScanBackend] {
        advancedOptionsEnabled ? ScanBackend.allCases : [.clamscan, .clamdscan]
    }

    var effectiveBackend: ScanBackend {
        selectedBackend
    }

    var selectedBackendCanScan: Bool {
        switch selectedBackend {
        case .clamscan:
            return definitionReadiness.canScanWithClamAV
        case .clamdscan:
            return definitionReadiness.canScanWithClamAV && daemonReadiness.canScan
        case .yara:
            return true
        }
    }

    var canInstallClamAVWithHomebrew: Bool {
        !installation.canScan && homebrewPackageManager != nil
    }

    var daemonSetupServiceManagers: [PackageManagerInstallation] {
        packageManagers.filter { $0.kind == .homebrew }
    }

    var selectedDaemonServiceManager: PackageManagerInstallation? {
        let selectedKind = selectedDaemonServicePackageManager ?? daemonSetupServiceManagers.first?.kind
        return daemonSetupServiceManagers.first { $0.kind == selectedKind }
    }

    var daemonSetupPrerequisitesAvailable: Bool {
        (installation.daemonScanner != nil || installation.daemon != nil) &&
            (definitionReadiness.databaseDirectory != nil || installation.signatureDatabase != nil)
    }

    var canRunDaemonSetup: Bool {
        !workState.isBusy && daemonSetupPrerequisitesAvailable
    }

    var daemonSetupButtonTitle: String {
        switch daemonReadiness.configurationState {
        case .ready:
            return "Start Daemon"
        case .unavailable:
            return "Set Up"
        case .missing, .sampleOnly, .exampleTemplate:
            return "Set Up Daemon"
        }
    }

    var statusTitle: String {
        if workState.isBusy {
            return workState.statusText
        }

        if case .failed = workState {
            return workState.statusText
        }

        if latestReport?.foundThreats == true {
            return "Review findings"
        }

        if installation.canScan && selectedScanExecutable == nil {
            return "\(selectedBackend.displayName) missing"
        }

        if installation.canScan && !definitionReadiness.canScanWithClamAV {
            return "Setup needed"
        }

        if selectedBackend == .clamdscan && !daemonReadiness.canScan {
            return "Daemon setup needed"
        }

        return installation.canScan ? "Ready" : "ClamAV missing"
    }

    var statusSymbol: String {
        if workState.isBusy {
            return "clock.arrow.circlepath"
        }

        if case .failed = workState {
            return "exclamationmark.triangle.fill"
        }

        if latestReport?.foundThreats == true {
            return "exclamationmark.shield.fill"
        }

        if installation.canScan && selectedScanExecutable == nil {
            return "exclamationmark.triangle.fill"
        }

        if installation.canScan && !definitionReadiness.canScanWithClamAV {
            return "exclamationmark.triangle.fill"
        }

        if selectedBackend == .clamdscan && !daemonReadiness.canScan {
            return "exclamationmark.triangle.fill"
        }

        return installation.canScan ? "checkmark.shield.fill" : "questionmark.app.dashed"
    }

    func refreshInstallation() {
        guard !workState.isBusy else { return }

        workState = .detecting
        Task {
            let detected = await detectEnvironment()
            applyEnvironment(detected)

            if detected.installation.canScan {
                let path = detected.installation.executable(for: effectiveBackend)?.path ?? detected.installation.scanner?.path ?? detected.installation.daemonScanner?.path ?? detected.installation.yara?.path ?? "unknown path"
                addActivity("Detected scanner at \(path).", level: .success)
            } else {
                addActivity("ClamAV scanner was not found.", level: .warning)
            }
        }
    }

    func prepareNotifications() {
        UNUserNotificationCenter.current().delegate = NotificationPresenter.shared
        requestNotificationPermission()
        refreshNotificationSettings()
    }

    func chooseScanTarget() {
        let panel = NSOpenPanel()
        panel.title = "Choose Scan Target"
        panel.prompt = "Choose"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false

        guard panel.runModal() == .OK, let url = panel.url else { return }
        scanTarget = url
        bookmarkStore.save(url, for: .scanTarget)
        addActivity("Selected \(url.lastPathComponent) for scanning.", level: .note)
    }

    func chooseScannerExecutable() {
        chooseExecutable(title: "Choose clamscan", keyPath: \.scannerPath)
    }

    func chooseDaemonScannerExecutable() {
        chooseExecutable(title: "Choose clamdscan", keyPath: \.daemonScannerPath)
    }

    func chooseDaemonExecutable() {
        chooseExecutable(title: "Choose clamd", keyPath: \.daemonPath)
    }

    func chooseYaraExecutable() {
        chooseExecutable(title: "Choose yara", keyPath: \.yaraExecutablePath)
    }

    func chooseUpdaterExecutable() {
        chooseExecutable(title: "Choose freshclam", keyPath: \.updaterPath)
    }

    func chooseDatabaseDirectory() {
        let panel = NSOpenPanel()
        panel.title = "Choose Signature Database"
        panel.prompt = "Choose"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false

        guard panel.runModal() == .OK, let url = panel.url else { return }
        databasePath = url.path
        bookmarkStore.save(url, for: .databaseDirectory)
        saveSettings()
        refreshInstallation()
    }

    func chooseYaraRulesDirectory() {
        chooseDirectory(title: "Choose YARA Rules", keyPath: \.yaraRulesPath, bookmarkKey: .yaraRulesDirectory)
    }

    func chooseClamdConfiguration() {
        let panel = NSOpenPanel()
        panel.title = "Choose clamd Configuration"
        panel.prompt = "Choose"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false

        guard panel.runModal() == .OK, let url = panel.url else { return }
        clamdConfigPath = url.path
        saveSettings()
        refreshInstallation()
    }

    func resetClamAVPaths() {
        scannerPath = ""
        daemonScannerPath = ""
        daemonPath = ""
        yaraExecutablePath = ""
        updaterPath = ""
        databasePath = ""
        yaraRulesPath = ""
        clamdConfigPath = ""
        bookmarkStore.clear(.scanTarget)
        bookmarkStore.clear(.databaseDirectory)
        bookmarkStore.clear(.yaraRulesDirectory)
        saveSettings()
        refreshInstallation()
    }

    func saveSettings() {
        defaults.set(scannerPath, forKey: DefaultsKey.scannerPath)
        defaults.set(daemonScannerPath, forKey: DefaultsKey.daemonScannerPath)
        defaults.set(daemonPath, forKey: DefaultsKey.daemonPath)
        defaults.set(yaraExecutablePath, forKey: DefaultsKey.yaraExecutablePath)
        defaults.set(updaterPath, forKey: DefaultsKey.updaterPath)
        defaults.set(databasePath, forKey: DefaultsKey.databasePath)
        defaults.set(yaraRulesPath, forKey: DefaultsKey.yaraRulesPath)
        defaults.set(clamdConfigPath, forKey: DefaultsKey.clamdConfigPath)
        defaults.set(selectedBackend.rawValue, forKey: DefaultsKey.selectedBackend)
        defaults.set(selectedProfile.rawValue, forKey: DefaultsKey.selectedProfile)
        defaults.set(recursiveScan, forKey: DefaultsKey.recursiveScan)
        defaults.set(advancedOptionsEnabled, forKey: DefaultsKey.advancedOptionsEnabled)
    }

    func setAdvancedOptionsEnabled(_ enabled: Bool) {
        advancedOptionsEnabled = enabled
        if !enabled, selectedBackend == .yara {
            selectedBackend = .clamscan
        }
        saveSettings()
    }

    func useClamAVMode() {
        selectedBackend = .clamscan
        saveSettings()
        addActivity("Switched to ClamAV mode.", level: .note)
    }

    func runSetupAssistant() {
        guard !workState.isBusy else { return }

        if !installation.canScan {
            if canInstallClamAVWithHomebrew {
                installClamAVWithHomebrew()
            } else {
                copyInstallCommand()
            }
            return
        }

        if !definitionReadiness.canScanWithClamAV {
            updateDefinitions()
            return
        }

        if selectedBackend == .clamdscan && !daemonReadiness.canScan {
            setupDaemon()
            return
        }

        if scanTarget == nil {
            chooseScanTarget()
            return
        }

        refreshInstallation()
        addActivity("Setup check completed.", level: .success)
    }

    func installClamAVWithHomebrew() {
        guard !workState.isBusy else { return }
        guard let homebrew = homebrewPackageManager else {
            copyInstallCommand()
            return
        }

        let command = "\(homebrew.executable.path) install clamav"
        guard confirm(
            title: "Install ClamAV?",
            message: "Run \(command)"
        ) else {
            return
        }

        workState = .installing
        setupTranscript = "Install command:\n\(command)\n\n"
        addActivity("Started ClamAV install with Homebrew.", level: .note)

        Task {
            do {
                let result = try await service.installClamAV(
                    packageManager: homebrew
                ) { line in
                    Task { @MainActor in
                        self.setupTranscript += "\(line)\n"
                    }
                }

                let detected = await detectEnvironment()
                applyEnvironment(detected)

                if result.terminationStatus == 0 {
                    addActivity("ClamAV install completed.", level: .success)
                    if installation.updater != nil, !definitionReadiness.canScanWithClamAV {
                        updateDefinitions()
                    }
                } else {
                    workState = .failed("Homebrew install failed.")
                    addActivity("Homebrew install failed with exit code \(result.terminationStatus): \(result.transcript)", level: .failure)
                }
            } catch {
                fail("Could not install ClamAV: \(error.localizedDescription)")
            }
        }
    }

    func copyInstallCommand() {
        let command = homebrewPackageManager.map { "\($0.executable.path) install clamav" } ?? "brew install clamav"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(command, forType: .string)
        addActivity("Copied install command: \(command)", level: .note)
    }

    func checkForAppUpdatesOnLaunch() {
        guard !automaticAppUpdateCheckStarted else { return }
        automaticAppUpdateCheckStarted = true

        guard appLatestReleaseAPIURL != nil else {
            appUpdateStatus = "GitHub Releases is not configured for this build."
            return
        }

        // Give SwiftUI a moment to finish presenting the first window before a
        // possible update alert asks the user to make a decision.
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            checkForAppUpdate(
                presentResult: true,
                onlyPresentWhenUpdateAvailable: true
            )
        }
    }

    func checkForAppUpdate(
        presentResult: Bool = true,
        onlyPresentWhenUpdateAvailable: Bool = false
    ) {
        guard !appUpdateCheckInProgress else { return }
        guard let apiURL = appLatestReleaseAPIURL else {
            appUpdateStatus = "GitHub Releases is not configured for this build."
            if presentResult && !onlyPresentWhenUpdateAvailable {
                presentInformation(
                    title: "Updates Not Configured",
                    message: "This build does not include a GitHub Releases feed URL yet."
                )
            }
            return
        }

        appUpdateCheckInProgress = true
        appUpdateStatus = "Checking GitHub Releases..."

        Task {
            do {
                let update = try await fetchLatestAppUpdate(from: apiURL)
                latestAppUpdate = update
                appUpdateCheckInProgress = false
                appUpdateStatus = update.isNewerThanCurrent
                    ? "Version \(update.latestVersion) is available."
                    : "ClamAV Studio is up to date."
                addActivity("Checked app updates: \(appUpdateStatus)", level: .note)

                if presentResult && (!onlyPresentWhenUpdateAvailable || update.isNewerThanCurrent) {
                    presentAppUpdateResult(update)
                }
            } catch {
                appUpdateCheckInProgress = false
                appUpdateStatus = "Could not check for updates: \(error.localizedDescription)"
                addActivity(appUpdateStatus, level: .warning)
                if presentResult && !onlyPresentWhenUpdateAvailable {
                    presentInformation(title: "Update Check Failed", message: error.localizedDescription)
                }
            }
        }
    }

    func openAppUpdateReleasePage() {
        guard let url = appUpdateReleaseURLToOpen else {
            presentInformation(
                title: "No Release Page",
                message: "This build does not include a GitHub Releases URL yet."
            )
            return
        }

        NSWorkspace.shared.open(url)
    }

    // Unsigned and ad-hoc builds should not replace themselves in place. The
    // safe path for now is to check GitHub Releases, explain the result, and
    // open the official download page when a newer DMG exists.
    private func fetchLatestAppUpdate(from apiURL: URL) async throws -> AppUpdateInfo {
        var request = URLRequest(url: apiURL)
        request.timeoutInterval = 15
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("ClamAV-Studio/\(currentAppVersion)", forHTTPHeaderField: "User-Agent")

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw ClamAVError.commandFailed("GitHub did not return an HTTP response.")
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            throw ClamAVError.commandFailed("GitHub returned HTTP \(httpResponse.statusCode) while checking for updates.")
        }

        let release = try JSONDecoder().decode(GitHubReleaseResponse.self, from: data)
        return AppUpdateInfo(
            latestVersion: release.tagName,
            currentVersion: currentAppVersion,
            releaseName: release.name ?? release.tagName,
            releaseURL: release.htmlURL,
            publishedAt: release.publishedAt,
            releaseNotes: release.body ?? ""
        )
    }

    func startScan() {
        startScan(target: scanTarget, source: "Manual")
    }

    func startScan(
        target: URL?,
        source: String,
        profile: ScanProfile? = nil,
        backendOverride: ScanBackend? = nil,
        recursive: Bool? = nil
    ) {
        guard !workState.isBusy else { return }
        let requestedBackend = backendOverride ?? effectiveBackend
        let backend = requestedBackend
        if backend == .yara, !advancedOptionsEnabled {
            fail("YARA scanning is available from Advanced Options.")
            return
        }
        guard let scanner = installation.executable(for: backend) else {
            fail("\(backend.displayName) was not found.")
            return
        }
        if let readinessIssue = scanReadinessIssue(for: backend) {
            fail(readinessIssue)
            return
        }
        guard let target else {
            fail("Choose a scan target first.")
            return
        }

        let targetAccess = target.startAccessingSecurityScopedResource()
        let rulesURL = url(from: yaraRulesPath)
        let rulesAccess = backend == .yara ? rulesURL?.startAccessingSecurityScopedResource() ?? false : false

        workState = .scanning
        let startedAt = Date()
        let scanProfile = profile ?? selectedProfile
        let shouldScanRecursively = recursive ?? recursiveScan
        liveScan = LiveScanState(target: target, profile: scanProfile, backend: backend, startedAt: startedAt)
        if backend == .clamdscan {
            liveScan?.statusMessage = "Preparing daemon scan. File details may arrive in batches."
        }
        let options = ScanOptions(
            profile: scanProfile,
            recursive: shouldScanRecursively,
            databasePath: installation.signatureDatabase,
            clamdConfigPath: backend == .clamdscan ? (url(from: clamdConfigPath) ?? daemonReadiness.configurationPath) : nil,
            streamCleanFiles: true
        )

        addActivity("\(source) scan started for \(target.lastPathComponent) using \(backend.displayName).", level: .note)
        notify(
            title: "Scan Started",
            body: "\(target.lastPathComponent) with \(backend.displayName)."
        )

        scanTask = Task {
            do {
                if backend == .clamdscan {
                    liveScan?.statusMessage = "Counting files before handing work to clamd..."
                    let estimatedFileCount = await Task.detached {
                        Self.estimatedFileCount(for: target, recursive: shouldScanRecursively)
                    }.value
                    liveScan?.estimatedFileCount = estimatedFileCount
                    liveScan?.statusMessage = estimatedFileCount.map {
                        "Daemon scan running. \($0) file(s) queued; progress updates depend on clamd output."
                    } ?? "Daemon scan running. Waiting for clamd output."
                }

                let report: ScanReport
                if backend == .yara {
                    report = try await service.scanYara(
                        target: target,
                        options: YaraScanOptions(
                            rulesPath: rulesURL ?? URL(fileURLWithPath: yaraRulesPath),
                            recursive: shouldScanRecursively
                        ),
                        executable: scanner
                    ) { event in
                        Task { @MainActor in
                            self.handleScanProgress(event)
                        }
                    }
                } else {
                    report = try await service.scanStreaming(
                        target: target,
                        options: options,
                        scanner: scanner,
                        backend: backend
                    ) { event in
                        Task { @MainActor in
                            self.handleScanProgress(event)
                        }
                    }
                }

                let wasCancelling = liveScan?.isCancelling == true
                if targetAccess { target.stopAccessingSecurityScopedResource() }
                if rulesAccess { rulesURL?.stopAccessingSecurityScopedResource() }
                liveScan = nil
                scanTask = nil
                workState = .idle

                if wasCancelling || Task.isCancelled {
                    addActivity("Scan canceled for \(target.lastPathComponent).", level: .warning)
                    notify(title: "Scan Canceled", body: target.lastPathComponent)
                    return
                }

                insertReport(report)

                if report.foundThreats {
                    addActivity("Scan finished with \(report.findings.count) finding(s).", level: .warning)
                    notify(title: "Malware Found", body: scanNotificationBody(for: report))
                } else if report.completedSuccessfully {
                    addActivity("Scan finished cleanly.", level: .success)
                    notify(title: "Scan Complete", body: scanNotificationBody(for: report))
                } else {
                    addActivity("Scan failed with exit code \(report.terminationStatus): \(report.diagnosticMessage)", level: .failure)
                    notify(title: "Scan Failed", body: scanNotificationBody(for: report))
                }
            } catch {
                if targetAccess { target.stopAccessingSecurityScopedResource() }
                if rulesAccess { rulesURL?.stopAccessingSecurityScopedResource() }
                liveScan = nil
                scanTask = nil
                fail(error.localizedDescription)
            }
        }
    }

    func cancelScan() {
        guard workState == .scanning else { return }
        liveScan?.isCancelling = true
        scanTask?.cancel()
        addActivity("Cancel requested for current scan.", level: .warning)
    }

    func updateDefinitions() {
        guard !workState.isBusy else { return }
        guard let updater = installation.updater else {
            fail("ClamAV definition updater was not found.")
            return
        }

        workState = .updating
        addActivity("Started definition update.", level: .note)
        notify(title: "Definition Update Started", body: "Checking ClamAV signatures.")
        let database = installation.signatureDatabase
        let generatedConfigDirectory: URL

        do {
            generatedConfigDirectory = try freshclamSupportDirectory()
        } catch {
            fail("Could not prepare updater configuration: \(error.localizedDescription)")
            return
        }

        Task {
            do {
                let report = try await service.updateDefinitions(
                    updater: updater,
                    database: database,
                    generatedConfigDirectory: generatedConfigDirectory
                )
                workState = .idle
                definitionReadiness = service.definitionReadiness(
                    updater: installation.updater,
                    database: installation.signatureDatabase
                )

                if report.completedSuccessfully {
                    let configSource = report.usedGeneratedConfiguration ? " using generated updater config" : ""
                    addActivity("Definitions updated\(configSource).", level: .success)
                    let foundUpdates = definitionUpdateAvailableNames(in: report.transcript)
                    let updatedDefinitions = updatedDefinitionNames(in: report.transcript)
                    if !foundUpdates.isEmpty {
                        notify(
                            title: "Definition Updates Found",
                            body: foundUpdates.joined(separator: ", ")
                        )
                    }
                    if !updatedDefinitions.isEmpty {
                        notify(
                            title: "Definitions Updated",
                            body: "\(updatedDefinitions.joined(separator: ", ")) in \(durationText(report.endedAt.timeIntervalSince(report.startedAt)))."
                        )
                    } else {
                        notify(
                            title: "Definitions Current",
                            body: "Checked in \(durationText(report.endedAt.timeIntervalSince(report.startedAt)))."
                        )
                    }
                    refreshInstallation()
                } else {
                    addActivity("Definition update failed with exit code \(report.terminationStatus): \(report.diagnosticMessage)", level: .failure)
                    notify(title: "Definition Update Failed", body: report.diagnosticMessage)
                }
            } catch {
                fail(error.localizedDescription)
            }
        }
    }

    func setupDaemon() {
        guard !workState.isBusy else { return }
        guard installation.daemonScanner != nil || installation.daemon != nil else {
            fail("ClamAV daemon tools were not found.")
            return
        }
        guard definitionReadiness.databaseDirectory != nil || installation.signatureDatabase != nil else {
            fail("Update definitions before setting up the daemon.")
            return
        }

        let serviceManager = selectedDaemonServiceManager
        let serviceDetail = serviceManager.map { "\($0.kind.displayName) will start the background service." }
            ?? "No supported service manager was detected, so ClamAV Studio will create the config and then re-check daemon status."
        guard confirm(
            title: "\(daemonSetupButtonTitle)?",
            message: "ClamAV Studio will create a local clamd configuration for this Mac. \(serviceDetail)"
        ) else {
            return
        }

        workState = .configuring
        daemonSetupTranscript = "Daemon setup started.\n"
        addActivity("Started ClamAV daemon setup.", level: .note)

        Task {
            do {
                let configurationReport = try service.configureDaemon(
                    daemonScanner: installation.daemonScanner,
                    daemon: installation.daemon,
                    database: definitionReadiness.databaseDirectory ?? installation.signatureDatabase,
                    configOverride: url(from: clamdConfigPath)
                )

                clamdConfigPath = configurationReport.configurationPath.path
                saveSettings()
                daemonSetupTranscript += configurationReport.transcript + "\n"

                if let serviceManager {
                    let command = "\(serviceManager.executable.path) services restart clamav"
                    daemonSetupTranscript += "\nService command:\n\(command)\n"
                    let result = try await service.restartDaemonService(
                        packageManager: serviceManager
                    ) { line in
                        Task { @MainActor in
                            self.daemonSetupTranscript += "\(line)\n"
                        }
                    }

                    guard result.terminationStatus == 0 else {
                        workState = .failed("Daemon service restart failed.")
                        addActivity("Daemon service restart failed with exit code \(result.terminationStatus): \(result.transcript)", level: .failure)
                        return
                    }
                } else {
                    addActivity("Daemon configuration was written, but no supported service manager was detected.", level: .warning)
                }

                daemonSetupTranscript += "\nChecking daemon readiness...\n"
                let detected = await detectEnvironmentWithDaemonRetry()
                applyEnvironment(detected)

                if detected.daemonReadiness.canScan {
                    selectedBackend = .clamdscan
                    saveSettings()
                    addActivity("ClamAV daemon is ready.", level: .success)
                    notify(title: "ClamAV Daemon Ready", body: "Daemon scanning is ready to use.")
                } else {
                    workState = .failed(detected.daemonReadiness.statusMessage)
                    addActivity("Daemon setup needs attention: \(detected.daemonReadiness.statusMessage)", level: .warning)
                }
            } catch {
                fail("Could not set up ClamAV daemon: \(error.localizedDescription)")
            }
        }
    }

    func previewEngineUpdate() {
        guard let plan = selectedEngineUpdatePlan else {
            fail("No supported package manager was detected.")
            return
        }

        enginePreviewTranscript = "Preview command:\n\(plan.previewCommand)\n\n"
        Task {
            do {
                let result = try await service.previewEngineUpdate(plan: plan) { line in
                    Task { @MainActor in
                        self.enginePreviewTranscript += "\(line)\n"
                    }
                }
                if result.transcript.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    enginePreviewTranscript += "No outdated ClamAV package reported.\n"
                } else {
                    notify(title: "ClamAV Engine Update Found", body: "A package update is available through \(plan.packageManager.kind.displayName).")
                }
            } catch {
                fail("Could not preview engine update: \(error.localizedDescription)")
            }
        }
    }

    func runEngineUpdate() {
        guard !workState.isBusy else { return }
        guard let plan = selectedEngineUpdatePlan else {
            fail("No supported package manager was detected.")
            return
        }

        guard confirm(
            title: "Update ClamAV Engine?",
            message: "Run \(plan.updateCommand)"
        ) else {
            return
        }

        workState = .updating
        engineUpdateTranscript = "Update command:\n\(plan.updateCommand)\n\n"
        addActivity("Started ClamAV engine update with \(plan.packageManager.kind.displayName).", level: .note)
        notify(title: "Engine Update Started", body: "Updating ClamAV with \(plan.packageManager.kind.displayName).")

        engineUpdateTask = Task {
            do {
                let report = try await service.updateEngine(plan: plan) { line in
                    Task { @MainActor in
                        self.engineUpdateTranscript += "\(line)\n"
                    }
                }
                workState = .idle
                engineUpdateTask = nil

                if report.completedSuccessfully {
                    addActivity("ClamAV engine update completed.", level: .success)
                    notify(
                        title: "ClamAV Engine Updated",
                        body: "Finished in \(durationText(report.endedAt.timeIntervalSince(report.startedAt)))."
                    )
                    refreshInstallation()
                } else {
                    addActivity("ClamAV engine update finished with exit code \(report.terminationStatus).", level: .failure)
                    notify(title: "Engine Update Failed", body: "Exit code \(report.terminationStatus).")
                }
            } catch {
                engineUpdateTask = nil
                fail("Could not update engine: \(error.localizedDescription)")
            }
        }
    }

    func exportReport(_ report: ScanReport) {
        let panel = NSSavePanel()
        panel.title = "Export Scan Report"
        panel.prompt = "Export"
        panel.nameFieldStringValue = "ClamAV Studio Report \(report.endedAt.formatted(.iso8601.year().month().day())).txt"
        panel.allowedContentTypes = [.plainText]

        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            try formattedReport(report).write(to: url, atomically: true, encoding: .utf8)
            addActivity("Exported scan report.", level: .success)
        } catch {
            fail("Could not export report: \(error.localizedDescription)")
        }
    }

    func exportDiagnostics() {
        let panel = NSSavePanel()
        panel.title = "Export Diagnostics"
        panel.prompt = "Export"
        panel.nameFieldStringValue = "ClamAV Studio Diagnostics \(Date().formatted(.iso8601.year().month().day())).txt"
        panel.allowedContentTypes = [.plainText]

        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            try diagnosticsReport().write(to: url, atomically: true, encoding: .utf8)
            addActivity("Exported diagnostics report.", level: .success)
        } catch {
            fail("Could not export diagnostics: \(error.localizedDescription)")
        }
    }

    func quarantine(_ finding: ThreatFinding) {
        let sourceURL = URL(fileURLWithPath: finding.filePath)

        if quarantinedOriginalPaths.contains(sourceURL.path) {
            addActivity("\(sourceURL.lastPathComponent) is already quarantined.", level: .note)
            return
        }

        guard fileManager.fileExists(atPath: sourceURL.path) else {
            fail("The selected finding no longer exists at its original path.")
            return
        }

        guard confirm(
            title: "Quarantine Item?",
            message: "Move \(sourceURL.lastPathComponent) to ClamAV Studio quarantine."
        ) else {
            return
        }

        do {
            let directory = try quarantineDirectory()
            let destinationURL = directory.appendingPathComponent("\(UUID().uuidString)-\(sourceURL.lastPathComponent)")
            try fileManager.moveItem(at: sourceURL, to: destinationURL)

            let item = QuarantineItem(
                originalPath: sourceURL.path,
                quarantinedPath: destinationURL.path,
                signature: finding.signature
            )
            quarantineItems.insert(item, at: 0)
            try saveQuarantineItems()
            addActivity("Quarantined \(sourceURL.lastPathComponent).", level: .success)
            notify(
                title: "Item Quarantined",
                body: "\(sourceURL.lastPathComponent) was moved to quarantine."
            )
        } catch {
            fail("Could not quarantine item: \(error.localizedDescription)")
        }
    }

    func restore(_ item: QuarantineItem) {
        guard fileManager.fileExists(atPath: item.quarantinedPath) else {
            removeQuarantineRecord(item)
            fail("Quarantined file was not found; record removed.")
            return
        }

        guard !fileManager.fileExists(atPath: item.originalPath) else {
            fail("Restore target already exists at the original path.")
            return
        }

        guard confirm(
            title: "Restore Item?",
            message: "Move \(item.originalURL.lastPathComponent) back to its original location."
        ) else {
            return
        }

        do {
            try fileManager.createDirectory(
                at: item.originalURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try fileManager.moveItem(at: item.quarantinedURL, to: item.originalURL)
            removeQuarantineRecord(item)
            addActivity("Restored \(item.originalURL.lastPathComponent).", level: .success)
        } catch {
            fail("Could not restore item: \(error.localizedDescription)")
        }
    }

    func reveal(_ item: QuarantineItem) {
        NSWorkspace.shared.activateFileViewerSelecting([item.quarantinedURL])
    }

    func deletePermanently(_ item: QuarantineItem) {
        guard confirm(
            title: "Delete Permanently?",
            message: "Remove \(item.originalURL.lastPathComponent) from quarantine. This cannot be undone."
        ) else {
            return
        }

        do {
            if fileManager.fileExists(atPath: item.quarantinedPath) {
                try fileManager.removeItem(at: item.quarantinedURL)
            }
            removeQuarantineRecord(item)
            addActivity("Deleted quarantined item \(item.originalURL.lastPathComponent).", level: .warning)
        } catch {
            fail("Could not delete quarantined item: \(error.localizedDescription)")
        }
    }

    func addScheduleFromCurrentTarget() {
        guard let target = scanTarget else {
            fail("Choose a scan target before creating a schedule.")
            return
        }
        guard installation.executable(for: effectiveBackend) != nil else {
            fail("\(effectiveBackend.displayName) was not found.")
            return
        }
        if let readinessIssue = scanReadinessIssue(for: effectiveBackend) {
            fail("Schedule cannot be created: \(readinessIssue)")
            return
        }

        let schedule = ScanSchedule(
            targetPath: target.path,
            profile: selectedProfile,
            backend: effectiveBackend,
            recursive: recursiveScan,
            intervalMinutes: newScheduleIntervalMinutes
        )
        schedules.insert(schedule, at: 0)
        saveSchedules()
        addActivity("Scheduled \(target.lastPathComponent) every \(newScheduleIntervalMinutes) minute(s).", level: .success)
    }

    func toggleSchedule(_ schedule: ScanSchedule) {
        guard let index = schedules.firstIndex(where: { $0.id == schedule.id }) else { return }
        schedules[index].isEnabled.toggle()
        saveSchedules()
    }

    func runScheduleNow(_ schedule: ScanSchedule) {
        guard !workState.isBusy else { return }
        markScheduleRun(schedule.id)
        startScan(
            target: URL(fileURLWithPath: schedule.targetPath),
            source: "Scheduled",
            profile: schedule.profile,
            backendOverride: schedule.backend,
            recursive: schedule.recursive
        )
    }

    func deleteSchedule(_ schedule: ScanSchedule) {
        try? launchAgentManager.uninstall(schedule: schedule)
        schedules.removeAll { $0.id == schedule.id }
        saveSchedules()
        addActivity("Removed schedule for \(schedule.title).", level: .note)
    }

    func launchAgentStatus(for schedule: ScanSchedule) -> LaunchAgentStatus? {
        try? launchAgentManager.status(for: schedule)
    }

    func installLaunchAgent(for schedule: ScanSchedule) {
        guard let cliExecutable = cliExecutableURL() else {
            fail("ClamAVStudioCLI was not found. Build the app bundle with Scripts/build-app.sh first.")
            return
        }
        guard installation.executable(for: schedule.backend) != nil else {
            fail("\(schedule.backend.displayName) was not found.")
            return
        }
        if let readinessIssue = scanReadinessIssue(for: schedule.backend) {
            fail("Background agent cannot be installed: \(readinessIssue)")
            return
        }

        do {
            let plistURL = try launchAgentManager.install(
                schedule: schedule,
                cliExecutable: cliExecutable,
                scannerExecutable: installation.executable(for: schedule.backend),
                databasePath: installation.signatureDatabase,
                clamdConfigPath: schedule.backend == .clamdscan ? (url(from: clamdConfigPath) ?? daemonReadiness.configurationPath) : nil,
                yaraRulesPath: url(from: yaraRulesPath),
                outputURL: try reportsURL()
            )
            do {
                try runLaunchctl(arguments: ["bootstrap", "gui/\(getuid())", plistURL.path])
                addActivity("Installed and loaded LaunchAgent for \(schedule.title).", level: .success)
            } catch {
                addActivity("Installed LaunchAgent at \(plistURL.path), but launchctl did not load it: \(error.localizedDescription)", level: .warning)
            }
        } catch {
            fail("Could not install LaunchAgent: \(error.localizedDescription)")
        }
    }

    func uninstallLaunchAgent(for schedule: ScanSchedule) {
        do {
            if let status = launchAgentStatus(for: schedule) {
                _ = try? runLaunchctl(arguments: ["bootout", "gui/\(getuid())", status.plistURL.path])
            }
            try launchAgentManager.uninstall(schedule: schedule)
            addActivity("Removed LaunchAgent for \(schedule.title).", level: .success)
        } catch {
            fail("Could not remove LaunchAgent: \(error.localizedDescription)")
        }
    }

    func setRealTimeWatch(_ enabled: Bool) {
        realTimeWatchEnabled = enabled
        enabled ? startRealTimeWatch() : stopRealTimeWatch()
    }

    func revealSupportDirectory() {
        guard let directory = try? supportDirectory() else { return }
        NSWorkspace.shared.activateFileViewerSelecting([directory])
    }

    var selectedEngineUpdatePlan: EngineUpdatePlan? {
        guard let selectedEnginePackageManager else {
            return engineUpdatePlans.first
        }

        return engineUpdatePlans.first { $0.packageManager.kind == selectedEnginePackageManager }
    }

    private var homebrewPackageManager: PackageManagerInstallation? {
        packageManagers.first { $0.kind == .homebrew }
    }

    private var scannerSetupStep: SetupStep {
        if installation.canScan {
            let path = installation.scanner?.path ?? installation.daemonScanner?.path ?? "Detected"
            return SetupStep(
                id: .scanner,
                title: "Scanner",
                detail: path,
                state: .complete,
                actionTitle: nil,
                systemImage: "terminal"
            )
        }

        if canInstallClamAVWithHomebrew {
            return SetupStep(
                id: .scanner,
                title: "Scanner",
                detail: "Homebrew is available.",
                state: .actionNeeded,
                actionTitle: "Install",
                systemImage: "terminal"
            )
        }

        return SetupStep(
            id: .scanner,
            title: "Scanner",
            detail: "ClamAV is not installed or not on the search path.",
            state: .blocked,
            actionTitle: "Copy Command",
            systemImage: "terminal"
        )
    }

    private var updaterSetupStep: SetupStep {
        if let updater = installation.updater {
            return SetupStep(
                id: .updater,
                title: "Updater",
                detail: updater.path,
                state: .complete,
                actionTitle: nil,
                systemImage: "arrow.triangle.2.circlepath"
            )
        }

        return SetupStep(
            id: .updater,
            title: "Updater",
            detail: "freshclam was not detected.",
            state: installation.canScan ? .blocked : .actionNeeded,
            actionTitle: installation.canScan ? "Choose" : nil,
            systemImage: "arrow.triangle.2.circlepath"
        )
    }

    private var definitionsSetupStep: SetupStep {
        if definitionReadiness.canScanWithClamAV {
            let count = definitionReadiness.signatureFiles.count
            return SetupStep(
                id: .definitions,
                title: "Definitions",
                detail: count == 1 ? "1 signature database ready." : "\(count) signature databases ready.",
                state: .complete,
                actionTitle: nil,
                systemImage: "externaldrive"
            )
        }

        return SetupStep(
            id: .definitions,
            title: "Definitions",
            detail: definitionReadiness.statusMessage,
            state: definitionReadiness.canUpdateDefinitions ? .actionNeeded : .blocked,
            actionTitle: definitionReadiness.canUpdateDefinitions ? "Update" : nil,
            systemImage: "externaldrive"
        )
    }

    private var daemonSetupStep: SetupStep {
        if daemonReadiness.canScan {
            return SetupStep(
                id: .daemon,
                title: "Daemon",
                detail: daemonReadiness.configurationPath?.path ?? "ClamAV daemon is ready.",
                state: .complete,
                actionTitle: nil,
                systemImage: "server.rack"
            )
        }

        return SetupStep(
            id: .daemon,
            title: "Daemon",
            detail: daemonReadiness.statusMessage,
            state: daemonSetupPrerequisitesAvailable ? .actionNeeded : .blocked,
            actionTitle: daemonSetupPrerequisitesAvailable ? daemonSetupButtonTitle : nil,
            systemImage: "server.rack"
        )
    }

    private var targetSetupStep: SetupStep {
        if let scanTarget {
            return SetupStep(
                id: .target,
                title: "Target",
                detail: scanTarget.path,
                state: .complete,
                actionTitle: nil,
                systemImage: "folder"
            )
        }

        return SetupStep(
            id: .target,
            title: "Target",
            detail: "No scan target selected.",
            state: .actionNeeded,
            actionTitle: "Choose",
            systemImage: "folder.badge.plus"
        )
    }

    private func detectEnvironment() async -> EnvironmentSnapshot {
        let detectedInstallation = await service.detectInstallation(
            scannerOverride: url(from: scannerPath),
            daemonScannerOverride: url(from: daemonScannerPath),
            daemonOverride: url(from: daemonPath),
            updaterOverride: url(from: updaterPath),
            yaraOverride: url(from: yaraExecutablePath),
            databaseOverride: url(from: databasePath)
        )
        let managers = await service.detectPackageManagers()
        let plans = await service.engineUpdatePlans()
        let readiness = service.definitionReadiness(
            updater: detectedInstallation.updater,
            database: detectedInstallation.signatureDatabase
        )
        let daemonReadiness = await service.daemonReadiness(
            daemonScanner: detectedInstallation.daemonScanner,
            daemon: detectedInstallation.daemon,
            configOverride: url(from: clamdConfigPath)
        )

        return EnvironmentSnapshot(
            installation: detectedInstallation,
            definitionReadiness: readiness,
            daemonReadiness: daemonReadiness,
            packageManagers: managers,
            engineUpdatePlans: plans
        )
    }

    private func detectEnvironmentWithDaemonRetry() async -> EnvironmentSnapshot {
        var snapshot = await detectEnvironment()

        for _ in 0..<5 where !snapshot.daemonReadiness.canScan && snapshot.daemonReadiness.configurationState == .ready {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            snapshot = await detectEnvironment()
            if snapshot.daemonReadiness.canScan {
                break
            }
        }

        return snapshot
    }

    private func applyEnvironment(_ snapshot: EnvironmentSnapshot) {
        installation = snapshot.installation
        definitionReadiness = snapshot.definitionReadiness
        daemonReadiness = snapshot.daemonReadiness
        packageManagers = snapshot.packageManagers
        engineUpdatePlans = snapshot.engineUpdatePlans
        selectedEnginePackageManager = selectedEnginePackageManager ?? snapshot.engineUpdatePlans.first?.packageManager.kind
        selectedDaemonServicePackageManager = selectedDaemonServicePackageManager ?? daemonSetupServiceManagers.first?.kind
        workState = .idle
    }

    private func chooseExecutable(title: String, keyPath: ReferenceWritableKeyPath<AppModel, String>) {
        let panel = NSOpenPanel()
        panel.title = title
        panel.prompt = "Choose"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false

        guard panel.runModal() == .OK, let url = panel.url else { return }
        self[keyPath: keyPath] = url.path
        saveSettings()
        refreshInstallation()
    }

    private func chooseDirectory(
        title: String,
        keyPath: ReferenceWritableKeyPath<AppModel, String>,
        bookmarkKey: SecurityScopedBookmarkStore.Key? = nil
    ) {
        let panel = NSOpenPanel()
        panel.title = title
        panel.prompt = "Choose"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false

        guard panel.runModal() == .OK, let url = panel.url else { return }
        self[keyPath: keyPath] = url.path
        if let bookmarkKey {
            bookmarkStore.save(url, for: bookmarkKey)
        }
        saveSettings()
    }

    private func confirm(title: String, message: String) -> Bool {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = .warning
        alert.addButton(withTitle: title.replacingOccurrences(of: "?", with: ""))
        alert.addButton(withTitle: "Cancel")
        return alert.runModal() == .alertFirstButtonReturn
    }

    private func presentInformation(title: String, message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = .informational
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    private func presentAppUpdateResult(_ update: AppUpdateInfo) {
        let alert = NSAlert()
        alert.messageText = update.isNewerThanCurrent
            ? "ClamAV Studio \(update.latestVersion) Is Available"
            : "ClamAV Studio Is Up To Date"
        alert.informativeText = update.isNewerThanCurrent
            ? "You are running \(update.currentVersion). Latest release: \(update.releaseName). Open the GitHub release page to download the latest DMG."
            : "You are running \(update.currentVersion), which matches the latest GitHub release."
        alert.alertStyle = update.isNewerThanCurrent ? .informational : .informational
        if update.isNewerThanCurrent {
            alert.addButton(withTitle: "Open Download Page")
            alert.addButton(withTitle: "Later")
            if alert.runModal() == .alertFirstButtonReturn {
                NSWorkspace.shared.open(update.releaseURL)
            }
        } else {
            alert.addButton(withTitle: "OK")
            alert.runModal()
        }
    }

    private func fail(_ message: String) {
        workState = .failed(message)
        scanTask = nil
        engineUpdateTask = nil
        liveScan = nil
        addActivity(message, level: .failure)
    }

    private func handleScanProgress(_ event: ScanProgressEvent) {
        guard liveScan != nil else { return }

        switch event {
        case .output(let line):
            liveScan?.appendTranscriptLine(line)
        case .scannedFile(let path):
            liveScan?.currentFile = path
            liveScan?.scannedFileCount += 1
        case .finding(let finding):
            liveScan?.addFinding(finding)
        case .summary(let summary):
            liveScan?.summary = summary
            if let scannedFiles = summary.scannedFiles {
                liveScan?.scannedFileCount = max(liveScan?.scannedFileCount ?? 0, scannedFiles)
            }
        }
    }

    private func insertReport(_ report: ScanReport) {
        reports.insert(report, at: 0)
        reports = Array(reports.prefix(50))
        saveReports()
    }

    private func startTimers() {
        metricsTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.systemMetrics = SystemMetrics.current(fileManager: self.fileManager)
            }
        }

        scheduleTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.runDueSchedules()
            }
        }
    }

    private func runDueSchedules() {
        guard !workState.isBusy else { return }
        guard let schedule = schedules.first(where: { $0.isDue(at: Date()) }) else { return }
        markScheduleRun(schedule.id)
        if let readinessIssue = scanReadinessIssue(for: schedule.backend) {
            addActivity("Skipped scheduled scan for \(schedule.title): \(readinessIssue)", level: .warning)
            return
        }
        startScan(
            target: URL(fileURLWithPath: schedule.targetPath),
            source: "Scheduled",
            profile: schedule.profile,
            backendOverride: schedule.backend,
            recursive: schedule.recursive
        )
    }

    private func markScheduleRun(_ id: UUID) {
        guard let index = schedules.firstIndex(where: { $0.id == id }) else { return }
        schedules[index].lastRunAt = Date()
        saveSchedules()
    }

    private func startRealTimeWatch() {
        stopRealTimeWatch()

        guard let target = scanTarget else {
            realTimeWatchEnabled = false
            fail("Choose a scan target before enabling real-time watch.")
            return
        }
        if let readinessIssue = scanReadinessIssue(for: effectiveBackend) {
            realTimeWatchEnabled = false
            fail("Real-time watch cannot start: \(readinessIssue)")
            return
        }

        let descriptor = open(target.path, O_EVTONLY)
        guard descriptor >= 0 else {
            realTimeWatchEnabled = false
            fail("Could not watch \(target.lastPathComponent).")
            return
        }

        watchedURL = target
        watchDescriptor = descriptor
        let queue = DispatchQueue(label: "io.github.nebyular.clamavstudio.watch")
        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: descriptor,
            eventMask: [.write, .rename, .delete, .extend, .attrib],
            queue: queue
        )

        source.setEventHandler { [weak self] in
            Task { @MainActor in
                self?.handleWatchEvent()
            }
        }

        source.setCancelHandler {
            close(descriptor)
        }

        watchSource = source
        source.resume()
        addActivity("Real-time watch enabled for \(target.lastPathComponent).", level: .success)
    }

    private func stopRealTimeWatch() {
        watchSource?.cancel()
        watchSource = nil
        watchDescriptor = -1
        watchedURL = nil
    }

    private func handleWatchEvent() {
        guard realTimeWatchEnabled, let watchedURL else { return }

        let now = Date()
        if let lastWatchScanAt, now.timeIntervalSince(lastWatchScanAt) < 10 {
            return
        }

        guard !workState.isBusy else { return }
        lastWatchScanAt = now
        startScan(target: watchedURL, source: "Real-time")
    }

    private func requestNotificationPermission() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { [weak self] _, _ in
            Task { @MainActor in
                self?.refreshNotificationSettings()
            }
        }
    }

    func refreshNotificationSettings() {
        UNUserNotificationCenter.current().getNotificationSettings { [weak self] settings in
            let state = NotificationPermissionState(settings.authorizationStatus)
            Task { @MainActor in
                self?.notificationPermission = state
            }
        }
    }

    func sendTestNotification() {
        prepareNotifications()
        UNUserNotificationCenter.current().getNotificationSettings { [weak self] settings in
            switch settings.authorizationStatus {
            case .notDetermined:
                UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { granted, error in
                    guard let self else { return }
                    Task { @MainActor [self] in
                        self.refreshNotificationSettings()
                        if let error {
                            self.notificationDeliveryStatus = "Permission failed: \(error.localizedDescription)"
                        } else if granted {
                            self.notify(
                                title: "ClamAV Studio Notifications",
                                body: "Notifications are working."
                            )
                        } else {
                            self.notificationDeliveryStatus = "Permission was not granted."
                        }
                    }
                }
            case .denied:
                Task { @MainActor in
                    self?.notificationPermission = .denied
                    self?.notificationDeliveryStatus = "Notifications are disabled in System Settings."
                }
            case .authorized, .provisional:
                Task { @MainActor in
                    self?.notify(
                        title: "ClamAV Studio Notifications",
                        body: "Notifications are working."
                    )
                }
            @unknown default:
                Task { @MainActor in
                    self?.notificationPermission = .unknown
                    self?.notificationDeliveryStatus = "Unknown notification authorization state."
                }
            }
        }
    }

    func openNotificationSettings() {
        let urls = [
            URL(string: "x-apple.systempreferences:com.apple.preference.notifications")!,
            URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!
        ]

        for url in urls where NSWorkspace.shared.open(url) {
            return
        }

        addActivity("Could not open Notification settings.", level: .warning)
    }

    private func runLaunchctl(arguments: [String]) throws {
        let process = Process()
        let errorPipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = arguments
        process.standardError = errorPipe

        try process.run()
        process.waitUntilExit()

        guard process.terminationStatus == 0 else {
            let errorData = errorPipe.fileHandleForReading.readDataToEndOfFile()
            let message = String(data: errorData, encoding: .utf8) ?? "launchctl failed"
            throw ClamAVError.commandFailed(message.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }

    private func notify(title: String, body: String) {
        refreshNotificationSettings()

        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default

        let request = UNNotificationRequest(
            identifier: UUID().uuidString,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { [weak self] error in
            Task { @MainActor in
                if let error {
                    self?.notificationDeliveryStatus = "Failed: \(error.localizedDescription)"
                } else {
                    self?.notificationDeliveryStatus = "Queued: \(title)"
                }
            }
        }
    }

    private func scanNotificationBody(for report: ScanReport) -> String {
        let duration = durationText(report.endedAt.timeIntervalSince(report.startedAt))
        let files = report.summary.scannedFiles.map { "\($0) file(s)" } ?? "scan"

        if report.foundThreats {
            return "\(report.findings.count) finding(s) in \(report.target.lastPathComponent). \(files), \(duration)."
        }

        if report.completedSuccessfully {
            return "\(report.target.lastPathComponent) is clean. \(files), \(duration)."
        }

        return "\(report.diagnosticMessage) \(duration)."
    }

    private func durationText(_ interval: TimeInterval) -> String {
        if interval < 1 {
            return interval.formatted(.number.precision(.fractionLength(2))) + "s"
        }

        if interval < 60 {
            return interval.formatted(.number.precision(.fractionLength(1))) + "s"
        }

        let minutes = Int(interval) / 60
        let seconds = Int(interval) % 60
        return "\(minutes)m \(seconds)s"
    }

    private func definitionUpdateAvailableNames(in transcript: String) -> [String] {
        uniqueNames(
            from: transcript,
            matching: "database available for download"
        )
    }

    private func updatedDefinitionNames(in transcript: String) -> [String] {
        uniqueNames(
            from: transcript,
            matching: "updated (version"
        )
    }

    private func uniqueNames(from transcript: String, matching marker: String) -> [String] {
        var seen: Set<String> = []
        var names: [String] = []

        for rawLine in transcript.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.localizedCaseInsensitiveContains(marker) else { continue }
            guard let name = line.split(separator: " ").first.map(String.init), !name.isEmpty else { continue }
            let normalized = name.replacingOccurrences(of: ".cvd", with: "")
            if seen.insert(normalized).inserted {
                names.append(normalized)
            }
        }

        return names
    }

    private func addActivity(_ message: String, level: ActivityEntry.Level) {
        activity.insert(ActivityEntry(date: Date(), level: level, message: message), at: 0)
        activity = Array(activity.prefix(100))
    }

    private func url(from path: String) -> URL? {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : URL(fileURLWithPath: trimmed)
    }

    private func bundleURL(forInfoKey key: String) -> URL? {
        guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : URL(string: trimmed)
    }

    private func scanReadinessIssue(for backend: ScanBackend) -> String? {
        switch backend {
        case .clamscan:
            return definitionReadiness.canScanWithClamAV ? nil : "ClamAV signatures are not ready: \(definitionReadiness.statusMessage)."
        case .clamdscan:
            if !definitionReadiness.canScanWithClamAV {
                return "ClamAV signatures are not ready: \(definitionReadiness.statusMessage)."
            }
            return daemonReadiness.canScan ? nil : "ClamAV Daemon is not ready: \(daemonReadiness.statusMessage)"
        case .yara:
            if !advancedOptionsEnabled {
                return "YARA scanning is available from Advanced Options."
            }
            return url(from: yaraRulesPath) == nil ? "Choose a YARA rules folder before running a YARA scan." : nil
        }
    }

    nonisolated private static func estimatedFileCount(for target: URL, recursive: Bool) -> Int? {
        let fileManager = FileManager.default
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: target.path, isDirectory: &isDirectory) else {
            return nil
        }

        if !isDirectory.boolValue {
            return 1
        }

        guard recursive else {
            guard let contents = try? fileManager.contentsOfDirectory(
                at: target,
                includingPropertiesForKeys: [.isRegularFileKey],
                options: [.skipsHiddenFiles]
            ) else {
                return nil
            }

            return contents.reduce(0) { count, url in
                let values = try? url.resourceValues(forKeys: [.isRegularFileKey])
                return values?.isRegularFile == true ? count + 1 : count
            }
        }

        guard let enumerator = fileManager.enumerator(
            at: target,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        ) else {
            return nil
        }

        var count = 0
        for case let url as URL in enumerator {
            let values = try? url.resourceValues(forKeys: [.isRegularFileKey])
            if values?.isRegularFile == true {
                count += 1
            }
        }

        return count
    }

    private func quarantineDirectory() throws -> URL {
        let directory = try supportDirectory().appendingPathComponent("Quarantine", isDirectory: true)
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private func supportDirectory() throws -> URL {
        guard let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw CocoaError(.fileNoSuchFile)
        }

        let directory = base.appendingPathComponent("ClamAV Studio", isDirectory: true)
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private func freshclamSupportDirectory() throws -> URL {
        let directory = try supportDirectory().appendingPathComponent("Freshclam", isDirectory: true)
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private func cliExecutableURL() -> URL? {
        let bundled = Bundle.main.bundleURL
            .appendingPathComponent("Contents", isDirectory: true)
            .appendingPathComponent("MacOS", isDirectory: true)
            .appendingPathComponent("ClamAVStudioCLI")

        if fileManager.isExecutableFile(atPath: bundled.path) {
            return bundled
        }

        let localCandidates = [
            URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                .appendingPathComponent(".build/debug/ClamAVStudioCLI"),
            URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                .appendingPathComponent(".build/release/ClamAVStudioCLI")
        ]

        return localCandidates.first { fileManager.isExecutableFile(atPath: $0.path) }
    }

    private func manifestURL() throws -> URL {
        try supportDirectory().appendingPathComponent("quarantine.json")
    }

    private func reportsURL() throws -> URL {
        try supportDirectory().appendingPathComponent("scan-history.json")
    }

    private func schedulesURL() throws -> URL {
        try supportDirectory().appendingPathComponent("schedules.json")
    }

    private func saveQuarantineItems() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(quarantineItems).write(to: try manifestURL(), options: .atomic)
    }

    private func removeQuarantineRecord(_ item: QuarantineItem) {
        quarantineItems.removeAll { $0.id == item.id }
        try? saveQuarantineItems()
    }

    private func saveReports() {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        try? encoder.encode(reports).write(to: try reportsURL(), options: .atomic)
    }

    private func saveSchedules() {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        try? encoder.encode(schedules).write(to: try schedulesURL(), options: .atomic)
    }

    private func formattedReport(_ report: ScanReport) -> String {
        """
        ClamAV Studio Scan Report
        Target: \(report.target.path)
        Backend: \(report.backend.displayName)
        Profile: \(report.profile.displayName)
        Started: \(report.startedAt.formatted(date: .abbreviated, time: .standard))
        Finished: \(report.endedAt.formatted(date: .abbreviated, time: .standard))
        Exit Code: \(report.terminationStatus)
        Findings: \(report.findings.count)

        Findings
        \(report.findings.map { "- \($0.signature): \($0.filePath)" }.joined(separator: "\n"))

        Transcript
        \(report.transcript)
        """
    }

    private func diagnosticsReport() -> String {
        var lines: [String] = []

        func section(_ title: String) {
            lines.append("")
            lines.append(title)
            lines.append(String(repeating: "=", count: title.count))
        }

        func row(_ title: String, _ value: String?) {
            let cleaned = value?.trimmingCharacters(in: .whitespacesAndNewlines)
            lines.append("\(title): \(cleaned?.isEmpty == false ? cleaned! : "None")")
        }

        func path(_ url: URL?) -> String? {
            url?.path
        }

        func tail(_ text: String, maxLines: Int = 40) -> String {
            let output = text
                .components(separatedBy: .newlines)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .suffix(maxLines)
                .joined(separator: "\n")
            return output.isEmpty ? "None" : output
        }

        let bundle = Bundle.main
        let version = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        let identifier = bundle.bundleIdentifier

        lines.append("ClamAV Studio Diagnostics")
        lines.append("Generated: \(Date().formatted(date: .abbreviated, time: .standard))")

        section("App")
        row("Bundle identifier", identifier)
        if let version {
            row("Version", build.map { "\(version) (\($0))" } ?? version)
        } else {
            row("Version", nil)
        }
        row("Work state", workState.statusText)
        row("Selected screen", selection?.title)

        section("Setup")
        row("Progress", setupProgress.label)
        for step in setupSteps {
            row(step.title, "\(step.state) - \(step.detail)")
        }

        section("Backends")
        row("Selected backend", selectedBackend.displayName)
        row("Selected profile", selectedProfile.displayName)
        row("Recursive folder scans", recursiveScan ? "On" : "Off")
        row("Advanced options", advancedOptionsEnabled ? "On" : "Off")
        row("clamscan", path(installation.scanner))
        row("clamdscan", path(installation.daemonScanner))
        row("clamd", path(installation.daemon))
        row("freshclam", path(installation.updater))
        row("YARA", path(installation.yara))
        row("ClamAV version", installation.versionDescription)
        row("Daemon version", installation.daemonVersionDescription)
        row("YARA version", installation.yaraVersionDescription)

        section("Definitions")
        row("freshclam.conf", definitionReadiness.configurationState.displayName)
        row("freshclam.conf path", path(definitionReadiness.configurationPath))
        row("Database", definitionReadiness.databaseState.displayName)
        row("Database path", path(definitionReadiness.databaseDirectory))
        row("Signature files", definitionReadiness.signatureFiles.isEmpty ? nil : definitionReadiness.signatureFiles.joined(separator: ", "))
        row("Issues", definitionReadiness.issues.isEmpty ? nil : definitionReadiness.issues.joined(separator: "; "))

        section("Daemon")
        row("Readiness", daemonReadiness.canScan ? "Ready" : "Needs setup")
        row("Status", daemonReadiness.statusMessage)
        row("Configuration", daemonReadiness.configurationState.displayName)
        row("Configuration path", path(daemonReadiness.configurationPath))
        row("Sample configuration", path(daemonReadiness.sampleConfigurationPath))
        row("Diagnostic output", daemonReadiness.diagnosticOutput.trimmingCharacters(in: .whitespacesAndNewlines))

        section("Package Managers")
        if packageManagers.isEmpty {
            row("Detected", "None")
        } else {
            for manager in packageManagers {
                row(manager.kind.displayName, manager.versionDescription ?? manager.executable.path)
            }
        }

        section("Saved Overrides")
        row("Scanner override", scannerPath)
        row("Daemon scan override", daemonScannerPath)
        row("Daemon override", daemonPath)
        row("Updater override", updaterPath)
        row("Definitions override", databasePath)
        row("Daemon config override", clamdConfigPath)
        row("YARA app override", yaraExecutablePath)
        row("YARA rules", yaraRulesPath)

        section("Notifications")
        row("Permission", notificationPermission.displayName)
        row("Last delivery", notificationDeliveryStatus)

        section("Storage")
        row("Scan target", scanTarget?.path)
        row("Watched target", watchedURL?.path)
        row("History reports", "\(reports.count)")
        row("Quarantine items", "\(quarantineItems.count)")
        row("Schedules", "\(schedules.count)")

        if let latestReport {
            section("Latest Scan")
            row("Target", latestReport.target.path)
            row("Backend", latestReport.backend.displayName)
            row("Profile", latestReport.profile.displayName)
            row("Started", latestReport.startedAt.formatted(date: .abbreviated, time: .standard))
            row("Finished", latestReport.endedAt.formatted(date: .abbreviated, time: .standard))
            row("Exit code", "\(latestReport.terminationStatus)")
            row("Findings", "\(latestReport.findings.count)")
            row("Scanned files", latestReport.summary.scannedFiles.map(String.init))
            row("Data scanned", latestReport.summary.dataScanned)
            row("Elapsed", latestReport.summary.elapsedSeconds.map { durationText($0) })
            row("Diagnostic", latestReport.diagnosticMessage)
        }

        section("Recent Activity")
        if activity.isEmpty {
            row("Activity", "None")
        } else {
            for entry in activity.prefix(25) {
                lines.append("\(entry.date.formatted(date: .abbreviated, time: .standard)) [\(entry.level.rawValue)] \(entry.message)")
            }
        }

        section("Recent Transcripts")
        row("Setup", tail(setupTranscript))
        row("Daemon setup", tail(daemonSetupTranscript))
        row("Engine preview", tail(enginePreviewTranscript))
        row("Engine update", tail(engineUpdateTranscript))

        return lines.joined(separator: "\n") + "\n"
    }

    private static func loadQuarantineItems(fileManager: FileManager) -> [QuarantineItem] {
        guard let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return []
        }

        let manifest = base
            .appendingPathComponent("ClamAV Studio", isDirectory: true)
            .appendingPathComponent("quarantine.json")

        guard let data = try? Data(contentsOf: manifest) else {
            return []
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([QuarantineItem].self, from: data)) ?? []
    }

    private static func loadReports(fileManager: FileManager) -> [ScanReport] {
        guard let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return []
        }

        let manifest = base
            .appendingPathComponent("ClamAV Studio", isDirectory: true)
            .appendingPathComponent("scan-history.json")

        guard let data = try? Data(contentsOf: manifest) else {
            return []
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([ScanReport].self, from: data)) ?? []
    }

    private static func loadSchedules(fileManager: FileManager) -> [ScanSchedule] {
        guard let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return []
        }

        let manifest = base
            .appendingPathComponent("ClamAV Studio", isDirectory: true)
            .appendingPathComponent("schedules.json")

        guard let data = try? Data(contentsOf: manifest) else {
            return []
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([ScanSchedule].self, from: data)) ?? []
    }
}

private enum DefaultsKey {
    static let scannerPath = "scannerPath"
    static let daemonScannerPath = "daemonScannerPath"
    static let daemonPath = "daemonPath"
    static let yaraExecutablePath = "yaraExecutablePath"
    static let updaterPath = "updaterPath"
    static let databasePath = "databasePath"
    static let yaraRulesPath = "yaraRulesPath"
    static let clamdConfigPath = "clamdConfigPath"
    static let selectedBackend = "selectedBackend"
    static let selectedProfile = "selectedProfile"
    static let recursiveScan = "recursiveScan"
    static let advancedOptionsEnabled = "advancedOptionsEnabled"
}
