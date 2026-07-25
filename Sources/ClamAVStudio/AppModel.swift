import AppKit
import ClamAVCore
import Foundation
import UserNotifications

enum SidebarItem: String, CaseIterable, Identifiable {
    case overview
    case scan
    case history
    case quarantine
    case automation

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview:
            return "Home"
        case .scan:
            return "Scan"
        case .history:
            return "History"
        case .quarantine:
            return "Quarantine"
        case .automation:
            return "Automation"
        }
    }

    var systemImage: String {
        switch self {
        case .overview:
            return "shield.lefthalf.filled"
        case .scan:
            return "waveform.path.ecg.rectangle"
        case .history:
            return "clock.arrow.circlepath"
        case .quarantine:
            return "shippingbox"
        case .automation:
            return "calendar.badge.clock"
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
    @Published private(set) var notificationPreferences: [NotificationEvent: Bool] = [:]
    @Published var appUpdateCheckInProgress = false
    @Published var appUpdateDownloadInProgress = false
    @Published var appUpdateStatus = "No app update check has run yet."
    @Published var latestAppUpdate: AppUpdateInfo?
    @Published var quarantineItems: [QuarantineItem] = []
    @Published var schedules: [ScanSchedule] = []
    @Published private(set) var launchAgentStatuses: [UUID: LaunchAgentStatus] = [:]
    @Published var newScheduleIntervalMinutes = 1440
    @Published var folderWatchEnabled = false
    @Published var folderWatchStatus = "Off"
    @Published var watchedURL: URL?
    @Published var fullDiskAccessState: FullDiskAccessState = .unknown
    @Published var automaticDefinitionUpdatesEnabled: Bool
    @Published var persistenceStatus = "Storage ready."
    @Published var showsFirstRunAssistant: Bool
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
    private let storage: AppStorageStore
    private let quarantineManager: QuarantineManager
    private let appUpdateService: AppUpdateService
    private var scanTask: Task<Void, Never>?
    private var engineUpdateTask: Task<Void, Never>?
    private var folderWatcher: FolderWatcher?
    private var folderWatchDebounceTask: Task<Void, Never>?
    private var folderWatchHasPendingChanges = false
    private var scheduleTimer: Timer?
    private var metricsTimer: Timer?
    private var automaticAppUpdateCheckStarted = false
    private var reportReloadInProgress = false
    private var reportStateRevision = 0
    private var surfacedReportWarnings: Set<String> = []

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
        storage = AppStorageStore(fileManager: fileManager)
        quarantineManager = QuarantineManager(
            fileManager: fileManager,
            storage: AppStorageStore(fileManager: fileManager)
        )
        appUpdateService = AppUpdateService()
        showsFirstRunAssistant = !defaults.bool(forKey: DefaultsKey.completedOnboarding)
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
        if let savedAutomaticUpdates = defaults.object(
            forKey: DefaultsKey.automaticDefinitionUpdatesEnabled
        ) as? Bool {
            automaticDefinitionUpdatesEnabled = savedAutomaticUpdates
        } else {
            automaticDefinitionUpdatesEnabled = true
        }
        advancedOptionsEnabled = defaults.bool(forKey: DefaultsKey.advancedOptionsEnabled)
        if selectedBackend == .yara, !advancedOptionsEnabled {
            selectedBackend = .clamscan
        }
        let initialProfiles = ScanProfile.available(for: selectedBackend)
        if let first = initialProfiles.first, !initialProfiles.contains(selectedProfile) {
            selectedProfile = first
        }
        scanTarget = bookmarkStore.resolve(.scanTarget)
        if let databaseBookmark = bookmarkStore.resolve(.databaseDirectory) {
            databasePath = databaseBookmark.path
        }
        if let yaraRulesBookmark = bookmarkStore.resolve(.yaraRulesDirectory) {
            yaraRulesPath = yaraRulesBookmark.path
        }
        for event in NotificationEvent.allCases {
            if defaults.object(forKey: event.defaultsKey) == nil {
                notificationPreferences[event] = event.defaultEnabled
            } else {
                notificationPreferences[event] = defaults.bool(forKey: event.defaultsKey)
            }
        }
        var startupStorageWarnings: [String] = []
        do {
            quarantineItems = try storage.loadQuarantineItems()
        } catch {
            startupStorageWarnings.append("Could not load quarantine records: \(error.localizedDescription)")
        }
        do {
            schedules = try storage.loadSchedules()
        } catch {
            startupStorageWarnings.append("Could not load schedules: \(error.localizedDescription)")
        }
        systemMetrics = SystemMetrics.current(fileManager: fileManager)

        configureNotifications()
        addActivity("ClamAV Studio opened.", level: .note)
        for warning in startupStorageWarnings {
            addActivity(warning, level: .warning)
            persistenceStatus = warning
        }
        startTimers()
        refreshLaunchAgentStatuses()
        reloadReports()
        checkFullDiskAccess()
    }

    var latestReport: ScanReport? {
        reports.first
    }

    var latestFindings: [ThreatFinding] {
        latestReport?.malwareFindings ?? []
    }

    var quarantinedOriginalPaths: Set<String> {
        Set(quarantineItems.map(\.originalPath))
    }

    var canClearHistory: Bool {
        !reports.isEmpty && !workState.isBusy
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
        !appUpdateCheckInProgress && !appUpdateDownloadInProgress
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
            return preferredInstallManager != nil ? "Install ClamAV" : "Get Homebrew"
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

        return "Setup Complete"
    }

    var selectedScanExecutable: URL? {
        installation.executable(for: selectedBackend)
    }

    var visibleBackends: [ScanBackend] {
        advancedOptionsEnabled ? ScanBackend.allCases : [.clamscan, .clamdscan]
    }

    var availableProfiles: [ScanProfile] {
        ScanProfile.available(for: selectedBackend)
    }

    var effectiveBackend: ScanBackend {
        selectedBackend
    }

    var yaraRulesAreConfigured: Bool {
        guard advancedOptionsEnabled, installation.yara != nil, let source = url(from: yaraRulesPath) else {
            return false
        }
        guard let files = try? service.resolveYaraRuleFiles(source: source) else {
            return false
        }
        return !files.isEmpty
    }

    var yaraRuleFileCount: Int {
        guard let source = url(from: yaraRulesPath) else { return 0 }
        return (try? service.resolveYaraRuleFiles(source: source).count) ?? 0
    }

    var definitionFreshness: DefinitionFreshness {
        definitionReadiness.freshness()
    }

    var definitionLastUpdatedText: String {
        guard let date = definitionReadiness.latestUpdateAt else {
            return "Update date unavailable"
        }
        return date.formatted(date: .abbreviated, time: .shortened)
    }

    var menuBarDefinitionLastUpdatedText: String {
        guard definitionReadiness.latestUpdateAt != nil else {
            return "Definition update date unavailable"
        }
        return "Last updated \(definitionLastUpdatedText)"
    }

    var menuBarNeedsDefinitionAttention: Bool {
        switch definitionFreshness {
        case .current:
            return false
        case .aging, .stale, .unknown, .unavailable:
            return true
        }
    }

    var menuBarAccessibilityLabel: String {
        "ClamAV Studio. \(definitionReadiness.statusMessage)."
    }

    var nextScheduledScan: Date? {
        schedules
            .filter(\.isEnabled)
            .map(\.nextRunAt)
            .min()
    }

    var itemsNeedingAttention: Int {
        var count = setupSteps.filter { !$0.isComplete }.count
        if latestReport?.outcome == .incomplete || latestReport?.outcome == .failed {
            count += 1
        }
        count += quarantineItems.count
        return count
    }

    var setupPrimaryActionEnabled: Bool {
        setupNeedsAttention && !workState.isBusy
    }

    func notificationIsEnabled(_ event: NotificationEvent) -> Bool {
        notificationPreferences[event] ?? event.defaultEnabled
    }

    func setNotification(_ event: NotificationEvent, enabled: Bool) {
        notificationPreferences[event] = enabled
        defaults.set(enabled, forKey: event.defaultsKey)
    }

    func setAutomaticDefinitionUpdates(_ enabled: Bool) {
        automaticDefinitionUpdatesEnabled = enabled
        defaults.set(enabled, forKey: DefaultsKey.automaticDefinitionUpdatesEnabled)
        if enabled {
            runAutomaticDefinitionUpdateIfNeeded()
        }
    }

    func completeFirstRun() {
        defaults.set(true, forKey: DefaultsKey.completedOnboarding)
        showsFirstRunAssistant = false
        checkForAppUpdatesOnLaunch()
    }

    func postponeFirstRun() {
        showsFirstRunAssistant = false
        checkForAppUpdatesOnLaunch()
    }

    func dismissFailure() {
        if case .failed = workState {
            workState = .idle
        }
    }

    func selectedBackendDidChange() {
        if let first = availableProfiles.first, !availableProfiles.contains(selectedProfile) {
            selectedProfile = first
        }
        saveSettings()
    }

    var selectedBackendCanScan: Bool {
        switch selectedBackend {
        case .clamscan:
            return definitionReadiness.canScanWithClamAV
        case .clamdscan:
            return definitionReadiness.canScanWithClamAV && daemonReadiness.canScan
        case .yara:
            return yaraRulesAreConfigured
        }
    }

    var canInstallClamAV: Bool {
        !installation.canScan && preferredInstallManager != nil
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

        if let latestReport,
           latestReport.outcome == .threatsFound,
           !latestReport.ignoredMalwareFindings.isEmpty,
           latestReport.unreviewedMalwareFindings.isEmpty {
            return latestReport.ignoredMalwareFindings.count == 1
                ? "Finding ignored"
                : "Findings ignored"
        }

        switch latestReport?.outcome {
        case .threatsFound:
            return "Review findings"
        case .incomplete:
            return "Scan incomplete"
        case .failed:
            return "Latest scan failed"
        case .noThreatsFound, .none:
            break
        }

        if installation.canScan && selectedScanExecutable == nil {
            return "\(selectedBackend.displayName) missing"
        }

        if selectedBackend != .yara && installation.canScan && !definitionReadiness.canScanWithClamAV {
            return "Setup needed"
        }

        if selectedBackend == .clamdscan && !daemonReadiness.canScan {
            return "Daemon setup needed"
        }

        if definitionFreshness == .stale {
            return "Definitions out of date"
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

        if latestReport?.outcome == .threatsFound {
            return "exclamationmark.shield.fill"
        }

        if latestReport?.outcome == .incomplete || latestReport?.outcome == .failed {
            return "exclamationmark.triangle.fill"
        }

        if installation.canScan && selectedScanExecutable == nil {
            return "exclamationmark.triangle.fill"
        }

        if selectedBackend != .yara && installation.canScan && !definitionReadiness.canScanWithClamAV {
            return "exclamationmark.triangle.fill"
        }

        if selectedBackend == .clamdscan && !daemonReadiness.canScan {
            return "exclamationmark.triangle.fill"
        }

        if definitionFreshness == .stale {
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

    func configureNotifications() {
        NotificationPresenter.shared.configure()
        NotificationPresenter.shared.responseHandler = { [weak self] route in
            Task { @MainActor in
                switch route {
                case .scanResults:
                    self?.selection = .scan
                case .quarantine:
                    self?.selection = .quarantine
                case .settings:
                    NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
                }
                NSApp.activate(ignoringOtherApps: true)
            }
        }
        refreshNotificationSettings()
    }

    func enableNotifications() {
        requestNotificationPermission()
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
        if folderWatchEnabled {
            startFolderWatch()
        }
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
        let panel = NSOpenPanel()
        panel.title = "Choose YARA Rule File or Folder"
        panel.prompt = "Choose"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false
        panel.allowedContentTypes = [.data]

        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let rules = try service.resolveYaraRuleFiles(source: url)
            yaraRulesPath = url.path
            bookmarkStore.save(url, for: .yaraRulesDirectory)
            saveSettings()
            addActivity("Selected \(rules.count) YARA rule file(s).", level: .success)
        } catch {
            fail(error.localizedDescription)
        }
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
            if preferredInstallManager != nil {
                installClamAVWithHomebrew()
            } else {
                openHomebrewInstallGuide()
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

        addActivity("Setup is already complete.", level: .success)
    }

    func installClamAVWithHomebrew() {
        guard !workState.isBusy else { return }
        guard let packageManager = preferredInstallManager else {
            openHomebrewInstallGuide()
            return
        }

        let command = "\(packageManager.executable.path) install clamav"
        guard confirm(
            title: "Install ClamAV?",
            message: "ClamAV Studio will ask \(packageManager.kind.displayName) to install the scanner and updater.\n\n\(command)"
        ) else {
            return
        }

        workState = .installing
        setupTranscript = "Install command:\n\(command)\n\n"
        addActivity("Started ClamAV install with \(packageManager.kind.displayName).", level: .note)

        Task {
            do {
                let result: CommandResult
                if packageManager.kind == .macPorts {
                    setupTranscript += "macOS will request administrator approval for MacPorts.\n"
                    result = try await PrivilegedCommandRunner.run(
                        executable: packageManager.executable,
                        arguments: ["install", "clamav"]
                    )
                    setupTranscript += result.transcript + "\n"
                } else {
                    result = try await service.installClamAV(
                        packageManager: packageManager
                    ) { line in
                        Task { @MainActor in
                            self.setupTranscript += "\(line)\n"
                        }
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
                    workState = .failed("\(packageManager.kind.displayName) install failed.")
                    addActivity("\(packageManager.kind.displayName) install failed with exit code \(result.terminationStatus): \(result.transcript)", level: .failure)
                    notify(
                        event: .failure,
                        title: "ClamAV Install Failed",
                        body: "\(packageManager.kind.displayName) returned exit code \(result.terminationStatus).",
                        route: .settings
                    )
                }
            } catch {
                fail("Could not install ClamAV: \(error.localizedDescription)")
                notify(
                    event: .failure,
                    title: "ClamAV Install Failed",
                    body: error.localizedDescription,
                    route: .settings
                )
            }
        }
    }

    func copyInstallCommand() {
        let command = preferredInstallManager.map { "\($0.executable.path) install clamav" } ?? "brew install clamav"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(command, forType: .string)
        addActivity("Copied install command: \(command)", level: .note)
    }

    func openHomebrewInstallGuide() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString("brew install clamav", forType: .string)
        if let url = URL(string: "https://brew.sh") {
            NSWorkspace.shared.open(url)
        }
        setupTranscript = "Opened the official Homebrew website and copied: brew install clamav"
        addActivity("Opened the Homebrew setup guide and copied the ClamAV install command.", level: .note)
    }

    func checkForAppUpdatesOnLaunch() {
        guard !showsFirstRunAssistant else { return }
        guard !automaticAppUpdateCheckStarted else { return }
        automaticAppUpdateCheckStarted = true

        guard appLatestReleaseAPIURL != nil else {
            appUpdateStatus = "GitHub Releases is not configured for this build."
            return
        }

        if let lastCheck = defaults.object(forKey: DefaultsKey.lastAppUpdateCheckAt) as? Date,
           Date().timeIntervalSince(lastCheck) < 6 * 60 * 60 {
            appUpdateStatus = "Updates were checked recently."
            return
        }

        if let remindAfter = defaults.object(forKey: DefaultsKey.appUpdateRemindAfter) as? Date,
           remindAfter > Date() {
            appUpdateStatus = "Update reminder postponed until \(remindAfter.formatted(date: .abbreviated, time: .shortened))."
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
        guard !appUpdateCheckInProgress, !appUpdateDownloadInProgress else { return }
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
                let update = try await appUpdateService.fetchLatestRelease(
                    from: apiURL,
                    currentVersion: currentAppVersion
                )
                latestAppUpdate = update
                appUpdateCheckInProgress = false
                defaults.set(Date(), forKey: DefaultsKey.lastAppUpdateCheckAt)
                appUpdateStatus = update.isNewerThanCurrent
                    ? "Version \(update.latestVersion) is available."
                    : "ClamAV Studio is up to date."
                addActivity("Checked app updates: \(appUpdateStatus)", level: .note)

                let skippedVersion = defaults.string(forKey: DefaultsKey.skippedAppUpdateVersion)
                let shouldSuppressSkippedVersion = onlyPresentWhenUpdateAvailable
                    && skippedVersion == update.latestVersion
                if presentResult,
                   !shouldSuppressSkippedVersion,
                   (!onlyPresentWhenUpdateAvailable || update.isNewerThanCurrent) {
                    presentAppUpdateResult(update)
                }
                if update.isNewerThanCurrent {
                    notify(
                        event: .appUpdate,
                        title: "ClamAV Studio Update Available",
                        body: "Version \(update.latestVersion) is ready to download.",
                        route: .settings
                    )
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

    func downloadLatestAppUpdate() {
        guard !appUpdateDownloadInProgress else { return }
        guard let update = latestAppUpdate, let asset = update.diskImage else {
            presentInformation(
                title: "Download Not Available",
                message: "No Apple silicon DMG was attached to this release. The GitHub release page will open instead."
            )
            openAppUpdateReleasePage()
            return
        }

        guard let downloads = fileManager.urls(for: .downloadsDirectory, in: .userDomainMask).first else {
            fail("The Downloads folder could not be found.")
            return
        }

        appUpdateDownloadInProgress = true
        appUpdateStatus = "Downloading and verifying \(asset.name)..."
        Task {
            do {
                let destination = try await appUpdateService.download(asset, to: downloads)
                appUpdateDownloadInProgress = false
                appUpdateStatus = "Verified update downloaded to \(destination.lastPathComponent)."
                addActivity(appUpdateStatus, level: .success)
                NSWorkspace.shared.open(destination)
            } catch {
                appUpdateDownloadInProgress = false
                appUpdateStatus = "Update download failed: \(error.localizedDescription)"
                addActivity(appUpdateStatus, level: .failure)
                presentInformation(title: "Update Download Failed", message: error.localizedDescription)
            }
        }
    }

    func startScan() {
        startScan(target: scanTarget, source: "Manual")
    }

    func startScan(
        target: URL?,
        source: String,
        profile: ScanProfile? = nil,
        backendOverride: ScanBackend? = nil,
        recursive: Bool? = nil,
        scheduleID: UUID? = nil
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
        let requestedProfile = profile ?? selectedProfile
        let scanProfile = ScanProfile.available(for: backend).contains(requestedProfile)
            ? requestedProfile
            : ScanProfile.available(for: backend).first ?? .deep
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
            event: .scanStarted,
            title: "Scan Started",
            body: "\(target.lastPathComponent) with \(backend.displayName).",
            route: .scanResults
        )

        scanTask = Task {
            do {
                if backend == .clamdscan {
                    liveScan?.statusMessage = "Counting files before handing work to clamd..."
                    let countTask = Task.detached {
                        Self.estimatedFileCount(for: target, recursive: shouldScanRecursively)
                    }
                    let estimatedFileCount = await withTaskCancellationHandler {
                        await countTask.value
                    } onCancel: {
                        countTask.cancel()
                    }
                    liveScan?.estimatedFileCount = estimatedFileCount
                    liveScan?.statusMessage = estimatedFileCount.map {
                        "Daemon scan running. \($0) file(s) queued; progress updates depend on clamd output."
                    } ?? "Daemon scan running. Waiting for clamd output."
                }

                var report: ScanReport
                if backend == .yara {
                    guard let rulesURL else {
                        throw ClamAVError.commandFailed("Choose a YARA rule file or folder before scanning.")
                    }
                    liveScan?.statusMessage = "Validating YARA rules before scanning..."
                    let ruleFiles = try await service.validateYaraRules(
                        source: rulesURL,
                        executable: scanner
                    )
                    liveScan?.statusMessage = "YARA scan running with \(ruleFiles.count) validated rule file(s)."
                    report = try await service.scanYara(
                        target: target,
                        options: YaraScanOptions(
                            ruleFiles: ruleFiles,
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
                report.source = source
                report.scheduleID = scheduleID

                let wasCancelling = liveScan?.isCancelling == true
                if targetAccess { target.stopAccessingSecurityScopedResource() }
                if rulesAccess { rulesURL?.stopAccessingSecurityScopedResource() }
                liveScan = nil
                scanTask = nil
                workState = .idle

                if wasCancelling || Task.isCancelled {
                    addActivity("Scan canceled for \(target.lastPathComponent).", level: .warning)
                    notify(
                        event: .failure,
                        title: "Scan Canceled",
                        body: target.lastPathComponent,
                        route: .scanResults
                    )
                    finishFolderWatchScanCycle()
                    return
                }

                insertReport(report)

                switch report.outcome {
                case .threatsFound:
                    addActivity("Scan finished with \(report.malwareFindings.count) malware finding(s).", level: .warning)
                    notify(
                        event: .malware,
                        title: "Malware Found",
                        body: scanNotificationBody(for: report),
                        route: .scanResults
                    )
                case .noThreatsFound:
                    addActivity("Scan finished with no threats found.", level: .success)
                    notify(
                        event: .scanCompleted,
                        title: "Scan Complete",
                        body: scanNotificationBody(for: report),
                        route: .scanResults
                    )
                case .incomplete:
                    let errors = report.summary.totalErrors ?? 0
                    addActivity("Scan finished incomplete with \(errors) error(s) and \(report.coverageFindings.count) coverage alert(s).", level: .warning)
                    notify(
                        event: .failure,
                        title: "Scan Incomplete",
                        body: scanNotificationBody(for: report),
                        route: .scanResults
                    )
                case .failed:
                    addActivity("Scan failed with exit code \(report.terminationStatus): \(report.diagnosticMessage)", level: .failure)
                    notify(
                        event: .failure,
                        title: "Scan Failed",
                        body: scanNotificationBody(for: report),
                        route: .scanResults
                    )
                }
                finishFolderWatchScanCycle()
            } catch {
                if targetAccess { target.stopAccessingSecurityScopedResource() }
                if rulesAccess { rulesURL?.stopAccessingSecurityScopedResource() }
                liveScan = nil
                scanTask = nil
                fail(error.localizedDescription)
                notify(
                    event: .failure,
                    title: "Scan Failed",
                    body: error.localizedDescription,
                    route: .scanResults
                )
                finishFolderWatchScanCycle()
            }
        }
    }

    func cancelScan() {
        guard workState == .scanning else { return }
        liveScan?.isCancelling = true
        scanTask?.cancel()
        addActivity("Cancel requested for current scan.", level: .warning)
    }

    func updateDefinitions(source: String = "Manual") {
        guard !workState.isBusy else { return }
        guard let updater = installation.updater else {
            fail("ClamAV definition updater was not found.")
            return
        }

        workState = .updating
        defaults.set(Date(), forKey: DefaultsKey.lastDefinitionUpdateCheckAt)
        addActivity("\(source) definition update started.", level: .note)
        notify(
            event: .definitionUpdate,
            title: "Definition Update Started",
            body: "Checking ClamAV signatures.",
            route: .settings
        )
        let database = installation.signatureDatabase
        let generatedConfigDirectory: URL

        do {
            generatedConfigDirectory = try storage.freshclamDirectory()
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
                            event: .definitionUpdate,
                            title: "Definition Updates Found",
                            body: foundUpdates.joined(separator: ", "),
                            route: .settings
                        )
                    }
                    if !updatedDefinitions.isEmpty {
                        notify(
                            event: .definitionUpdate,
                            title: "Definitions Updated",
                            body: "\(updatedDefinitions.joined(separator: ", ")) in \(durationText(report.endedAt.timeIntervalSince(report.startedAt))).",
                            route: .settings
                        )
                    } else {
                        notify(
                            event: .definitionUpdate,
                            title: "Definitions Current",
                            body: "Checked in \(durationText(report.endedAt.timeIntervalSince(report.startedAt))).",
                            route: .settings
                        )
                    }

                    if daemonReadiness.canScan,
                       let daemonScanner = installation.daemonScanner {
                        do {
                            let reload = try await service.reloadDaemonDefinitions(
                                daemonScanner: daemonScanner,
                                configPath: url(from: clamdConfigPath) ?? daemonReadiness.configurationPath
                            )
                            if reload.terminationStatus == 0 {
                                addActivity("The running daemon reloaded the new definitions.", level: .success)
                            } else {
                                addActivity("Definitions updated, but clamd did not reload them: \(reload.transcript)", level: .warning)
                            }
                        } catch {
                            addActivity("Definitions updated, but the daemon reload check failed: \(error.localizedDescription)", level: .warning)
                        }
                    }

                    let detected = await detectEnvironment()
                    applyEnvironment(detected)
                } else {
                    addActivity("Definition update failed with exit code \(report.terminationStatus): \(report.diagnosticMessage)", level: .failure)
                    notify(
                        event: .failure,
                        title: "Definition Update Failed",
                        body: report.diagnosticMessage,
                        route: .settings
                    )
                }
            } catch {
                fail(error.localizedDescription)
                notify(
                    event: .failure,
                    title: "Definition Update Failed",
                    body: error.localizedDescription,
                    route: .settings
                )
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
                        notify(
                            event: .failure,
                            title: "Daemon Setup Failed",
                            body: "The service restart returned exit code \(result.terminationStatus).",
                            route: .settings
                        )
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
                    notify(
                        event: .engineUpdate,
                        title: "ClamAV Daemon Ready",
                        body: "Daemon scanning is ready to use.",
                        route: .settings
                    )
                } else {
                    workState = .failed(detected.daemonReadiness.statusMessage)
                    addActivity("Daemon setup needs attention: \(detected.daemonReadiness.statusMessage)", level: .warning)
                }
            } catch {
                fail("Could not set up ClamAV daemon: \(error.localizedDescription)")
                notify(
                    event: .failure,
                    title: "Daemon Setup Failed",
                    body: error.localizedDescription,
                    route: .settings
                )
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
                guard result.terminationStatus == 0 else {
                    fail("Could not check \(plan.packageManager.kind.displayName) for updates: \(result.transcript)")
                    return
                }

                if !engineUpdateIsAvailable(
                    in: result.transcript,
                    manager: plan.packageManager.kind
                ) {
                    enginePreviewTranscript += "No outdated ClamAV package reported.\n"
                } else {
                    notify(
                        event: .engineUpdate,
                        title: "ClamAV Engine Update Found",
                        body: "A package update is available through \(plan.packageManager.kind.displayName).",
                        route: .settings
                    )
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
            message: plan.packageManager.kind == .macPorts
                ? "Run \(plan.updateCommand). macOS will request administrator approval because MacPorts installs system-wide."
                : "Run \(plan.updateCommand)"
        ) else {
            return
        }

        workState = .updating
        engineUpdateTranscript = "Update command:\n\(plan.updateCommand)\n\n"
        addActivity("Started ClamAV engine update with \(plan.packageManager.kind.displayName).", level: .note)
        notify(
            event: .engineUpdate,
            title: "Engine Update Started",
            body: "Updating ClamAV with \(plan.packageManager.kind.displayName).",
            route: .settings
        )

        engineUpdateTask = Task {
            do {
                let report: EngineUpdateReport
                if plan.packageManager.kind == .macPorts {
                    let startedAt = Date()
                    engineUpdateTranscript += "macOS will request administrator approval for MacPorts.\n"
                    let result = try await PrivilegedCommandRunner.run(
                        executable: plan.packageManager.executable,
                        arguments: plan.updateArguments
                    )
                    engineUpdateTranscript += result.transcript + "\n"
                    report = EngineUpdateReport(
                        startedAt: startedAt,
                        endedAt: Date(),
                        plan: plan,
                        terminationStatus: result.terminationStatus,
                        transcript: result.transcript
                    )
                } else {
                    report = try await service.updateEngine(
                        plan: plan,
                        restartService: daemonReadiness.canScan
                    ) { line in
                        Task { @MainActor in
                            self.engineUpdateTranscript += "\(line)\n"
                        }
                    }
                }
                workState = .idle
                engineUpdateTask = nil

                if report.completedSuccessfully {
                    addActivity("ClamAV engine update completed.", level: .success)
                    notify(
                        event: .engineUpdate,
                        title: "ClamAV Engine Updated",
                        body: "Finished in \(durationText(report.endedAt.timeIntervalSince(report.startedAt))).",
                        route: .settings
                    )
                    let detected = await detectEnvironmentWithDaemonRetry()
                    applyEnvironment(detected)
                } else {
                    addActivity("ClamAV engine update finished with exit code \(report.terminationStatus).", level: .failure)
                    let detail = report.serviceTerminationStatus.map {
                        "The engine updated, but restarting the daemon failed with exit code \($0)."
                    } ?? "Exit code \(report.terminationStatus)."
                    notify(
                        event: .failure,
                        title: "Engine Update Failed",
                        body: detail,
                        route: .settings
                    )
                }
            } catch {
                engineUpdateTask = nil
                fail("Could not update engine: \(error.localizedDescription)")
                notify(
                    event: .failure,
                    title: "Engine Update Failed",
                    body: error.localizedDescription,
                    route: .settings
                )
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
            try SupportReportBuilder.scanReport(report).write(to: url, atomically: true, encoding: .utf8)
            addActivity("Exported scan report.", level: .success)
        } catch {
            fail("Could not export report: \(error.localizedDescription)")
        }
    }

    func clearHistory() {
        guard canClearHistory else { return }

        let reportCount = reports.count
        let reportNoun = reportCount == 1 ? "report" : "reports"
        guard confirm(
            title: "Clear Scan History?",
            message: "Permanently remove \(reportCount) saved scan \(reportNoun)? Quarantined files and their records will not be changed. This cannot be undone."
        ) else {
            return
        }

        // Invalidate any background reload that started before the deletion.
        // Otherwise its stale snapshot could briefly put removed reports back.
        reportStateRevision &+= 1
        do {
            try storage.clearReports()
            reports.removeAll()
            surfacedReportWarnings.removeAll()
            persistenceStatus = "Scan history cleared."
            addActivity("Cleared \(reportCount) saved scan \(reportNoun).", level: .note)
        } catch {
            if let current = try? storage.loadReports() {
                reports = current.reports
            }
            let message = "Could not fully clear scan history: \(error.localizedDescription)"
            persistenceStatus = message
            fail(message)
        }
    }

    func ignoreFinding(_ finding: ThreatFinding) {
        guard !finding.isIgnored else { return }

        let sourceName = URL(fileURLWithPath: finding.filePath).lastPathComponent
        guard confirm(
            title: "Ignore Detection?",
            message: "Leave \(sourceName) in place and mark this result ignored? No exclusion will be created, so future scans can still detect it."
        ) else {
            return
        }

        updateIgnoredState(for: finding, ignoredAt: Date())
    }

    func reviewFindingAgain(_ finding: ThreatFinding) {
        guard finding.isIgnored else { return }
        updateIgnoredState(for: finding, ignoredAt: nil)
    }

    func exportDiagnostics() {
        let panel = NSSavePanel()
        panel.title = "Export Diagnostics"
        panel.prompt = "Export"
        panel.nameFieldStringValue = "ClamAV Studio Diagnostics \(Date().formatted(.iso8601.year().month().day())).txt"
        panel.allowedContentTypes = [.plainText]

        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            try SupportReportBuilder.diagnostics(for: self).write(to: url, atomically: true, encoding: .utf8)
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

        guard confirm(
            title: "Quarantine Item?",
            message: "Move \(sourceURL.lastPathComponent) into locked ClamAV Studio storage. Its checksum and original location will be recorded before it is made non-executable."
        ) else {
            return
        }

        do {
            let reportID = reports.first {
                $0.findings.contains(where: { $0.id == finding.id })
            }?.id
            let item = try quarantineManager.quarantine(
                finding: finding,
                scanReportID: reportID
            )
            quarantineItems.insert(item, at: 0)
            do {
                try storage.saveQuarantineItems(quarantineItems)
            } catch {
                try? quarantineManager.restore(item, to: sourceURL)
                quarantineItems.removeAll { $0.id == item.id }
                throw error
            }
            addActivity("Quarantined \(sourceURL.lastPathComponent).", level: .success)
            notify(
                event: .malware,
                title: "Item Quarantined",
                body: "\(sourceURL.lastPathComponent) was moved to locked quarantine.",
                route: .quarantine
            )
        } catch {
            fail("Could not quarantine item: \(error.localizedDescription)")
        }
    }

    func restore(_ item: QuarantineItem) {
        let integrity = quarantineManager.integrity(of: item)
        guard integrity != .missing else {
            removeQuarantineRecord(item)
            fail("Quarantined file was not found; record removed.")
            return
        }
        guard integrity != .changed else {
            fail("This quarantined item failed its checksum check and cannot be restored.")
            return
        }

        let panel = NSSavePanel()
        panel.title = "Restore Quarantined Item"
        panel.prompt = "Restore"
        panel.directoryURL = item.originalURL.deletingLastPathComponent()
        panel.nameFieldStringValue = item.originalURL.lastPathComponent
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let destination = panel.url else { return }
        let verificationDetail = integrity == .legacyUnverified
            ? " This older record has no saved checksum, so verify it again after restoring."
            : " Its SHA-256 checksum has been verified."
        guard confirm(
            title: "Restore Item?",
            message: "Restore \(item.originalURL.lastPathComponent) to \(destination.path)?\(verificationDetail) Only restore a file when you understand why it was detected."
        ) else {
            return
        }

        do {
            guard removeQuarantineRecord(item) else { return }
            do {
                try quarantineManager.restore(item, to: destination)
            } catch {
                quarantineItems.insert(item, at: 0)
                try? storage.saveQuarantineItems(quarantineItems)
                throw error
            }
            addActivity("Restored \(item.originalURL.lastPathComponent) to \(destination.path).", level: .warning)
        } catch {
            fail("Could not restore item: \(error.localizedDescription)")
        }
    }

    func quarantineIntegrity(of item: QuarantineItem) -> QuarantineIntegrity {
        quarantineManager.integrity(of: item)
    }

    func deletePermanently(_ item: QuarantineItem) {
        guard confirm(
            title: "Delete Permanently?",
            message: "Remove \(item.originalURL.lastPathComponent) from quarantine. This cannot be undone."
        ) else {
            return
        }

        do {
            guard removeQuarantineRecord(item) else { return }
            do {
                try quarantineManager.delete(item)
            } catch {
                quarantineItems.insert(item, at: 0)
                try? storage.saveQuarantineItems(quarantineItems)
                throw error
            }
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
            profile: availableProfiles.contains(selectedProfile)
                ? selectedProfile
                : availableProfiles.first ?? .deep,
            backend: effectiveBackend,
            recursive: recursiveScan,
            intervalMinutes: newScheduleIntervalMinutes
        )
        schedules.insert(schedule, at: 0)
        if persistSchedules() {
            refreshLaunchAgentStatus(for: schedule)
            addActivity("Scheduled \(target.lastPathComponent) every \(newScheduleIntervalMinutes) minute(s).", level: .success)
        }
    }

    func toggleSchedule(_ schedule: ScanSchedule) {
        guard let index = schedules.firstIndex(where: { $0.id == schedule.id }) else { return }
        let enabling = !schedules[index].isEnabled

        do {
            if let status = launchAgentStatus(for: schedule), status.isInstalled {
                if enabling {
                    try launchAgentManager.load(schedule: schedule)
                } else {
                    try launchAgentManager.unload(schedule: schedule)
                }
            }
            schedules[index].isEnabled = enabling
            guard persistSchedules() else {
                schedules[index].isEnabled.toggle()
                if let status = launchAgentStatus(for: schedule), status.isInstalled {
                    if enabling {
                        try? launchAgentManager.unload(schedule: schedule)
                    } else {
                        try? launchAgentManager.load(schedule: schedule)
                    }
                }
                return
            }
            addActivity(
                "\(enabling ? "Enabled" : "Paused") schedule for \(schedule.title).",
                level: .success
            )
            refreshLaunchAgentStatus(for: schedules[index])
        } catch {
            refreshLaunchAgentStatus(for: schedule)
            fail("Could not \(enabling ? "enable" : "pause") the schedule: \(error.localizedDescription)")
        }
    }

    func runScheduleNow(_ schedule: ScanSchedule) {
        guard !workState.isBusy else { return }
        markScheduleRun(schedule.id)
        startScan(
            target: URL(fileURLWithPath: schedule.targetPath),
            source: "Scheduled",
            profile: schedule.profile,
            backendOverride: schedule.backend,
            recursive: schedule.recursive,
            scheduleID: schedule.id
        )
    }

    func deleteSchedule(_ schedule: ScanSchedule) {
        guard confirm(
            title: "Delete Schedule?",
            message: "Remove the saved schedule for \(schedule.title) and uninstall its background agent, if present. Existing scan history will be kept."
        ) else {
            return
        }

        let agentWasInstalled = launchAgentStatus(for: schedule)?.isInstalled == true
        do {
            try launchAgentManager.uninstall(schedule: schedule)
            guard let index = schedules.firstIndex(where: { $0.id == schedule.id }) else { return }
            let removedSchedule = schedules.remove(at: index)
            launchAgentStatuses.removeValue(forKey: schedule.id)
            guard persistSchedules() else {
                schedules.insert(removedSchedule, at: index)
                refreshLaunchAgentStatus(for: removedSchedule)
                if agentWasInstalled {
                    fail("The saved schedule was kept, but its background agent was removed. Install the agent again after storage is available.")
                }
                return
            }
            addActivity("Removed schedule for \(schedule.title).", level: .note)
        } catch {
            fail("Could not remove the background schedule: \(error.localizedDescription)")
        }
    }

    func launchAgentStatus(for schedule: ScanSchedule) -> LaunchAgentStatus? {
        launchAgentStatuses[schedule.id]
    }

    private func refreshLaunchAgentStatus(for schedule: ScanSchedule) {
        if let status = try? launchAgentManager.status(for: schedule) {
            launchAgentStatuses[schedule.id] = status
        } else {
            launchAgentStatuses.removeValue(forKey: schedule.id)
        }
    }

    private func refreshLaunchAgentStatuses() {
        var statuses: [UUID: LaunchAgentStatus] = [:]
        for schedule in schedules {
            if let status = try? launchAgentManager.status(for: schedule) {
                statuses[schedule.id] = status
            }
        }
        launchAgentStatuses = statuses
    }

    func installLaunchAgent(for schedule: ScanSchedule) {
        guard Bundle.main.bundleURL.path.hasPrefix("/Applications/") else {
            fail("Move ClamAV Studio to Applications before installing a background schedule. This keeps the schedule working after a DMG is ejected.")
            return
        }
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
        guard confirm(
            title: "Install Background Schedule?",
            message: "macOS will run this scan even when the ClamAV Studio window is closed. Protected folders may require Full Disk Access, and the embedded scanner path must remain installed in Applications."
        ) else {
            return
        }

        do {
            _ = try launchAgentManager.install(
                schedule: schedule,
                cliExecutable: cliExecutable,
                scannerExecutable: installation.executable(for: schedule.backend),
                databasePath: installation.signatureDatabase,
                clamdConfigPath: schedule.backend == .clamdscan ? (url(from: clamdConfigPath) ?? daemonReadiness.configurationPath) : nil,
                yaraRulesPath: url(from: yaraRulesPath),
                outputDirectory: try storage.reportsDirectory(),
                notifyOnCompletion: notificationIsEnabled(.scanCompleted),
                notifyOnMalware: notificationIsEnabled(.malware),
                notifyOnFailure: notificationIsEnabled(.failure)
            )
            if schedule.isEnabled {
                try launchAgentManager.load(schedule: schedule)
                addActivity("Installed and loaded LaunchAgent for \(schedule.title).", level: .success)
            } else {
                addActivity("Installed a paused background schedule for \(schedule.title).", level: .success)
            }
            refreshLaunchAgentStatus(for: schedule)
        } catch {
            fail("Could not install LaunchAgent: \(error.localizedDescription)")
        }
    }

    func uninstallLaunchAgent(for schedule: ScanSchedule) {
        do {
            try launchAgentManager.uninstall(schedule: schedule)
            refreshLaunchAgentStatus(for: schedule)
            addActivity("Removed LaunchAgent for \(schedule.title).", level: .success)
        } catch {
            fail("Could not remove LaunchAgent: \(error.localizedDescription)")
        }
    }

    func setFolderWatch(_ enabled: Bool) {
        folderWatchEnabled = enabled
        enabled ? startFolderWatch() : stopFolderWatch()
    }

    func revealSupportDirectory() {
        guard let directory = try? storage.supportDirectory() else { return }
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

    private var preferredInstallManager: PackageManagerInstallation? {
        homebrewPackageManager
            ?? packageManagers.first { $0.kind == .macPorts }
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

        if let preferredInstallManager {
            return SetupStep(
                id: .scanner,
                title: "Scanner",
                detail: "\(preferredInstallManager.kind.displayName) is ready to install ClamAV.",
                state: .actionNeeded,
                actionTitle: "Install",
                systemImage: "terminal"
            )
        }

        return SetupStep(
            id: .scanner,
            title: "Scanner",
            detail: "ClamAV is not installed. Install Homebrew first, then ClamAV Studio can finish setup.",
            state: .blocked,
            actionTitle: "Get Homebrew",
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
            let ageDetail = definitionReadiness.latestUpdateAt.map {
                " Last updated \($0.formatted(date: .abbreviated, time: .shortened))."
            } ?? " Update date unavailable."
            let needsRefresh = definitionFreshness == .aging || definitionFreshness == .stale
            return SetupStep(
                id: .definitions,
                title: "Definitions",
                detail: (count == 1 ? "1 signature database ready." : "\(count) signature databases ready.") + ageDetail,
                state: needsRefresh ? .actionNeeded : .complete,
                actionTitle: needsRefresh ? "Update" : nil,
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
        let plans = await service.engineUpdatePlans(for: detectedInstallation)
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
        if !snapshot.engineUpdatePlans.contains(where: {
            $0.packageManager.kind == selectedEnginePackageManager
        }) {
            selectedEnginePackageManager = snapshot.engineUpdatePlans.first?.packageManager.kind
        }
        if !daemonSetupServiceManagers.contains(where: {
            $0.kind == selectedDaemonServicePackageManager
        }) {
            selectedDaemonServicePackageManager = daemonSetupServiceManagers.first?.kind
        }
        workState = .idle
        runAutomaticDefinitionUpdateIfNeeded()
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
        let releaseDate = update.publishedAt.map {
            " Published \($0.formatted(date: .abbreviated, time: .shortened))."
        } ?? ""
        let notes = update.releaseNotes
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .prefix(500)
        alert.informativeText = update.isNewerThanCurrent
            ? "You are running \(update.currentVersion). Latest release: \(update.releaseName).\(releaseDate)\n\n\(notes)"
            : "You are running \(update.currentVersion), which matches the latest GitHub release."
        alert.alertStyle = .informational
        if update.isNewerThanCurrent {
            alert.addButton(withTitle: update.diskImage == nil ? "Open Release" : "Download & Verify")
            alert.addButton(withTitle: "Remind Me Tomorrow")
            alert.addButton(withTitle: "Skip This Version")
            switch alert.runModal() {
            case .alertFirstButtonReturn:
                if update.diskImage == nil {
                    NSWorkspace.shared.open(update.releaseURL)
                } else {
                    downloadLatestAppUpdate()
                }
            case .alertSecondButtonReturn:
                let reminder = Date().addingTimeInterval(24 * 60 * 60)
                defaults.set(reminder, forKey: DefaultsKey.appUpdateRemindAfter)
                appUpdateStatus = "Update reminder postponed until \(reminder.formatted(date: .abbreviated, time: .shortened))."
            case .alertThirdButtonReturn:
                defaults.set(update.latestVersion, forKey: DefaultsKey.skippedAppUpdateVersion)
                appUpdateStatus = "Version \(update.latestVersion) will be skipped."
            default:
                break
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
        let compactReport = report.persisted()
        reportStateRevision &+= 1
        reports.removeAll { $0.id == compactReport.id }
        reports.insert(compactReport, at: 0)
        reports = Array(reports.prefix(50))
        do {
            try storage.saveReport(compactReport)
            persistenceStatus = "Scan history saved."
        } catch {
            persistenceStatus = "Could not save scan history: \(error.localizedDescription)"
            addActivity(persistenceStatus, level: .failure)
        }
    }

    func reloadReports() {
        guard !reportReloadInProgress else { return }
        reportReloadInProgress = true
        let startingRevision = reportStateRevision
        Task {
            defer { reportReloadInProgress = false }
            do {
                let result = try await Task.detached {
                    try AppStorageStore().loadReports()
                }.value
                guard reportStateRevision == startingRevision else { return }
                reports = result.reports
                reconcileScheduleRuns(with: result.reports)
                for warning in result.warnings where surfacedReportWarnings.insert(warning).inserted {
                    addActivity(warning, level: .warning)
                }
                persistenceStatus = result.warnings.last ?? "Scan history loaded."
            } catch {
                guard reportStateRevision == startingRevision else { return }
                persistenceStatus = "Could not load scan history: \(error.localizedDescription)"
                addActivity(persistenceStatus, level: .failure)
            }
        }
    }

    private func updateIgnoredState(for finding: ThreatFinding, ignoredAt: Date?) {
        guard let reportIndex = reports.firstIndex(where: {
            $0.findings.contains(where: { $0.id == finding.id })
        }),
        let findingIndex = reports[reportIndex].findings.firstIndex(where: { $0.id == finding.id }) else {
            fail("This finding is no longer present in saved scan history.")
            return
        }

        var updatedReport = reports[reportIndex]
        updatedReport.findings[findingIndex].ignoredAt = ignoredAt

        do {
            try storage.saveReport(updatedReport)
            reportStateRevision &+= 1
            reports[reportIndex] = updatedReport
            let sourceName = URL(fileURLWithPath: finding.filePath).lastPathComponent
            if ignoredAt != nil {
                persistenceStatus = "Detection marked as ignored."
                addActivity("Ignored the saved detection for \(sourceName); the file was left in place.", level: .warning)
            } else {
                persistenceStatus = "Detection marked for review."
                addActivity("Marked the saved detection for \(sourceName) for review again.", level: .note)
            }
        } catch {
            let message = "Could not update the saved detection: \(error.localizedDescription)"
            persistenceStatus = message
            fail(message)
        }
    }

    private func startTimers() {
        metricsTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.systemMetrics = SystemMetrics.current(fileManager: self.fileManager)
                // A file change can settle while another operation is busy.
                // Revisit the pending queue so it starts promptly once idle.
                self.runPendingFolderWatchScan()
            }
        }

        scheduleTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.runDueSchedules()
                self.runAutomaticDefinitionUpdateIfNeeded()
                self.refreshLaunchAgentStatuses()
                self.reloadReports()
            }
        }
    }

    private func runDueSchedules() {
        guard !workState.isBusy else { return }
        guard let schedule = schedules.first(where: {
            $0.isDue(at: Date()) && launchAgentStatuses[$0.id]?.isLoaded != true
        }) else {
            return
        }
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
            recursive: schedule.recursive,
            scheduleID: schedule.id
        )
    }

    private func markScheduleRun(_ id: UUID) {
        guard let index = schedules.firstIndex(where: { $0.id == id }) else { return }
        schedules[index].lastRunAt = Date()
        _ = persistSchedules()
    }

    private func startFolderWatch() {
        stopFolderWatch()

        guard let target = scanTarget else {
            folderWatchEnabled = false
            fail("Choose a scan target before enabling Folder Watch.")
            return
        }
        if let readinessIssue = scanReadinessIssue(for: effectiveBackend) {
            folderWatchEnabled = false
            fail("Folder Watch cannot start: \(readinessIssue)")
            return
        }

        do {
            let watcher = try FolderWatcher(target: target) { [weak self] paths in
                guard !paths.isEmpty else { return }
                Task { @MainActor in
                    self?.handleFolderChanges()
                }
            }
            try watcher.start()
            folderWatcher = watcher
            watchedURL = target
            folderWatchStatus = "Watching recursively while ClamAV Studio is open."
            addActivity("Folder Watch enabled for \(target.lastPathComponent).", level: .success)
        } catch {
            folderWatchEnabled = false
            folderWatchStatus = "Could not start: \(error.localizedDescription)"
            fail("Could not watch \(target.lastPathComponent): \(error.localizedDescription)")
        }
    }

    private func stopFolderWatch() {
        folderWatchDebounceTask?.cancel()
        folderWatchDebounceTask = nil
        folderWatcher?.stop()
        folderWatcher = nil
        folderWatchHasPendingChanges = false
        watchedURL = nil
        folderWatchStatus = "Off"
    }

    private func handleFolderChanges() {
        guard folderWatchEnabled, watchedURL != nil else { return }
        folderWatchHasPendingChanges = true
        folderWatchStatus = "Changes detected. Waiting for files to finish writing..."
        folderWatchDebounceTask?.cancel()
        folderWatchDebounceTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard !Task.isCancelled else { return }
            Task { @MainActor in
                self?.runPendingFolderWatchScan()
            }
        }
    }

    private func runPendingFolderWatchScan() {
        guard folderWatchEnabled, folderWatchHasPendingChanges, let watchedURL else { return }
        guard !workState.isBusy else {
            folderWatchStatus = "Changes queued until the current operation finishes."
            return
        }

        folderWatchHasPendingChanges = false
        folderWatchStatus = "Scanning settled changes..."
        startScan(target: watchedURL, source: "Folder Watch")
    }

    private func finishFolderWatchScanCycle() {
        guard folderWatchEnabled else { return }
        if folderWatchHasPendingChanges {
            folderWatchStatus = "More changes are waiting. Preparing another scan..."
            handleFolderChanges()
        } else {
            folderWatchStatus = "Watching recursively while ClamAV Studio is open."
        }
    }

    private func requestNotificationPermission() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { [weak self] granted, error in
            Task { @MainActor in
                guard let self else { return }
                self.refreshNotificationSettings()
                if let error {
                    self.notificationDeliveryStatus = "Permission failed: \(error.localizedDescription)"
                } else {
                    self.notificationDeliveryStatus = granted
                        ? "Notifications enabled."
                        : "Permission was not granted."
                }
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
        configureNotifications()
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
                                event: .scanCompleted,
                                title: "ClamAV Studio Notifications",
                                body: "Notifications are working.",
                                route: .settings,
                                force: true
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
                        event: .scanCompleted,
                        title: "ClamAV Studio Notifications",
                        body: "Notifications are working.",
                        route: .settings,
                        force: true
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

    private func notify(
        event: NotificationEvent,
        title: String,
        body: String,
        route: NotificationRoute,
        force: Bool = false
    ) {
        guard force || notificationIsEnabled(event) else { return }
        guard notificationPermission == .authorized || notificationPermission == .provisional else {
            if notificationPermission == .notDetermined {
                notificationDeliveryStatus = "Enable notifications in Settings to receive \(title.lowercased()) alerts."
            }
            return
        }

        refreshNotificationSettings()

        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.userInfo = ["route": route.rawValue]
        if route == .scanResults || route == .quarantine {
            content.categoryIdentifier = "SCAN_RESULT"
        }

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

        switch report.outcome {
        case .threatsFound:
            return "\(report.malwareFindings.count) malware finding(s) in \(report.target.lastPathComponent). \(files), \(duration)."
        case .noThreatsFound:
            return "No threats found in \(report.target.lastPathComponent). \(files), \(duration)."
        case .incomplete:
            let errors = report.summary.totalErrors ?? 0
            return "No threats were reported, but the scan had \(errors) error(s) and \(report.coverageFindings.count) coverage alert(s). \(duration)."
        case .failed:
            return "\(report.diagnosticMessage) \(duration)."
        }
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

    private func runAutomaticDefinitionUpdateIfNeeded() {
        guard automaticDefinitionUpdatesEnabled,
              !workState.isBusy,
              installation.updater != nil,
              definitionReadiness.canUpdateDefinitions else {
            return
        }

        let lastCheck = defaults.object(forKey: DefaultsKey.lastDefinitionUpdateCheckAt) as? Date
        let checkIsDue = lastCheck.map { Date().timeIntervalSince($0) >= 24 * 60 * 60 } ?? true
        guard checkIsDue else { return }
        updateDefinitions(source: "Automatic")
    }

    private func engineUpdateIsAvailable(
        in transcript: String,
        manager: PackageManagerKind
    ) -> Bool {
        let normalized = transcript
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        guard !normalized.isEmpty else { return false }

        switch manager {
        case .homebrew:
            return normalized.contains("clamav")
        case .macPorts:
            return normalized.contains("clamav")
                && !normalized.contains("no installed ports are outdated")
        }
    }

    private func persistSchedules() -> Bool {
        do {
            try storage.saveSchedules(schedules)
            persistenceStatus = "Schedules saved."
            return true
        } catch {
            persistenceStatus = "Could not save schedules: \(error.localizedDescription)"
            addActivity(persistenceStatus, level: .failure)
            return false
        }
    }

    private func reconcileScheduleRuns(with reports: [ScanReport]) {
        var changed = false
        for index in schedules.indices {
            guard let latestRun = reports
                .filter({ $0.scheduleID == schedules[index].id })
                .map(\.endedAt)
                .max() else {
                continue
            }
            if schedules[index].lastRunAt == nil || schedules[index].lastRunAt! < latestRun {
                schedules[index].lastRunAt = latestRun
                changed = true
            }
        }
        if changed {
            _ = persistSchedules()
        }
    }

    func checkFullDiskAccess() {
        Task {
            let state = await Task.detached {
                PrivacyAccessChecker.fullDiskAccessState()
            }.value
            fullDiskAccessState = state
        }
    }

    func openFullDiskAccessSettings() {
        let urls = [
            URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!,
            URL(string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles")!
        ]
        for url in urls where NSWorkspace.shared.open(url) {
            return
        }
        addActivity("Could not open Full Disk Access settings.", level: .warning)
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
            guard let source = url(from: yaraRulesPath) else {
                return "Choose a YARA rule file or folder before running a YARA scan."
            }
            do {
                let files = try service.resolveYaraRuleFiles(source: source)
                return files.isEmpty ? "The selected YARA source contains no rule files." : nil
            } catch {
                return error.localizedDescription
            }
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

        // Counting is only a progress hint. Bound the preflight walk so a very
        // large tree starts scanning instead of spending minutes on an exact count.
        let inspectionLimit = 50_000
        let options: FileManager.DirectoryEnumerationOptions = recursive
            ? [.skipsHiddenFiles]
            : [.skipsHiddenFiles, .skipsSubdirectoryDescendants]
        guard let enumerator = fileManager.enumerator(
            at: target,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: options
        ) else {
            return nil
        }

        var count = 0
        var inspectedItemCount = 0
        for case let url as URL in enumerator {
            inspectedItemCount += 1
            if Task.isCancelled || inspectedItemCount > inspectionLimit {
                return nil
            }
            let values = try? url.resourceValues(forKeys: [.isRegularFileKey])
            if values?.isRegularFile == true {
                count += 1
            }
        }

        return count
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

    @discardableResult
    private func removeQuarantineRecord(_ item: QuarantineItem) -> Bool {
        let previousItems = quarantineItems
        quarantineItems.removeAll { $0.id == item.id }
        do {
            try storage.saveQuarantineItems(quarantineItems)
            return true
        } catch {
            quarantineItems = previousItems
            persistenceStatus = "Could not update quarantine records: \(error.localizedDescription)"
            addActivity(persistenceStatus, level: .failure)
            return false
        }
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
    static let automaticDefinitionUpdatesEnabled = "automaticDefinitionUpdatesEnabled"
    static let lastDefinitionUpdateCheckAt = "lastDefinitionUpdateCheckAt"
    static let lastAppUpdateCheckAt = "lastAppUpdateCheckAt"
    static let appUpdateRemindAfter = "appUpdateRemindAfter"
    static let skippedAppUpdateVersion = "skippedAppUpdateVersion"
    static let completedOnboarding = "completedOnboarding"
}
