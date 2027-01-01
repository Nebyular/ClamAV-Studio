import Foundation
import Security

public enum VersionComparator {
    public static func compare(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let left = numericComponents(from: lhs)
        let right = numericComponents(from: rhs)
        guard !left.isEmpty, !right.isEmpty else { return lhs.localizedStandardCompare(rhs) }

        for index in 0..<max(left.count, right.count) {
            let a = index < left.count ? left[index] : 0
            let b = index < right.count ? right[index] : 0
            if a > b { return .orderedDescending }
            if a < b { return .orderedAscending }
        }
        return .orderedSame
    }

    private static func numericComponents(from version: String) -> [Int] {
        version.split { !$0.isNumber }.compactMap { Int($0) }
    }
}

/// Replaces the installed app with the one in a downloaded disk image, after
/// checking who made it. A GitHub checksum only shows that the download is what
/// GitHub has; the signature shows that it came from the developer.
public struct AppUpdateInstaller: Sendable {
    public static let developerTeam = "S22LNATS7C"
    private static let mountPrefix = "ClamAVStudio-image-"

    /// Whether a newly connected volume is only an update being unpacked.
    public static func isUpdateImage(_ volume: URL) -> Bool {
        volume.lastPathComponent.hasPrefix(mountPrefix)
    }

    public var installedApp: URL
    public var bundleIdentifier: String
    public var currentVersion: String
    private let runner: CommandRunning

    public init(
        installedApp: URL,
        bundleIdentifier: String,
        currentVersion: String,
        runner: CommandRunning = ProcessCommandRunner()
    ) {
        self.installedApp = installedApp
        self.bundleIdentifier = bundleIdentifier
        self.currentVersion = currentVersion
        self.runner = runner
    }

    /// Why this copy can't be replaced, if it can't. Worth asking before downloading.
    public var obstacle: String? {
        let folder = installedApp.deletingLastPathComponent()
        let isReadOnly = (try? folder.resourceValues(forKeys: [.volumeIsReadOnlyKey]))?.volumeIsReadOnly == true
        if installedApp.path.contains("/AppTranslocation/") || isReadOnly {
            return "Move ClamAV Studio to your Applications folder and open it from there, then try again."
        }
        let files = FileManager.default
        guard files.isWritableFile(atPath: folder.path), files.isWritableFile(atPath: installedApp.path) else {
            return "Your account can't change apps in \(folder.path). Ask an administrator of this Mac to update ClamAV Studio."
        }
        return nil
    }

    /// Copies the new app out of the disk image and checks it. Nothing
    /// installed has changed yet. The caller removes the returned app's folder
    /// if it doesn't go on to install it.
    public func prepare(diskImage: URL, releaseVersion: String) async throws -> URL {
        let files = FileManager.default
        // On the same volume as the app, so installing is only a rename.
        let staging = try files.url(
            for: .itemReplacementDirectory,
            in: .userDomainMask,
            appropriateFor: installedApp,
            create: true
        )
        do {
            // Not in the staging folder: macOS blocks reading a volume mounted there.
            let mountPoint = files.temporaryDirectory
                .appendingPathComponent(Self.mountPrefix + UUID().uuidString, isDirectory: true)
            try files.createDirectory(at: mountPoint, withIntermediateDirectories: true)
            // rmdir, because it can't delete anything if the image is still mounted.
            defer { rmdir(mountPoint.path) }
            let hdiutil = URL(fileURLWithPath: "/usr/bin/hdiutil")
            let attach = try await runner.run(executable: hdiutil, arguments: [
                "attach", diskImage.path, "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", mountPoint.path
            ])
            guard attach.terminationStatus == 0 else {
                throw ClamAVError.commandFailed("The downloaded disk image couldn't be opened.")
            }

            let staged = staging.appendingPathComponent("new.app", isDirectory: true)
            let copied = Result { try self.copyApp(from: mountPoint, to: staged) }
            _ = try? await runner.run(executable: hdiutil, arguments: ["detach", mountPoint.path, "-force"])
            try copied.get()
            // The copy is what gets installed, so it is what gets checked.
            try verify(staged, releaseVersion: releaseVersion)
            return staged
        } catch {
            try? files.removeItem(at: staging)
            throw error
        }
    }

    private func copyApp(from mountPoint: URL, to staged: URL) throws {
        let apps = try FileManager.default
            .contentsOfDirectory(at: mountPoint, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "app" }
        guard apps.count == 1 else {
            throw ClamAVError.commandFailed("The downloaded disk image doesn't contain ClamAV Studio.")
        }
        try FileManager.default.copyItem(at: apps[0], to: staged)
    }

    func verify(_ app: URL, releaseVersion: String) throws {
        try Self.checkSignature(of: app, bundleIdentifier: bundleIdentifier)

        let info = NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist"))
        let version = info?["CFBundleShortVersionString"] as? String ?? ""
        guard VersionComparator.compare(version, releaseVersion) == .orderedSame,
              VersionComparator.compare(version, currentVersion) == .orderedDescending else {
            throw ClamAVError.commandFailed("The download isn't the version it should be, so it wasn't installed.")
        }
    }

    /// Requires a Developer ID signature from this app's own developer.
    public static func checkSignature(of app: URL, bundleIdentifier: String) throws {
        let rule = """
        anchor apple generic and identifier "\(bundleIdentifier)" \
        and certificate 1[field.1.2.840.113635.100.6.2.6] \
        and certificate leaf[field.1.2.840.113635.100.6.1.13] \
        and certificate leaf[subject.OU] = "\(developerTeam)"
        """
        var code: SecStaticCode?
        var requirement: SecRequirement?
        let flags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode)
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess, let requirement,
              SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess else {
            throw ClamAVError.commandFailed("The download isn't signed by ClamAV Studio's developer, so it wasn't installed.")
        }
    }

    /// Swaps the checked app in, and puts the old one back if that fails.
    public func install(_ staged: URL) throws {
        let files = FileManager.default
        let staging = staged.deletingLastPathComponent()
        let old = staging.appendingPathComponent("old.app", isDirectory: true)
        try files.moveItem(at: installedApp, to: old)
        do {
            try files.moveItem(at: staged, to: installedApp)
        } catch {
            try files.moveItem(at: old, to: installedApp)
            throw error
        }
        try? files.removeItem(at: staging)
    }

    /// Opens the app again once this process has quit.
    public func reopenAfterQuitting() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [
            "-c", "while /bin/kill -0 \"$1\" 2>/dev/null; do /bin/sleep 0.2; done; exec /usr/bin/open \"$2\"",
            "sh", String(ProcessInfo.processInfo.processIdentifier), installedApp.path
        ]
        try process.run()
    }
}
