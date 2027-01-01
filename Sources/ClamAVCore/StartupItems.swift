import Foundation
import Security

/// Something launchd opens by itself, read from its property list.
public struct StartupItem: Equatable, Identifiable, Sendable {
    public enum Location: String, CaseIterable, Identifiable, Sendable {
        case user
        case allUsers
        case system

        public var id: String { rawValue }

        public var title: String {
            switch self {
            case .user: return "For you"
            case .allUsers: return "For everyone on this Mac"
            case .system: return "With full system access"
            }
        }

        func directory(home: URL) -> URL {
            switch self {
            case .user: return home.appendingPathComponent("Library/LaunchAgents")
            case .allUsers: return URL(fileURLWithPath: "/Library/LaunchAgents")
            case .system: return URL(fileURLWithPath: "/Library/LaunchDaemons")
            }
        }
    }

    public enum Signer: Equatable, Sendable {
        case apple
        case developer(String)
        /// Runs through a shell or another interpreter, so the signature on
        /// the program itself says nothing about what it does.
        case script
        case unsigned
        case missing
    }

    public var plistPath: String
    public var label: String
    public var location: Location
    /// The program, or the script when an interpreter runs it.
    public var programPath: String?
    public var command: String
    public var opensAtLogin: Bool
    public var isTurnedOff: Bool
    public var signer: Signer

    public var id: String { plistPath }
}

public enum StartupItems {
    /// Takes a moment, because it checks each program's signature.
    public static func load(
        home: URL = FileManager.default.homeDirectoryForCurrentUser,
        disabledLabels: Set<String> = []
    ) -> [StartupItem] {
        StartupItem.Location.allCases.flatMap { location -> [StartupItem] in
            let directory = location.directory(home: home)
            let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
            return files
                .filter { $0.pathExtension == "plist" }
                .compactMap { item(at: $0, location: location, disabledLabels: disabledLabels) }
                .sorted { $0.label.localizedStandardCompare($1.label) == .orderedAscending }
        }
    }

    public static func item(at url: URL, location: StartupItem.Location, disabledLabels: Set<String> = []) -> StartupItem? {
        guard let data = try? Data(contentsOf: url),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return nil
        }
        let label = plist["Label"] as? String ?? url.deletingPathExtension().lastPathComponent
        let arguments = plist["ProgramArguments"] as? [String] ?? []
        let program = plist["Program"] as? String ?? arguments.first
        let isInterpreter = program.map(isInterpreter) ?? false
        let script = isInterpreter
            ? arguments.dropFirst().first { $0.hasPrefix("/") && FileManager.default.fileExists(atPath: $0) }
            : nil
        let path = script ?? program

        let signer: StartupItem.Signer
        if let path, path.hasPrefix("/"), !FileManager.default.fileExists(atPath: path) {
            signer = .missing
        } else if isInterpreter {
            signer = .script
        } else {
            signer = path.map(Self.signer) ?? .unsigned
        }

        let keepAlive = plist["KeepAlive"]
        return StartupItem(
            plistPath: url.path,
            label: label,
            location: location,
            programPath: path,
            command: arguments.isEmpty ? (program ?? "") : arguments.joined(separator: " "),
            opensAtLogin: plist["RunAtLoad"] as? Bool == true || keepAlive as? Bool == true || keepAlive is [String: Any],
            isTurnedOff: disabledLabels.contains(label) || plist["Disabled"] as? Bool == true,
            signer: signer
        )
    }

    /// Reads the labels switched off in `launchctl print-disabled` output.
    public static func disabledLabels(in output: String) -> Set<String> {
        Set(output.components(separatedBy: .newlines).compactMap { line in
            let parts = line.components(separatedBy: "=>")
            guard parts.count == 2,
                  ["disabled", "true"].contains(parts[1].trimmingCharacters(in: .whitespaces)) else { return nil }
            return parts[0].trimmingCharacters(in: CharacterSet(charactersIn: "\" \t"))
        })
    }

    static func isInterpreter(_ path: String) -> Bool {
        let name = (path as NSString).lastPathComponent
        return ["sh", "bash", "zsh", "csh", "tcsh", "dash", "ksh", "env", "osascript", "perl", "ruby", "node", "php"].contains(name)
            || name.hasPrefix("python")
    }

    static func signer(of path: String) -> StartupItem.Signer {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else {
            return .unsigned
        }
        // The name in a broken signature can't be trusted.
        // Checking a large app's every resource would take too long here.
        let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        guard SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess else { return .unsigned }

        var requirement: SecRequirement?
        if SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess,
           SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess {
            return .apple
        }
        // Anyone can make a certificate with any name, so it has to lead back to Apple.
        guard SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement) == errSecSuccess,
              SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess else {
            return .unsigned
        }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let certificates = (info as? [String: Any])?[kSecCodeInfoCertificates as String] as? [SecCertificate],
              let leaf = certificates.first,
              let summary = SecCertificateCopySubjectSummary(leaf) as String? else {
            return .unsigned
        }
        // "Developer ID Application: Example Ltd (ABCDE12345)" → "Example Ltd"
        var name = summary
        if let colon = name.range(of: ": ") { name = String(name[colon.upperBound...]) }
        if let bracket = name.range(of: " (", options: .backwards) { name = String(name[..<bracket.lowerBound]) }
        return .developer(name)
    }
}
