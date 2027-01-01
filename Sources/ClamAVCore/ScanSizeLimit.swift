import Foundation

/// The largest file a scan reads. ClamAV passes over anything bigger and
/// reports it, so the scan is shown as incomplete.
public enum ScanSizeLimit: String, CaseIterable, Codable, Identifiable, Sendable {
    case standard
    case large
    /// ClamAV can't read past 2 GiB − 1, whatever it is configured to do.
    case maximum

    public var id: String { rawValue }

    /// How many archives inside archives are opened.
    static let archiveDepth = 24

    public var displayName: String {
        switch self {
        case .standard: return "400 MB (standard)"
        case .large: return "1 GB"
        case .maximum: return "2 GB (ClamAV's maximum)"
        }
    }

    public var fileMegabytes: Int {
        switch self {
        case .standard: return 400
        case .large: return 1024
        case .maximum: return 2047
        }
    }

    /// Archives are unpacked up to this much in total.
    public var scanMegabytes: Int {
        switch self {
        case .standard: return 2048
        case .large, .maximum: return 4096
        }
    }

    /// ClamAV gives up on a file after this long. Its default of two minutes
    /// is too short for bigger files: 540 MB took 50 seconds on a fast Mac.
    public var scanSeconds: Int {
        switch self {
        case .standard: return 120
        case .large: return 300
        case .maximum: return 600
        }
    }
}
