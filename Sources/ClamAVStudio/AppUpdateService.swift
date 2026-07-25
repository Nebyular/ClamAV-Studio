import ClamAVCore
import Foundation

struct AppUpdateAsset: Equatable {
    var name: String
    var downloadURL: URL
    var byteCount: Int64
    var digest: String?
}

struct AppUpdateInfo: Equatable {
    var latestVersion: String
    var currentVersion: String
    var releaseName: String
    var releaseURL: URL
    var publishedAt: Date?
    var releaseNotes: String
    var diskImage: AppUpdateAsset?

    var isNewerThanCurrent: Bool {
        VersionComparator.compare(latestVersion, currentVersion) == .orderedDescending
    }
}

struct AppUpdateService {
    func fetchLatestRelease(
        from apiURL: URL,
        currentVersion: String
    ) async throws -> AppUpdateInfo {
        var request = URLRequest(url: apiURL)
        request.timeoutInterval = 15
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("ClamAV-Studio/\(currentVersion)", forHTTPHeaderField: "User-Agent")

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw ClamAVError.commandFailed("GitHub did not return an HTTP response.")
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            throw ClamAVError.commandFailed(
                "GitHub returned HTTP \(httpResponse.statusCode) while checking for updates."
            )
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let release = try decoder.decode(GitHubReleaseResponse.self, from: data)
        let diskImage = preferredDiskImage(in: release.assets)

        return AppUpdateInfo(
            latestVersion: release.tagName,
            currentVersion: currentVersion,
            releaseName: release.name ?? release.tagName,
            releaseURL: release.htmlURL,
            publishedAt: release.publishedAt,
            releaseNotes: release.body ?? "",
            diskImage: diskImage.map {
                AppUpdateAsset(
                    name: $0.name,
                    downloadURL: $0.browserDownloadURL,
                    byteCount: $0.size,
                    digest: $0.digest
                )
            }
        )
    }

    func download(
        _ asset: AppUpdateAsset,
        to directory: URL
    ) async throws -> URL {
        var request = URLRequest(url: asset.downloadURL)
        request.timeoutInterval = 120
        request.setValue("application/octet-stream", forHTTPHeaderField: "Accept")
        request.setValue("ClamAV-Studio-Updater", forHTTPHeaderField: "User-Agent")

        let (temporaryURL, response) = try await URLSession.shared.download(for: request)
        guard let httpResponse = response as? HTTPURLResponse,
              (200..<300).contains(httpResponse.statusCode) else {
            throw ClamAVError.commandFailed("The update download did not complete successfully.")
        }

        let attributes = try FileManager.default.attributesOfItem(atPath: temporaryURL.path)
        let downloadedSize = (attributes[.size] as? NSNumber)?.int64Value ?? 0
        if asset.byteCount > 0, downloadedSize != asset.byteCount {
            throw ClamAVError.commandFailed("The downloaded update size did not match GitHub.")
        }

        if let digest = asset.digest, !digest.isEmpty {
            let components = digest.split(separator: ":", maxSplits: 1).map(String.init)
            guard components.count == 2, components[0].lowercased() == "sha256" else {
                throw ClamAVError.commandFailed("GitHub returned an unsupported update digest.")
            }
            let actual = try FileDigest.sha256(of: temporaryURL)
            guard actual.caseInsensitiveCompare(components[1]) == .orderedSame else {
                throw ClamAVError.commandFailed("The update failed its SHA-256 integrity check.")
            }
        } else {
            throw ClamAVError.commandFailed(
                "GitHub did not provide a SHA-256 digest, so the update was not opened."
            )
        }

        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var destination = directory.appendingPathComponent(asset.name)
        if FileManager.default.fileExists(atPath: destination.path) {
            let stem = destination.deletingPathExtension().lastPathComponent
            destination = directory.appendingPathComponent(
                "\(stem)-\(Int(Date().timeIntervalSince1970)).\(destination.pathExtension)"
            )
        }
        try FileManager.default.moveItem(at: temporaryURL, to: destination)
        return destination
    }

    private func preferredDiskImage(
        in assets: [GitHubReleaseAsset]
    ) -> GitHubReleaseAsset? {
        let diskImages = assets.filter { $0.name.lowercased().hasSuffix(".dmg") }
        return diskImages.first {
            let name = $0.name.lowercased()
            return name.contains("arm64")
                || name.contains("aarch64")
                || name.contains("apple-silicon")
        }
    }
}

private struct GitHubReleaseResponse: Decodable {
    var tagName: String
    var name: String?
    var htmlURL: URL
    var body: String?
    var publishedAt: Date?
    var assets: [GitHubReleaseAsset]

    enum CodingKeys: String, CodingKey {
        case tagName = "tag_name"
        case name
        case htmlURL = "html_url"
        case body
        case publishedAt = "published_at"
        case assets
    }
}

private struct GitHubReleaseAsset: Decodable {
    var name: String
    var browserDownloadURL: URL
    var size: Int64
    var digest: String?

    enum CodingKeys: String, CodingKey {
        case name
        case browserDownloadURL = "browser_download_url"
        case size
        case digest
    }
}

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
        var trimmed = version.trimmingCharacters(in: .whitespacesAndNewlines)
        while let first = trimmed.first, first == "v" || first == "V" {
            trimmed.removeFirst()
        }
        return trimmed.split { !$0.isNumber }.compactMap { Int($0) }
    }
}
