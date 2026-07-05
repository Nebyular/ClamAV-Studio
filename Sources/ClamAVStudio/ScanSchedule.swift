import ClamAVCore
import Foundation

struct ScanSchedule: Codable, Identifiable, Equatable {
    var id: UUID
    var targetPath: String
    var profile: ScanProfile
    var backend: ScanBackend
    var recursive: Bool
    var intervalMinutes: Int
    var isEnabled: Bool
    var createdAt: Date
    var lastRunAt: Date?

    init(
        id: UUID = UUID(),
        targetPath: String,
        profile: ScanProfile,
        backend: ScanBackend,
        recursive: Bool,
        intervalMinutes: Int,
        isEnabled: Bool = true,
        createdAt: Date = Date(),
        lastRunAt: Date? = nil
    ) {
        self.id = id
        self.targetPath = targetPath
        self.profile = profile
        self.backend = backend
        self.recursive = recursive
        self.intervalMinutes = intervalMinutes
        self.isEnabled = isEnabled
        self.createdAt = createdAt
        self.lastRunAt = lastRunAt
    }

    var title: String {
        URL(fileURLWithPath: targetPath).lastPathComponent
    }

    var nextRunAt: Date {
        Calendar.current.date(
            byAdding: .minute,
            value: intervalMinutes,
            to: lastRunAt ?? createdAt
        ) ?? Date.distantFuture
    }

    func isDue(at date: Date) -> Bool {
        isEnabled && date >= nextRunAt
    }
}
