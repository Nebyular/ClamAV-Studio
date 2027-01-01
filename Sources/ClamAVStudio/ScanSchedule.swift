import ClamAVCore
import Foundation

enum ScheduleKind: String, Codable, CaseIterable, Identifiable {
    case interval
    case daily
    case weekly

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .interval: return "Repeating"
        case .daily: return "Daily"
        case .weekly: return "Weekly"
        }
    }
}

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
    // Added in 0.3. Optional so schedules saved by 0.2 still load.
    var kind: ScheduleKind?
    var hour: Int?
    var minute: Int?
    /// 1 = Sunday … 7 = Saturday, as in `Calendar`.
    var weekday: Int?
    var preset: ScanPreset?

    init(
        id: UUID = UUID(),
        targetPath: String,
        profile: ScanProfile,
        backend: ScanBackend,
        recursive: Bool,
        intervalMinutes: Int,
        isEnabled: Bool = true,
        createdAt: Date = Date(),
        lastRunAt: Date? = nil,
        kind: ScheduleKind = .interval,
        hour: Int? = nil,
        minute: Int? = nil,
        weekday: Int? = nil,
        preset: ScanPreset? = nil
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
        self.kind = kind
        self.hour = hour
        self.minute = minute
        self.weekday = weekday
        self.preset = preset
    }

    private enum CodingKeys: String, CodingKey {
        case id, targetPath, profile, backend, recursive, intervalMinutes, isEnabled, createdAt, lastRunAt
        case kind, hour, minute, weekday, preset, timing
    }

    private enum TimingKeys: String, CodingKey {
        case frequency, hour, minute, weekday, intervalMinutes
    }

    /// Tolerant decoding: an unknown value in one optional field must never
    /// make every schedule disappear. It also reads the schedule format of
    /// development builds that stored `kind` as the scan type and a `timing` block.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        targetPath = try container.decode(String.self, forKey: .targetPath)
        profile = (try? container.decode(ScanProfile.self, forKey: .profile)) ?? .balanced
        backend = (try? container.decode(ScanBackend.self, forKey: .backend)) ?? .engine
        recursive = (try? container.decode(Bool.self, forKey: .recursive)) ?? true
        intervalMinutes = (try? container.decode(Int.self, forKey: .intervalMinutes)) ?? 1440
        isEnabled = (try? container.decode(Bool.self, forKey: .isEnabled)) ?? true
        createdAt = (try? container.decode(Date.self, forKey: .createdAt)) ?? Date()
        lastRunAt = try? container.decodeIfPresent(Date.self, forKey: .lastRunAt)
        hour = try? container.decodeIfPresent(Int.self, forKey: .hour)
        minute = try? container.decodeIfPresent(Int.self, forKey: .minute)
        weekday = try? container.decodeIfPresent(Int.self, forKey: .weekday)
        preset = (try? container.decodeIfPresent(String.self, forKey: .preset)).flatMap { $0.flatMap(ScanPreset.init(rawValue:)) }

        let rawKind = (try? container.decodeIfPresent(String.self, forKey: .kind)) ?? nil
        kind = rawKind.flatMap(ScheduleKind.init(rawValue:))
        if kind == nil, preset == nil, let rawKind {
            // Development builds stored the scan type under "kind".
            preset = ScanPreset(rawValue: rawKind)
        }

        if let timing = try? container.nestedContainer(keyedBy: TimingKeys.self, forKey: .timing) {
            if let frequency = try? timing.decode(String.self, forKey: .frequency) {
                kind = ScheduleKind(rawValue: frequency) ?? kind
            }
            hour = (try? timing.decode(Int.self, forKey: .hour)) ?? hour
            minute = (try? timing.decode(Int.self, forKey: .minute)) ?? minute
            weekday = (try? timing.decode(Int.self, forKey: .weekday)) ?? weekday
            intervalMinutes = (try? timing.decode(Int.self, forKey: .intervalMinutes)) ?? intervalMinutes
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(targetPath, forKey: .targetPath)
        try container.encode(profile, forKey: .profile)
        try container.encode(backend, forKey: .backend)
        try container.encode(recursive, forKey: .recursive)
        try container.encode(intervalMinutes, forKey: .intervalMinutes)
        try container.encode(isEnabled, forKey: .isEnabled)
        try container.encode(createdAt, forKey: .createdAt)
        try container.encodeIfPresent(lastRunAt, forKey: .lastRunAt)
        try container.encodeIfPresent(kind, forKey: .kind)
        try container.encodeIfPresent(hour, forKey: .hour)
        try container.encodeIfPresent(minute, forKey: .minute)
        try container.encodeIfPresent(weekday, forKey: .weekday)
        try container.encodeIfPresent(preset, forKey: .preset)
    }

    var effectiveKind: ScheduleKind { kind ?? .interval }
    var effectivePreset: ScanPreset { preset ?? .custom }

    var title: String {
        switch effectivePreset {
        case .quick, .full:
            return effectivePreset.displayName
        case .custom:
            return URL(fileURLWithPath: targetPath).lastPathComponent
        }
    }

    /// e.g. "Every 6 hours", "Daily at 2:00 AM", "Mondays at 9:30 AM".
    var cadenceDescription: String {
        switch effectiveKind {
        case .interval:
            return "Every \(Self.intervalText(minutes: intervalMinutes))"
        case .daily:
            return "Every day at \(timeText)"
        case .weekly:
            let symbols = Calendar.current.weekdaySymbols
            let index = max(1, min(7, weekday ?? 2)) - 1
            return "\(symbols[index])s at \(timeText)"
        }
    }

    var timeText: String {
        var components = DateComponents()
        components.hour = hour ?? 2
        components.minute = minute ?? 0
        let date = Calendar.current.date(from: components) ?? Date()
        return date.formatted(date: .omitted, time: .shortened)
    }

    static func intervalText(minutes: Int) -> String {
        if minutes % (24 * 60) == 0 {
            let days = minutes / (24 * 60)
            return days == 1 ? "day" : "\(days) days"
        }
        if minutes % 60 == 0 {
            let hours = minutes / 60
            return hours == 1 ? "hour" : "\(hours) hours"
        }
        return minutes == 1 ? "minute" : "\(minutes) minutes"
    }

    var nextRunAt: Date {
        let anchor = lastRunAt ?? createdAt
        let calendar = Calendar.current
        switch effectiveKind {
        case .interval:
            return calendar.date(byAdding: .minute, value: intervalMinutes, to: anchor) ?? .distantFuture
        case .daily:
            var components = DateComponents()
            components.hour = hour ?? 2
            components.minute = minute ?? 0
            return calendar.nextDate(after: anchor, matching: components, matchingPolicy: .nextTime) ?? .distantFuture
        case .weekly:
            var components = DateComponents()
            components.weekday = weekday ?? 2
            components.hour = hour ?? 2
            components.minute = minute ?? 0
            return calendar.nextDate(after: anchor, matching: components, matchingPolicy: .nextTime) ?? .distantFuture
        }
    }

    /// Due when the next run time has passed. A run missed while the Mac was
    /// asleep or the app was closed happens once on the next check.
    func isDue(at date: Date) -> Bool {
        isEnabled && date >= nextRunAt
    }
}
