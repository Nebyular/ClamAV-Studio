import Foundation
import UserNotifications

struct ScheduledNotificationPayload {
    var title: String
    var body: String
    var route: NotificationRoute

    init?(arguments: [String]) {
        guard arguments.contains("--deliver-scheduled-notification"),
              let title = Self.value(after: "--notification-title", in: arguments),
              let body = Self.value(after: "--notification-body", in: arguments) else {
            return nil
        }

        self.title = String(title.prefix(160))
        self.body = String(body.prefix(1_000))
        self.route = Self.value(after: "--notification-route", in: arguments)
            .flatMap(NotificationRoute.init(rawValue:))
            ?? .scanResults
    }

    private static func value(after flag: String, in arguments: [String]) -> String? {
        guard let index = arguments.firstIndex(of: flag) else { return nil }
        let valueIndex = arguments.index(after: index)
        guard valueIndex < arguments.endIndex else { return nil }
        return arguments[valueIndex]
    }
}

enum ScheduledNotificationRelay {
    // Scheduled scans run in the bundled CLI, but notifications must be submitted
    // by the app executable so macOS attributes them to ClamAV Studio.
    static func deliver(_ payload: ScheduledNotificationPayload) async -> String? {
        NotificationPresenter.shared.configure()

        let content = UNMutableNotificationContent()
        content.title = payload.title
        content.body = payload.body
        content.sound = .default
        content.userInfo = ["route": payload.route.rawValue]
        if payload.route == .scanResults || payload.route == .quarantine {
            content.categoryIdentifier = "SCAN_RESULT"
        }

        return await withCheckedContinuation { continuation in
            UNUserNotificationCenter.current().add(
                UNNotificationRequest(
                    identifier: UUID().uuidString,
                    content: content,
                    trigger: nil
                )
            ) { error in
                continuation.resume(returning: error?.localizedDescription)
            }
        }
    }
}
