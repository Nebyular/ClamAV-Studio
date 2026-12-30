import Foundation
import UserNotifications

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

enum NotificationEvent: String, CaseIterable {
    case malware
    case failure
    case scanStarted
    case scanCompleted
    case definitionUpdate
    case engineUpdate
    case appUpdate

    var defaultsKey: String {
        "notifications.\(rawValue)"
    }

    var defaultEnabled: Bool {
        // A notification for every scan start is noise; the window already shows it.
        self != .scanStarted
    }
}

enum NotificationRoute: String {
    case scanResults
    case quarantine
    case settings
}

final class NotificationPresenter: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotificationPresenter()

    var responseHandler: (@Sendable (NotificationRoute) -> Void)?
    var volumeScanHandler: (@Sendable (String) -> Void)?

    static let volumeCategory = "VOLUME_MOUNTED"

    private override init() {}

    func configure() {
        let viewResults = UNNotificationAction(
            identifier: "VIEW_RESULTS",
            title: "View Results",
            options: [.foreground]
        )
        let openQuarantine = UNNotificationAction(
            identifier: "OPEN_QUARANTINE",
            title: "Open Quarantine",
            options: [.foreground]
        )
        let scanCategory = UNNotificationCategory(
            identifier: "SCAN_RESULT",
            actions: [viewResults, openQuarantine],
            intentIdentifiers: []
        )
        let scanVolume = UNNotificationAction(
            identifier: "SCAN_VOLUME",
            title: "Scan Drive",
            options: [.foreground]
        )
        let volumeCategory = UNNotificationCategory(
            identifier: Self.volumeCategory,
            actions: [scanVolume],
            intentIdentifiers: []
        )
        UNUserNotificationCenter.current().setNotificationCategories([scanCategory, volumeCategory])
        UNUserNotificationCenter.current().delegate = self
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound, .badge])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let userInfo = response.notification.request.content.userInfo
        if let volumePath = userInfo["volumePath"] as? String {
            if response.actionIdentifier == "SCAN_VOLUME" || response.actionIdentifier == UNNotificationDefaultActionIdentifier {
                volumeScanHandler?(volumePath)
            }
            completionHandler()
            return
        }

        let route: NotificationRoute
        switch response.actionIdentifier {
        case "OPEN_QUARANTINE":
            route = .quarantine
        case "VIEW_RESULTS":
            route = .scanResults
        default:
            let raw = response.notification.request.content.userInfo["route"] as? String
            route = raw.flatMap(NotificationRoute.init(rawValue:)) ?? .scanResults
        }
        responseHandler?(route)
        completionHandler()
    }
}
