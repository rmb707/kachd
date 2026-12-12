import SwiftUI
import UserNotifications
#if os(iOS)
import UIKit
#else
import AppKit
#endif

// Push is opt-in per origin, account and login. Never persist an APNs token or
// route using a URL, sender name or conversation supplied by the notification.
@MainActor final class NativePush: ObservableObject {
    static let shared = NativePush()
    struct Tap: Equatable {
        let device: UUID
        let notification: UUID
    }
    private struct Registration: Decodable {
        let id: UUID
        let platform: String
        let environment: String
    }
    #if os(iOS)
    private let platform = "ios"
    #else
    private let platform = "macos"
    #endif
    private var environment: String? {
        switch Bundle.main.object(forInfoDictionaryKey: "KACHD_APNS_ENVIRONMENT") as? String {
        case "development": return "sandbox"
        case "production": return "production"
        default: return nil
        }
    }
    private let defaults = UserDefaults.standard
    private let ownerKey = "push.owner"
    private let deviceKey = "push.device"
    private let removalKey = "push.remove"
    private let center = UNUserNotificationCenter.current()
    private weak var engine: KachdEngine?
    private var revision = UUID()
    private var registration: Task<Void, Never>?
    private var timeout: Task<Void, Never>?
    @Published private(set) var available = false
    @Published private(set) var enabled = false
    @Published private(set) var busy = false
    @Published private(set) var detail = "Checking push availability…"
    @Published private(set) var retry = false
    @Published private(set) var blocked = false
    @Published var tap: Tap?

    func accepts(_ event: Tap, for engine: KachdEngine) -> Bool {
        guard let binding = engine.pushBinding, defaults.string(forKey: ownerKey) == binding,
              let device = defaults.string(forKey: deviceKey) else { return false }
        return UUID(uuidString: device) == event.device
    }

    func forget() {
        revision = UUID()
        timeout?.cancel()
        registration?.cancel()
        engine = nil
        if defaults.string(forKey: ownerKey) != nil {
            #if os(iOS)
            UIApplication.shared.unregisterForRemoteNotifications()
            #else
            NSApplication.shared.unregisterForRemoteNotifications()
            #endif
            center.removeAllDeliveredNotifications()
            center.removeAllPendingNotificationRequests()
        }
        for key in [ownerKey, deviceKey, removalKey] { defaults.removeObject(forKey: key) }
        tap = nil
        available = false; enabled = false; busy = false; retry = false; blocked = false
        detail = "Push notifications are off."
    }

    func sync(_ engine: KachdEngine, choice: Bool? = nil) async {
        guard let binding = engine.pushBinding, !busy else { return }
        if let owner = defaults.string(forKey: ownerKey), owner != binding { forget() }
        self.engine = engine
        enabled = defaults.string(forKey: ownerKey) == binding
        let id = UUID()
        revision = id
        busy = true; retry = false; blocked = false
        var waitingForToken = false
        defer { if revision == id && !waitingForToken { busy = false } }
        do {
            if choice == false && enabled {
                // Close the delegate gate before suspending. A late APNs callback
                // must not queue a fresh POST behind this removal.
                available = false
                timeout?.cancel()
                // Finish any in-flight POST before removing the registration.
                await registration?.value
                guard revision == id, binding == engine.pushBinding else { return }
                forget()
                self.engine = engine; revision = id; busy = true
                defaults.set(binding, forKey: removalKey)
            }
            if defaults.string(forKey: removalKey) == binding {
                try await engine.rest("/api/v1/push/devices/current", method: "DELETE")
                guard revision == id else { return }
                defaults.removeObject(forKey: removalKey)
            }
            available = false
            guard engine.bootstrap?.capabilities.nativePush == true else {
                detail = "Push is unavailable on this server. Alerts stay in the app."
                return
            }
            guard let environment else {
                detail = "This build is not configured for Apple push."
                return
            }
            let providers = try await engine.rest("/api/v1/push/capabilities?apnsEnvironment=\(environment)")
            guard revision == id, binding == engine.pushBinding else { return }
            guard try providers[platform]?.decode(Bool.self) == true else {
                detail = "Apple push is unavailable for this build on this server."
                return
            }
            available = true
            guard enabled || choice == true else {
                detail = "Use Apple push for generic alerts without message previews."
                return
            }
            if choice == true {
                _ = try await center.requestAuthorization(options: [.alert, .sound])
                guard revision == id, binding == engine.pushBinding else { return }
                defaults.set(binding, forKey: ownerKey)
                enabled = true
            }
            let settings = await center.notificationSettings()
            guard revision == id, binding == engine.pushBinding else { return }
            guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else {
                blocked = true
                detail = "Notifications are blocked in system settings."
                if defaults.string(forKey: deviceKey) != nil {
                    try await engine.rest("/api/v1/push/devices/current", method: "DELETE")
                    guard revision == id else { return }
                    defaults.removeObject(forKey: deviceKey)
                    center.removeAllDeliveredNotifications()
                }
                return
            }
            detail = "Registering this device…"
            waitingForToken = true
            timeout?.cancel()
            timeout = Task {
                do { try await Task.sleep(for: .seconds(20)) } catch { return }
                if revision == id { failed() }
            }
            #if os(iOS)
            UIApplication.shared.registerForRemoteNotifications()
            #else
            NSApplication.shared.registerForRemoteNotifications()
            #endif
        } catch {
            guard revision == id else { return }
            retry = true
            detail = defaults.string(forKey: removalKey) == binding
                ? "Off locally. Try again to remove the server registration."
                : "Could not verify push availability."
        }
    }

    func failed() {
        guard enabled, available, !blocked else { return }
        timeout?.cancel(); busy = false; retry = true
        detail = "Could not register for Apple push."
    }

    private func register(_ data: Data, engine: KachdEngine, environment: String) async throws -> UUID {
        let payload = ["platform": platform, "environment": environment,
                       "token": data.map { String(format: "%02x", $0) }.joined(),
                       "timeZone": TimeZone.current.identifier]
        let device: Registration = try await engine.rest("/api/v1/push/devices", method: "POST",
            body: JSONEncoder().encode(payload)).decode()
        guard device.platform == platform, device.environment == environment else {
            throw ClientFailure("The server returned an unexpected push registration.")
        }
        return device.id
    }

    func received(_ data: Data) {
        guard enabled, available, !blocked, let engine, let binding = engine.pushBinding,
              defaults.string(forKey: ownerKey) == binding, let environment, !data.isEmpty else { return }
        timeout?.cancel()
        let id = revision
        let previous = registration
        busy = true
        registration = Task {
            await previous?.value
            guard revision == id, engine.pushBinding == binding, !Task.isCancelled else { return }
            defer { if revision == id { busy = false } }
            do {
                let device = try await register(data, engine: engine, environment: environment)
                guard revision == id, engine.pushBinding == binding else { return }
                defaults.set(device.uuidString, forKey: deviceKey)
                detail = "Private alerts are on for this account."
                retry = false
            } catch { if revision == id { failed() } }
        }
    }
}

final class PushDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let info = response.notification.request.content.userInfo
        guard response.actionIdentifier == UNNotificationDefaultActionIdentifier,
              let d = info["deviceId"] as? String, let device = UUID(uuidString: d),
              let n = info["notificationId"] as? String, let notification = UUID(uuidString: n) else {
            completionHandler(); return
        }
        Task { @MainActor in
            NativePush.shared.tap = .init(device: device, notification: notification)
            completionHandler()
        }
    }
}

#if os(iOS)
extension PushDelegate: UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }
    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        NativePush.shared.received(token)
    }
    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        NativePush.shared.failed()
    }
}
#else
extension PushDelegate: NSApplicationDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        UNUserNotificationCenter.current().delegate = self
    }
    func application(_ application: NSApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        NativePush.shared.received(token)
    }
    func application(_ application: NSApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        NativePush.shared.failed()
    }
}
#endif

#if DEBUG && os(iOS) && targetEnvironment(simulator) && KACHD_LOCAL_ALERT_QA
// Explicit simulator-only QA. No remote provider, real session, device row,
// unread inbox item, system presentation and notification response delegate.
extension NativePush {
    func allowsLocalTest(_ engine: KachdEngine) -> Bool {
        Bundle.main.bundleIdentifier == "com.kachd.pushqa" && engine.origin == "http://127.0.0.1:18665"
            && engine.bootstrap?.capabilities.nativePush == false && environment == nil
    }

    func scheduleLocalTest(_ engine: KachdEngine) async throws {
        guard !busy, allowsLocalTest(engine), let binding = engine.pushBinding else { return }
        let id = revision
        busy = true
        defer { if revision == id { busy = false } }
        let items: [NotificationItem] = try await engine.rest("/api/v1/notifications?unread=true&limit=1").rows("items")
        guard let item = items.first else { throw ClientFailure("Create an unread local alert first.") }
        guard try await center.requestAuthorization(options: [.alert, .sound]) else {
            throw ClientFailure("Allow notifications in Settings to run this local test.")
        }
        guard revision == id, engine.pushBinding == binding, allowsLocalTest(engine) else { return }
        let device = try await register(KeychainStore.randomBytes(), engine: engine, environment: "sandbox")
        guard revision == id, engine.pushBinding == binding else { return }
        defaults.set(binding, forKey: ownerKey)
        defaults.set(device.uuidString, forKey: deviceKey)
        enabled = true
        let content = UNMutableNotificationContent()
        content.title = "Kachd"
        content.body = "New activity. Open Kachd to view it."
        content.userInfo = ["notificationId": item.id, "deviceId": device.uuidString.lowercased()]
        try await center.add(UNNotificationRequest(identifier: item.id, content: content,
            trigger: UNTimeIntervalNotificationTrigger(timeInterval: 12, repeats: false)))
    }
}
#endif
