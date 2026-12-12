import Foundation
import SwiftUI
import CryptoKit
import KachdCoreFFI
import LiveKit
import AVFoundation
#if os(iOS)
import UIKit
#endif

struct WireKey: CodingKey {
    var stringValue: String
    var intValue: Int? { nil }
    init(_ value: String) { stringValue = value }
    init?(stringValue: String) { self.init(stringValue) }
    init?(intValue: Int) { return nil }
}

enum JSONValue: Codable, Equatable, Sendable {
    case null, bool(Bool), string(String), unsigned(UInt64), signed(Int64), number(Double)
    case array([JSONValue]), object([String: JSONValue])

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode(UInt64.self) { self = .unsigned(v) }
        else if let v = try? c.decode(Int64.self) { self = .signed(v) }
        else if let v = try? c.decode(Double.self) { self = .number(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case let .bool(v): try c.encode(v)
        case let .string(v): try c.encode(v)
        case let .unsigned(v): try c.encode(v)
        case let .signed(v): try c.encode(v)
        case let .number(v): try c.encode(v)
        case let .array(v): try c.encode(v)
        case let .object(v): try c.encode(v)
        }
    }

    subscript(_ key: String) -> JSONValue? {
        if case let .object(values) = self { return values[key] }
        return nil
    }

    func decode<T: Decodable>(_ type: T.Type = T.self) throws -> T {
        try JSONDecoder().decode(type, from: JSONEncoder().encode(self))
    }

    func rows<T: Decodable>(_ key: String) throws -> [T] {
        try (self[key] ?? self["items"] ?? self).decode()
    }
}

private struct SessionRejected: LocalizedError {
    var errorDescription: String? { "Your session has expired. Please sign in again." }
}

private struct ApiEnvelope: Decodable {
    struct Failure: Decodable { let code: String; let message: String }
    let ok: Bool
    let data: JSONValue?
    let error: Failure?

    static func unpack(_ bytes: Data) throws -> JSONValue {
        let result = try JSONDecoder().decode(Self.self, from: bytes)
        guard result.ok else {
            if result.error?.code == "unauthorized" { throw SessionRejected() }
            throw ClientFailure(result.error?.message ?? "The server declined the request.")
        }
        return result.data ?? .null
    }
}

private actor RustBridge {
    private var generation = UUID()

    func reset(_ id: UUID) { generation = id }
    func call(_ input: Data, generation id: UUID) throws -> JSONValue {
        guard id == generation else { throw CancellationError() }
        return try input.withUnsafeBytes { bytes in
            var length = 0
            guard let result = kachd_ffi_call(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &length) else {
                throw ClientFailure("The shared engine returned an empty response.")
            }
            defer { kachd_ffi_free(result, length) }
            return try ApiEnvelope.unpack(Data(bytes: result, count: length))
        }
    }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

@MainActor
final class KachdEngine: ObservableObject {
    @Published var bootstrap: BootstrapResponse?
    @Published private(set) var restorePending = false
    @Published private(set) var restoring = false
    @Published var error: String? {
        didSet { if error != nil { errorFeedback += 1 } }
    }
    @Published private(set) var errorFeedback = 0
    @Published private(set) var realtimeConnected = false
    @Published private(set) var voiceFeedback = 0
    @Published private(set) var deafened = false
    @Published var revision = 0
    @Published var activeCall: DmCallInfo?
    @Published var voiceChannel: ChannelInfo?
    @Published private(set) var audioConnected = false
    @Published private(set) var microphoneOn = false
    @Published private(set) var audioError: String?
    private(set) lazy var video: CallVideo = {
        let video = CallVideo()
        video.presenceChanged = { [weak self] room in
            self?.perform { [weak self] in
                guard let self, self.room === room, case let .channel(id) = self.audioTarget else { return }
                try await self.updateVoiceMute(id, muted: !self.microphoneOn, deafened: self.deafened)
            }
        }
        return video
    }()
    private var room: Room?
    private lazy var audioDelegate = AudioRoomDelegate { [weak self] room in
        guard let self, self.room === room else { return }
        if room.connectionState == .disconnected {
            self.room = nil
            self.audioConnected = false; self.microphoneOn = false
            self.audioError = "Call disconnected. Try again."
            Task { @MainActor in
                if self.room == nil { await self.video.detach() }
            }
            return
        }
        self.video.refresh(room)
        self.applyDeafen(to: room)
    }
    private var audioRequest = UUID()
    @Published var origin = UserDefaults.standard.string(forKey: "serverOrigin") ?? KachdEngine.defaultOrigin
    @Published private(set) var recentOrigins = UserDefaults.standard.stringArray(forKey: "recentServerOrigins") ?? []
    private(set) var choosingServer = false
    private var token: String?
    private var generation = UUID()
    private var polling: Task<Void, Never>?
    private let bridge = RustBridge()
    private let http: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        return URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
    }()
    #if os(macOS)
    static let platform = "macos"
    @MainActor static var deviceName: String {
        let name = (Host.current().localizedName ?? ProcessInfo.processInfo.hostName).trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? "Mac" : String(name.prefix(80))
    }
    #else
    static let platform = "ios"
    @MainActor static var deviceName: String {
        let name = UIDevice.current.name.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? "iPhone" : String(name.prefix(80))
    }
    #endif

    enum AudioTarget: Hashable {
        case channel(String), call(String)

        var request: LiveKitTokenRequest {
            switch self {
            case let .channel(id): LiveKitTokenRequest(roomKind: "channel", targetId: id)
            case let .call(id): LiveKitTokenRequest(roomKind: "dm_call", targetId: id)
            }
        }
    }

    var audioTarget: AudioTarget? {
        if let call = activeCall, call.status == "active" || call.initiatedBy == bootstrap?.user.id {
            return .call(call.id)
        }
        return voiceChannel.map { .channel($0.id) }
    }

    func connectAudio(_ target: AudioTarget?) async {
        let request = UUID()
        audioRequest = request
        let previous = room
        room = nil
        audioConnected = false
        microphoneOn = false
        if target == nil { deafened = false }
        audioError = nil
        await video.detach()
        await previous?.disconnect()
        guard let target, request == audioRequest, !Task.isCancelled else { return }

        let next = Room(delegate: audioDelegate)
        do {
            let access: LiveKitTokenResponse = try await rest("/api/v1/livekit/token", method: "POST",
                body: JSONEncoder().encode(target.request)).decode()
            guard request == audioRequest, !Task.isCancelled else { return }
            try await next.connect(url: access.url, token: access.token)
            guard request == audioRequest, !Task.isCancelled else { await next.disconnect(); return }
            if case let .channel(id) = target {
                try await updateVoiceMute(id, muted: true, deafened: deafened)
            }
            guard request == audioRequest, !Task.isCancelled else { await next.disconnect(); return }
            guard next.connectionState == .connected else { throw ClientFailure("The call disconnected.") }
            room = next
            video.attach(next)
            applyDeafen(to: next)
            audioConnected = true
        } catch {
            await next.disconnect()
            if request == audioRequest && !Task.isCancelled { audioError = error.localizedDescription }
        }
    }

    func setMicrophone(_ enabled: Bool) async throws {
        guard let room else { return }
        if enabled, !(await AVCaptureDevice.requestAccess(for: .audio)) {
            throw ClientFailure("Allow microphone access in system settings to speak.")
        }
        guard self.room === room, let target = audioTarget, !Task.isCancelled else { return }
        try await room.localParticipant.setMicrophone(enabled: enabled)
        guard self.room === room else { return }
        if case let .channel(id) = target {
            do { try await updateVoiceMute(id, muted: !enabled, deafened: deafened) }
            catch {
                if enabled { _ = try? await room.localParticipant.setMicrophone(enabled: false) }
                if self.room === room { microphoneOn = false }
                throw error
            }
        }
        if self.room === room { microphoneOn = enabled }
    }

    func toggleVoiceChannel(_ channel: ChannelInfo) async throws {
        let wasJoined = voiceChannel?.id == channel.id
        if let previous = voiceChannel {
            voiceChannel = nil
            if audioTarget == nil { await connectAudio(nil) }
            try await mutate(.leaveVoiceChannel(channelId: previous.id))
        }
        guard !wasJoined else { return }
        try await updateVoiceMute(channel.id, muted: true, deafened: deafened)
        voiceChannel = channel
        voiceFeedback += 1
        revision += 1
    }

    func setDeafened(_ enabled: Bool) async throws {
        guard let room, let target = audioTarget else { return }
        let previous = deafened
        deafened = enabled
        applyDeafen(to: room)
        if case let .channel(id) = target {
            do { try await updateVoiceMute(id, muted: !microphoneOn, deafened: enabled) }
            catch {
                if self.room === room {
                    deafened = previous
                    applyDeafen(to: room)
                }
                throw error
            }
        }
    }

    private func applyDeafen(to room: Room) {
        for participant in room.remoteParticipants.values {
            for publication in participant.audioTracks {
                (publication.track as? RemoteAudioTrack)?.volume = deafened ? 0 : 1
            }
        }
    }

    private func updateVoiceMute(_ id: String, muted: Bool, deafened: Bool) async throws {
        try await rest("/api/v1/voice/\(id)/join", method: "POST",
                       body: JSONEncoder().encode(VoiceJoinRequest(muted: muted, deafened: deafened, videoEnabled: audioTarget == .channel(id) && video.broadcasting)))
    }

    static let localOrigin = "http://127.0.0.1:8080"

    private static var defaultOrigin: String {
        if let value = Bundle.main.object(forInfoDictionaryKey: "KACHD_DEFAULT_SERVER_URL") as? String,
           let origin = try? canonical(value) { return origin }
        #if DEBUG
        return localOrigin
        #else
        return ""
        #endif
    }

    static func canonical(_ input: String) throws -> String {
        var input = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if !input.contains("://") {
            let host = input.split(separator: ":", maxSplits: 1).first?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            #if DEBUG
            let scheme = ["localhost", "127.0.0.1"].contains(host ?? "") ? "http" : "https"
            #else
            let scheme = "https"
            #endif
            input = scheme + "://" + input
        }
        let authority = input.components(separatedBy: "://").dropFirst().joined(separator: "://")
        let hostAndPort = authority.hasSuffix("/") ? String(authority.dropLast()) : authority
        guard !hostAndPort.hasSuffix(":"),
              !input.contains(where: { $0.isWhitespace || "@%\\".contains($0) }),
              var parts = URLComponents(string: input), let scheme = parts.scheme?.lowercased(),
              let host = parts.host?.lowercased(), !host.isEmpty,
              host.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || [45, 46, 58, 91, 93].contains($0) }),
              parts.user == nil,
              parts.password == nil, parts.query == nil, parts.fragment == nil,
              ["", "/"].contains(parts.path), (1...65535).contains(parts.port ?? 443)
        else { throw ClientFailure("Enter a server origin without a path or credentials.") }
        #if DEBUG
        let local = scheme == "http" && ["localhost", "127.0.0.1"].contains(host)
        #else
        let local = false
        #endif
        guard scheme == "https" || local else { throw ClientFailure("Enter an HTTPS server origin.") }
        parts.scheme = scheme; parts.host = host; parts.path = ""
        if parts.port == (local ? 80 : 443) { parts.port = nil }
        guard let value = parts.string else { throw ClientFailure("Invalid server origin.") }
        return value
    }

    func start() async {
        guard !restoring, bootstrap == nil else { return }
        restoring = true
        defer { restoring = false }
        await bridge.reset(generation)
        guard let url = try? Self.canonical(origin) else { return }
        do {
            if UserDefaults.standard.dictionary(forKey: deletionMarker(url)) != nil {
                try await configure(url)
            }
            guard let saved = try KeychainStore.read(url, "session") else {
                NativePush.shared.forget()
                restorePending = false
                return
            }
            try await configure(url)
            do {
                try await restore(saved, url)
            } catch is SessionRejected {
                try KeychainStore.removeToken(url)
                NativePush.shared.forget()
            }
            restorePending = false
        } catch {
            // A network or Keychain error is not a revocation. Keep the pending
            // tap, but never render account data before a verified bootstrap.
            restorePending = true
        }
    }

    func forgetSavedLogin() throws {
        guard restorePending, !restoring, bootstrap == nil else { return }
        try KeychainStore.removeToken(Self.canonical(origin))
        NativePush.shared.forget()
        restorePending = false
    }

    func perform(_ work: @escaping @MainActor () async throws -> Void) {
        Task { await run(work) }
    }

    func run(_ work: @MainActor () async throws -> Void) async {
        let id = generation
        do { try await work() }
        catch is CancellationError { }
        catch { if id == generation { self.error = error.localizedDescription } }
    }

    @discardableResult func call(_ command: Command) async throws -> JSONValue {
        let id = generation
        try Task.checkCancellation()
        let result = try await bridge.call(JSONEncoder().encode(command), generation: id)
        guard id == generation else { throw CancellationError() }
        return result
    }

    @discardableResult func platformCall(_ op: String, fields: [String: JSONValue] = [:]) async throws -> JSONValue {
        let id = generation
        try Task.checkCancellation()
        let result = try await bridge.call(JSONEncoder().encode(fields.merging(["op": .string(op)]) { _, op in op }), generation: id)
        guard id == generation else { throw CancellationError() }
        return result
    }

    func subscribe(channel: String, enabled: Bool = true) async throws {
        if enabled { try await call(.connectRealtime) }
        try await platformCall("send_realtime", fields: ["frame": .object([
            "type": .string(enabled ? "subscribe" : "unsubscribe"),
            "channel_ids": .array([.string(channel)]),
            "community_ids": .array([]), "conversation_ids": .array([])
        ])])
    }

    @discardableResult func syncPrivateInbox(conversation: String? = nil) async throws -> Int64 {
        _ = conversation
        _ = try await call(.mlsSyncInbox)
        return 0
    }

    func refresh() { revision += 1 }

    func mutate(_ command: Command) async throws {
        try await call(command)
        revision += 1
    }

    func discover(_ url: String) async throws -> InstanceDescriptor {
        let base = try Self.canonical(url)
        let descriptor: InstanceDescriptor = try await call(.discoverInstance(baseUrl: base)).decode()
        guard try Self.canonical(descriptor.canonicalOrigin) == base else {
            throw ClientFailure("Enter the server's canonical origin: \(descriptor.canonicalOrigin)")
        }
        remember(base)
        return descriptor
    }

    private func remember(_ base: String) {
        recentOrigins = Array(([base] + recentOrigins.filter { $0 != base }).prefix(5))
        UserDefaults.standard.set(recentOrigins, forKey: "recentServerOrigins")
    }

    func configure(_ url: String) async throws {
        let base = try Self.canonical(url)
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let digest = SHA256.hash(data: Data(base.utf8)).map { String(format: "%02x", $0) }.joined()
        let directory = root.appendingPathComponent("Kachd/\(digest)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try await call(.configureInstance(baseUrl: base, storageDir: directory.path, storageKeyB64: KeychainStore.storageKey(base)))
        try await finishPendingDeletion(base)
    }

    private func deletionMarker(_ base: String) -> String { "deletedAccount:" + base }

    var pushBinding: String? {
        guard let token, let account = bootstrap?.user.id else { return nil }
        return tokenFingerprint("\(origin)\n\(account)\n\(token)")
    }

    private func tokenFingerprint(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func finishPendingDeletion(_ base: String) async throws {
        let key = deletionMarker(base)
        guard let marker = UserDefaults.standard.dictionary(forKey: key),
              let account = marker["account"] as? String, let fingerprint = marker["sessionHash"] as? String else { return }
        try await call(.forgetLocalAccount(accountId: account))
        if let saved = try KeychainStore.read(base, "session"), tokenFingerprint(saved) == fingerprint {
            try KeychainStore.removeToken(base)
        }
        UserDefaults.standard.removeObject(forKey: key)
    }

    func deleteAccount(confirming username: String) async throws {
        guard let account = bootstrap?.user, let saved = token else { throw ClientFailure("Sign in to continue.") }
        let base = origin
        try await rest("/api/v1/account", method: "DELETE", body: JSONEncoder().encode(["confirmUsername": username]))
        NativePush.shared.forget()
        UserDefaults.standard.set(["account": account.id, "sessionHash": tokenFingerprint(saved)], forKey: deletionMarker(base))
        polling?.cancel()
        realtimeConnected = false
        token = nil
        bootstrap = nil
        voiceChannel = nil
        activeCall = nil
        generation = UUID()
        await bridge.reset(generation)
        await connectAudio(nil)
        do { try await finishPendingDeletion(base) }
        catch { self.error = "Your account was deleted. This device will retry local cleanup the next time it opens this server." }
    }

    func login(_ command: Command, at base: String) async throws {
        try await configure(base)
        let session: AuthSessionResponse = try await call(command).decode()
        let account: BootstrapResponse = try await call(.bootstrap).decode()
        try finish(session.token, base, account)
    }

    func restore(_ saved: String, _ base: String) async throws {
        let account: BootstrapResponse = try await call(.restoreSession(baseUrl: base, token: saved)).decode()
        try finish(saved, base, account)
    }

    private func finish(_ saved: String, _ base: String, _ account: BootstrapResponse) throws {
        guard try Self.canonical(account.canonicalOrigin) == base else { throw ClientFailure("The server origin changed.") }
        try KeychainStore.write(saved, base, "session")
        origin = base; token = saved; bootstrap = account; choosingServer = false
        remember(base)
        UserDefaults.standard.set(base, forKey: "serverOrigin")
        polling?.cancel()
        guard account.capabilities.websocketRealtime else { return }
        polling = Task {
            var lastPing = Date.distantPast
            var lastReply = Date.distantPast
            var heartbeat: Int64 = 0
            while !Task.isCancelled {
                do {
                    let now = Date.now
                    if now.timeIntervalSince(lastPing) >= 5 {
                        lastPing = now
                        try await call(.connectRealtime)
                        heartbeat = Int64(now.timeIntervalSince1970 * 1_000)
                        try await platformCall("send_realtime", fields: [
                            "frame": .object(["type": .string("ping"), "ts": .signed(heartbeat)])
                        ])
                    }
                    let data = try await call(.drainRealtimeEvents)
                    let events: [JSONValue] = try data.rows("events")
                    for event in events {
                        let type = try? event["type"]?.decode(String.self)
                        if type == "ready" || (type == "pong" && (try? event["ts"]?.decode(Int64.self)) == heartbeat) {
                            lastReply = now
                        }
                        if (try? event["code"]?.decode(String.self)) == "realtime_unauthorized" {
                            lastReply = .distantPast
                        }
                    }
                    let connected = now.timeIntervalSince(lastReply) < 8
                    if realtimeConnected != connected {
                        realtimeConnected = connected
                        if connected && account.capabilities.dmCalls {
                            let calls: [DmCallInfo]? = try? await rest("/api/v1/dm-calls").rows("calls")
                            if let calls, !Task.isCancelled {
                                activeCall = calls.first { $0.status == "active" || $0.status == "ringing" }
                            }
                        }
                    }
                    for event in events {
                        if let item = event["call"], let call = try? item.decode(DmCallInfo.self) {
                            if ["active", "ringing"].contains(call.status) { activeCall = call }
                            else if activeCall?.id == call.id { activeCall = nil }
                        }
                    }
                    if events.contains(where: { event in
                        let type = try? event["type"]?.decode(String.self)
                        return !["pong", "typing_started", "error"].contains(type ?? "")
                    }) { revision += 1 }
                } catch is CancellationError { return }
                catch {
                    lastReply = .distantPast
                    if realtimeConnected { realtimeConnected = false }
                }
                try? await Task.sleep(for: .milliseconds(350))
            }
        }
    }

    func signOut(chooseServer: Bool = false) async throws {
        NativePush.shared.forget()
        polling?.cancel()
        realtimeConnected = false
        await connectAudio(nil)
        if let voiceChannel { _ = try? await call(.leaveVoiceChannel(channelId: voiceChannel.id)) }
        if let activeCall, audioTarget == .call(activeCall.id) { _ = try? await call(.endDmCall(callId: activeCall.id)) }
        var revocationFailed = false
        do { try await call(.logout) }
        catch is CancellationError { throw CancellationError() }
        catch { revocationFailed = true }
        try KeychainStore.removeToken(origin)
        generation = UUID()
        await bridge.reset(generation)
        choosingServer = chooseServer
        token = nil; bootstrap = nil; activeCall = nil; voiceChannel = nil
        if revocationFailed { error = "You signed out on this device. The server could not confirm session revocation." }
    }

    // Routes in the architecture that have no FfiCommand yet use the same scoped session.
    @discardableResult func rest(_ path: String, method: String = "GET", body: Data? = nil, publicOrigin: String? = nil) async throws -> JSONValue {
        let id = generation
        let base = try Self.canonical(publicOrigin ?? origin)
        guard path.hasPrefix("/api/v1/") || (publicOrigin == nil && path == "/api/secure/v1/device-lists"),
              let url = URL(string: base + path) else { throw ClientFailure("Invalid API route.") }
        var request = URLRequest(url: url)
        request.httpMethod = method
        if path.hasPrefix("/api/v1/push/") { request.timeoutInterval = 12 }
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if publicOrigin == nil {
            guard let token else { throw ClientFailure("Sign in to continue.") }
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        let (bytes, response) = try await http.data(for: request)
        guard id == generation else { throw CancellationError() }
        if (response as? HTTPURLResponse)?.statusCode == 204 { return .null }
        return try ApiEnvelope.unpack(bytes)
    }

    func download(_ path: String, filename: String) async throws -> URL {
        let id = generation
        guard path.hasPrefix("/api/v1/"), let token,
              let url = URL(string: try Self.canonical(origin) + path) else {
            throw ClientFailure("Sign in to download this file.")
        }
        var request = URLRequest(url: url)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        var (temporary, response) = try await http.download(for: request)
        defer { try? FileManager.default.removeItem(at: temporary) }
        if let redirect = response as? HTTPURLResponse, redirect.statusCode == 302,
           let location = redirect.value(forHTTPHeaderField: "Location"),
           let destination = URL(string: location), destination.scheme?.lowercased() == "https",
           destination.host != nil, destination.user == nil, destination.password == nil {
            guard id == generation else { throw CancellationError() }
            try? FileManager.default.removeItem(at: temporary)
            (temporary, response) = try await http.download(for: URLRequest(url: destination))
        }
        guard id == generation else { throw CancellationError() }
        guard let result = response as? HTTPURLResponse, (200..<300).contains(result.statusCode) else {
            _ = try ApiEnvelope.unpack(Data(contentsOf: temporary))
            throw ClientFailure("The file could not be downloaded.")
        }
        let safeName = filename.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init) ?? ""
        let name = ["", ".", ".."].contains(safeName) ? (response.suggestedFilename.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "Download") : safeName
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let file = directory.appendingPathComponent(name.isEmpty || name == "." || name == ".." ? "Download" : name)
        do { try FileManager.default.moveItem(at: temporary, to: file) }
        catch { try? FileManager.default.removeItem(at: directory); throw error }
        return file
    }
}

final class AudioRoomDelegate: NSObject, RoomDelegate, Sendable {
    let refresh: @MainActor @Sendable (Room) -> Void

    init(refresh: @escaping @MainActor @Sendable (Room) -> Void) {
        self.refresh = refresh
    }

    private func update(_ room: Room) { Task { @MainActor in refresh(room) } }
    func room(_ room: Room, participant: RemoteParticipant, didSubscribeTrack publication: RemoteTrackPublication) { update(room) }
    func room(_ room: Room, participant: RemoteParticipant, didUnsubscribeTrack publication: RemoteTrackPublication) { update(room) }
    func room(_ room: Room, participant: RemoteParticipant, didUnpublishTrack publication: RemoteTrackPublication) { update(room) }
    func room(_ room: Room, participant: LocalParticipant, didUnpublishTrack publication: LocalTrackPublication) { update(room) }
    func room(_ room: Room, participant: LocalParticipant, didPublishTrack publication: LocalTrackPublication) { update(room) }
    func room(_ room: Room, participantDidDisconnect participant: RemoteParticipant) { update(room) }
    func room(_ room: Room, participant: Participant, trackPublication: TrackPublication, didUpdateIsMuted isMuted: Bool) { update(room) }
    func room(_ room: Room, participant: Participant, didUpdatePermissions permissions: ParticipantPermissions) { update(room) }
    func room(_ room: Room, didUpdateConnectionState connectionState: ConnectionState, from oldConnectionState: ConnectionState) { update(room) }
}
