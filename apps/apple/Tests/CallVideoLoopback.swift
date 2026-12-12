// Runs against the Debug app module, without touching the system camera or another app's windows.
import AppKit
import AVFoundation
import LiveKit
import ScreenCaptureKit
import SwiftUI
@testable import KachdmacOS

private struct Failure: Error { let message: String }
private func expect(_ ok: Bool, _ label: String) throws {
    guard ok else { throw Failure(message: label) }
    print("PASS \(label)")
}

private final class Receiver: NSObject, VideoRenderer, @unchecked Sendable {
    let isAdaptiveStreamEnabled = false
    let adaptiveStreamSize: CGSize = .zero
    private let lock = NSLock()
    private var frames = 0
    private var image: CGImage?
    var count: Int { lock.withLock { frames } }
    func render(frame: VideoFrame) {
        guard let buffer = frame.toCVPixelBuffer() else { return }
        lock.withLock {
            frames += 1
            if frames == 3 {
                let ci = CIImage(cvPixelBuffer: buffer)
                image = CIContext().createCGImage(ci, from: ci.extent)
            }
        }
    }
    func save(_ url: URL) throws {
        guard let image = lock.withLock({ image }), let png = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:])
        else { throw Failure(message: "No decoded frame") }
        try png.write(to: url)
    }
}

@main @MainActor
private struct Check {
    static func wait(_ name: String, _ condition: () -> Bool) async throws {
        for _ in 0..<160 {
            if condition() { print("PASS \(name)"); return }
            try await Task.sleep(for: .milliseconds(75))
        }
        throw Failure(message: name)
    }

    static func main() {
        NSApplication.shared.setActivationPolicy(.accessory)
        Task { @MainActor in
            do {
                guard #available(macOS 14.4, *) else { throw Failure(message: "Requires own-window capture support") }
                try await run()
                exit(0)
            } catch {
                print("FAIL \((error as? Failure)?.message ?? String(describing: type(of: error)))")
                exit(1)
            }
        }
        NSApplication.shared.run()
    }

    static func frames(_ camera: LocalVideoTrack) -> Task<Void, Never> {
        Task { @MainActor in
            var n = 0
            while !Task.isCancelled {
                let color = CIColor(red: 0.16, green: CGFloat(3 + n % 7) / 12, blue: 0.75)
                if let buffer = CIImage(color: color).cropped(to: CGRect(x: 0, y: 0, width: 320, height: 180)).toPixelBuffer() { (camera.capturer as? BufferCapturer)?.capture(buffer) }
                n += 1
                try? await Task.sleep(for: .milliseconds(90))
            }
        }
    }

    private struct Inputs: Decodable {
        struct Group: Decodable {
            let user: String
            let ring, others, joined, ended: DmCallInfo
        }
        let grants: [String]
        let password: String?
        let group: Group
    }

    private static func checkInvites(_ group: Inputs.Group) throws {
        let (user, ring, others, joined, ended) = (group.user, group.ring, group.others, group.joined, group.ended)
        var second = ring
        second.id = "unrelated"
        func event(_ call: DmCallInfo, _ current: DmCallInfo?, inVoice: Bool = false) -> DmCallInfo? {
            CallPolicy.onEvent(call, current: current, user: user, inVoice: inVoice)
        }
        guard let start = messageDate(ring.startedAt) else { throw Failure(message: "Bad server call timestamp") }
        try expect(CallPolicy.ringCheckDelay(ring, now: start.addingTimeInterval(40)) == 21 &&
                   CallPolicy.ringCheckDelay(ring, now: start.addingTimeInterval(120)) == 1 &&
                   CallPolicy.ringCheckDelay(ring, now: start.addingTimeInterval(-120)) == 61,
                   "ring timeout survives reconnect and clock skew")
        try expect(event(ring, nil) == ring && event(joined, ring) == joined, "invitation and own answer accepted")
        try expect(event(others, ring) == nil && CallPolicy.restore([others], user: user, currentID: nil, inVoice: false) == nil,
                   "another group member answering cannot join this account")
        try expect(event(second, joined) == joined && event(ring, joined) == joined && event(ended, joined) == nil,
                   "stale and unrelated invitations do not replace a live call")
        try expect(event(ring, nil, inVoice: true) == nil && CallPolicy.restore([joined], user: user, currentID: nil, inVoice: true) == nil,
                   "voice channel controls retained")
        try expect(CallPolicy.restore([second, joined], user: user, currentID: nil, inVoice: false) == joined,
                   "recovery prefers a joined room")
        var invites: [String: DmCallInfo] = [:]
        func update(_ call: DmCallInfo) { CallPolicy.updateInvitations(&invites, call: call, user: user) }
        update(others); update(ring)
        try expect(invites == [others.conversationId: others], "ongoing group call offered in the right chat")
        update(joined)
        try expect(invites.isEmpty && event(joined, nil) == joined, "explicit late join replaces the invitation")
        update(others); update(ended)
        try expect(invites.isEmpty, "hangup clears the ongoing call")
    }

    @available(macOS 14.4, *)
    static func run() async throws {
        let args = CommandLine.arguments
        guard args.count == 3, ["direct", "relay"].contains(args[1]) else { throw Failure(message: "Expected transport and capture directory") }
        let out = URL(fileURLWithPath: args[2], isDirectory: true)
        let input = try JSONDecoder().decode(Inputs.self, from: FileHandle.standardInput.readDataToEndOfFile())
        try checkInvites(input.group)
        let tokens = input.grants
        let relay = args[1] == "relay"
        guard tokens.count == 2, relay == (input.password != nil) else { throw Failure(message: "Expected two grants and, for relay only, a temporary TURN password on stdin") }
        let ice = input.password.map { [IceServer(urls: ["turn:127.0.0.1:18783?transport=udp"], username: "kachdqa", credential: $0)] } ?? []
        let options = ConnectOptions(reconnectAttempts: 0, iceServers: ice, iceTransportPolicy: relay ? .relay : .all)
        let origin = CallVideo(), viewer = CallVideo()
        let senderDelegate = AudioRoomDelegate { origin.refresh($0) }
        let viewerDelegate = AudioRoomDelegate { viewer.refresh($0) }
        defer { withExtendedLifetime((senderDelegate, viewerDelegate)) {} }
        let a = Room(delegate: senderDelegate), b = Room(delegate: viewerDelegate)
        let endpoint = "ws://127.0.0.1:18780"
        try await a.connect(url: endpoint, token: tokens[0], connectOptions: options)
        try await b.connect(url: endpoint, token: tokens[1], connectOptions: options)
        origin.attach(a); viewer.attach(b)
        try expect(origin.canPublish && !origin.broadcasting && !viewer.broadcasting && a.localParticipant.videoTracks.isEmpty, "both joined with capture off")
        do {
            try await origin.publish(LocalVideoTrack.createBufferTrack(source: .unknown), in: a)
            throw Failure(message: "accepted unknown source")
        } catch is ClientFailure { print("PASS unknown video source rejected before capture") }
        let camera = LocalVideoTrack.createBufferTrack(name: "qa-camera", source: .camera)
        let pump = frames(camera)
        defer { pump.cancel() }
        try await origin.publish(camera, in: a)
        try await wait("remote camera subscription") { viewer.tiles.count == 1 && !viewer.tiles[0].screen }
        let cameraSink = Receiver()
        viewer.tiles[0].track.add(videoRenderer: cameraSink)
        try await wait("camera frames decoded") { cameraSink.count >= 4 }
        try cameraSink.save(out.appendingPathComponent("\(args[1])-camera.png"))
        do {
            try await origin.publish(LocalVideoTrack.createBufferTrack(source: .camera), in: a)
            throw Failure(message: "accepted duplicate")
        } catch is ClientFailure { print("PASS duplicate publish rejected") }
        let window = NSPanel(contentRect: NSRect(x: 120, y: 110, width: 600, height: 340), styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: VStack(spacing: 14) {
            Image(systemName: "rectangle.on.rectangle").font(.system(size: 40))
            Text("Kachd · Window share").font(.title.bold())
            Text("Only this test window is being shared")
        }.foregroundStyle(.white).frame(width: 600, height: 340).background(Color.indigo.gradient))
        window.orderBack(nil)
        defer { window.close() }
        try await Task.sleep(for: .milliseconds(300))
        let content = try await SCShareableContent.currentProcess
        guard let selected = content.windows.first(where: { $0.windowID == window.windowNumber && $0.owningApplication?.processID == getpid() }) else { throw Failure(message: "isolated test window lookup") }
        let sourceWindow = WindowShare()
        try await origin.publishWindow(SCContentFilter(desktopIndependentWindow: selected), using: sourceWindow, in: a)
        try await wait("camera and screen are distinct subscriptions") {
            viewer.tiles.count == 2 && viewer.tiles[0].screen && !viewer.tiles[1].screen
        }
        let displaySink = Receiver()
        viewer.tiles[0].track.add(videoRenderer: displaySink)
        try await wait("real ScreenCaptureKit window decoded at remote participant") { displaySink.count >= 3 }
        try displaySink.save(out.appendingPathComponent("\(args[1])-window.png"))
        try expect(origin.cameraOn && origin.sharing && origin.tiles.count == 1, "local preview excludes screen feedback")
        await origin.toggleCamera()
        try await wait("camera off leaves screen active") { viewer.tiles.count == 1 && viewer.tiles[0].screen }
        try expect(camera.trackState == .stopped, "first camera stopped before replacement")
        pump.cancel()
        let replacement = LocalVideoTrack.createBufferTrack(name: "qa-camera-2", source: .camera)
        let nextPump = frames(replacement)
        defer { nextPump.cancel() }
        try await origin.publish(replacement, in: a)
        try await wait("camera rejoined independently") { viewer.tiles.count == 2 }
        let resumed = Receiver()
        viewer.tiles[1].track.add(videoRenderer: resumed)
        await origin.stopSharing()
        let before = resumed.count
        try await wait("stop sharing preserves decoded camera frames") {
            viewer.tiles.count == 1 && resumed.count > before + 3 && sourceWindow.track.trackState == .stopped
        }
        let restarted = WindowShare()
        try await origin.publishWindow(SCContentFilter(desktopIndependentWindow: selected), using: restarted, in: a)
        try await wait("second share starts alongside camera") { viewer.tiles.count == 2 }
        await restarted.ended?()
        try await wait("system stop callback clears just the screen source") {
            viewer.tiles.count == 1 && !viewer.tiles[0].screen && !origin.sharing && restarted.track.trackState == .stopped
        }
        let beforeMute = viewer.tiles.count
        try await replacement.mute()
        try await wait("remote mute clears tile and stops capture") {
            beforeMute == 1 && viewer.tiles.isEmpty && !origin.cameraOn && a.localParticipant.videoTracks.isEmpty
        }
        let last = LocalVideoTrack.createBufferTrack(name: "qa-camera-3", source: .camera)
        let lastPump = frames(last)
        defer { lastPump.cancel() }
        try await origin.publish(last, in: a)
        try await wait("camera restarts after mute") { viewer.tiles.count == 1 }
        await origin.detach()
        try expect(last.trackState == .stopped && !origin.broadcasting && origin.tiles.isEmpty, "local teardown before server disconnect")
        do { try await origin.publish(replacement, in: a); throw Failure(message: "stale room published") }
        catch is CancellationError { print("PASS stale room rejected") }
        await a.disconnect()
        try await wait("remote tiles removed on hangup") { viewer.tiles.isEmpty }
        await viewer.detach(); await b.disconnect()
    }
}
