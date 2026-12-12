import AVFoundation
import LiveKit
import SwiftUI
#if canImport(ScreenCaptureKit)
import ScreenCaptureKit
#endif
#if os(iOS)
import ReplayKit
#endif

@MainActor protocol ShareSource: AnyObject {
    func stop() async
}

/// Video belongs to a single LiveKit room, not to the lifetime of a presented sheet.
/// A call invitation (including a video invitation) never grants capture permission.
@MainActor
final class CallVideo: ObservableObject {
    struct Tile: Identifiable {
        let id: String
        let track: VideoTrack
        let title: String
        let local: Bool
        let screen: Bool
    }

    @Published private(set) var tiles: [Tile] = []
    @Published private(set) var canUseCamera = false
    @Published private(set) var canShare = false
    var canPublish: Bool { canUseCamera || canShare }
    @Published private(set) var changingCamera = false
    @Published private(set) var changingShare = false
    @Published private(set) var cameraOn = false
    @Published private(set) var sharing = false
    @Published var problem: String?
    private weak var room: Room?
    private var camera: LocalVideoTrack?
    private var screen: LocalVideoTrack?
    private var capture: ShareSource?
    private var pending = Set<ObjectIdentifier>()
    private var stoppingShare = false
    var presenceChanged: (@MainActor (Room) -> Void)?
    var broadcasting: Bool { cameraOn || sharing }

    func attach(_ room: Room) {
        self.room = room
        refresh(room)
    }

    func detach() async {
        room = nil
        let tracks = [camera, screen].compactMap { $0 }
        camera = nil; screen = nil
        cameraOn = false; sharing = false; canUseCamera = false; canShare = false
        changingCamera = false; changingShare = false
        tiles = []; problem = nil
        pending.removeAll(); stoppingShare = false
        let old = capture
        capture = nil
        async let stopSource: Void? = old?.stop()
        for track in tracks { try? await track.stop() }
        _ = await stopSource
    }

    func refresh(_ room: Room) {
        guard self.room === room else { return }
        let me = room.localParticipant
        canUseCamera = allowed(.camera, in: room)
        canShare = allowed(.screenShareVideo, in: room)
        let participants: [Participant] = [me] + Array(room.remoteParticipants.values)
        tiles = participants.flatMap { participant -> [Tile] in
            let local = participant === me
            let name = local ? "You" : (participant.name ?? "Participant")
            return participant.videoTracks.compactMap { publication -> Tile? in
                guard !publication.isMuted, let track = publication.track as? VideoTrack else { return nil }
                let share = publication.source == .screenShareVideo
                // Don't create an infinite mirror of our own screen.
                guard !(local && share) else { return nil }
                return Tile(id: publication.sid.stringValue, track: track, title: name,
                            local: local, screen: share)
            }
        }.sorted { a, b in
            if a.screen != b.screen { return a.screen }
            if a.local != b.local { return !a.local }
            return a.id < b.id
        }
        let wasBroadcasting = broadcasting
        cameraOn = camera != nil && me.isCameraEnabled()
        sharing = screen != nil && me.isScreenShareEnabled()
        if wasBroadcasting != broadcasting { presenceChanged?(room) }
        // A server mute or revoked permission must stop the source, not just hide its badge.
        guard room.connectionState == .connected else { return }
        if let camera, !pending.contains(ObjectIdentifier(camera)), !cameraOn || !canUseCamera {
            self.camera = nil
            Task { await remove(camera, from: room) }
        }
        if let screen, !pending.contains(ObjectIdentifier(screen)), !sharing || !canShare {
            Task { if self.room === room && self.screen === screen { await stopSharing() } }
        }
    }

    private func allowed(_ source: Track.Source, in room: Room) -> Bool {
        let permissions = room.localParticipant.permissions
        let sources = permissions.canPublishSources
        return room.connectionState == .connected && permissions.canPublish &&
            (source == .camera || source == .screenShareVideo) &&
            (sources.isEmpty || sources.contains(source.rawValue))
    }

    private func check(_ room: Room, source: Track.Source) throws {
        guard self.room === room, !Task.isCancelled else { throw CancellationError() }
        guard allowed(source, in: room) else {
            throw ClientFailure("You can’t send video in this room right now.")
        }
    }

    func toggleCamera() async {
        guard let room, !changingCamera else { return }
        changingCamera = true; problem = nil
        defer { if self.room === room { changingCamera = false; refresh(room) } }
        if let camera {
            self.camera = nil
            await remove(camera, from: room)
            return
        }
        do {
            try check(room, source: .camera)
            guard AVCaptureDevice.default(for: .video) != nil else { throw ClientFailure("No camera is available.") }
            guard await AVCaptureDevice.requestAccess(for: .video) else {
                throw ClientFailure("Allow camera access in system settings to turn on video.")
            }
            try check(room, source: .camera)
            let track = LocalVideoTrack.createCameraTrack(options: CameraCaptureOptions(position: .front))
            try await publish(track, in: room)
        } catch { report(error, in: room) }
    }

    #if os(iOS)
    func flipCamera() async {
        guard let room, !changingCamera, let camera, let device = camera.capturer as? CameraCapturer else { return }
        changingCamera = true; problem = nil
        defer { if self.room === room { changingCamera = false; refresh(room) } }
        do {
            try await device.switchCameraPosition()
            if self.camera !== camera { _ = try? await device.stopCapture() }
        }
        catch {
            if self.room === room { self.camera = nil; await remove(camera, from: room) }
            report(error, in: room)
        }
    }
    #endif

    func startSharing() async {
        guard let room, !changingShare, !stoppingShare, screen == nil else { return }
        changingShare = true; problem = nil
        defer { if self.room === room { changingShare = false; refresh(room) } }
        do {
            try check(room, source: .screenShareVideo)
            #if os(iOS) && targetEnvironment(simulator)
            throw ClientFailure("Sharing this app requires an iPhone or iPad. You can still watch a shared screen here.")
            #else
            #if canImport(ScreenCaptureKit)
            if #available(iOS 27.0, *) {
                let source = WindowShare()
                capture = source
                let filter = try await source.choose()
                try check(room, source: .screenShareVideo)
                guard capture === source else { throw CancellationError() }
                try await publishWindow(filter, using: source, in: room)
                return
            }
            #endif
            #if os(iOS)
            guard RPScreenRecorder.shared().isAvailable else {
                throw ClientFailure("App sharing is unavailable. Stop any other recording and try again.")
            }
            try await publish(LocalVideoTrack.createInAppScreenShareTrack(), in: room)
            #endif
            #endif
        } catch {
            if self.room === room { await stopSharing() }
            report(error, in: room)
        }
    }

    #if canImport(ScreenCaptureKit)
    @available(iOS 27.0, *)
    func publishWindow(_ filter: SCContentFilter, using source: WindowShare, in room: Room) async throws {
        try check(room, source: .screenShareVideo)
        guard screen == nil else { throw ClientFailure("Stop the current share first.") }
        capture = source
        source.ended = { [weak self, weak source] in
            guard let self, let source, self.capture === source else { return }
            await self.stopSharing()
        }
        do {
            try await source.start(filter)
            guard capture === source else { throw CancellationError() }
            try await publish(source.track, in: room)
        } catch {
            if capture === source { capture = nil }
            await source.stop()
            throw error
        }
    }
    #endif

    func stopSharing() async {
        guard let room, !stoppingShare else { return }
        stoppingShare = true
        let starting = changingShare
        changingShare = true
        defer {
            if self.room === room {
                stoppingShare = false
                if !starting { changingShare = false }
                refresh(room)
            }
        }
        let track = screen
        screen = nil
        let old = capture
        capture = nil
        await old?.stop()
        if let track { await remove(track, from: room) }
    }

    /// Retain pending tracks before awaiting the SDK so hangup can also stop an in-flight publish.
    func publish(_ track: LocalVideoTrack, in room: Room) async throws {
        try check(room, source: track.source)
        let isCamera = track.source == .camera
        guard (isCamera ? camera : screen) == nil else { throw ClientFailure("This source is already in use.") }
        pending.insert(ObjectIdentifier(track))
        defer { pending.remove(ObjectIdentifier(track)); refresh(room) }
        if isCamera { camera = track } else { screen = track }
        do {
            _ = try await room.localParticipant.publish(videoTrack: track)
            try check(room, source: track.source)
            guard (isCamera ? camera : screen) === track else { throw CancellationError() }
            refresh(room)
        } catch {
            if camera === track { camera = nil }
            if screen === track { screen = nil }
            await remove(track, from: room)
            throw error
        }
    }

    private func remove(_ track: LocalVideoTrack, from room: Room) async {
        // Stop capture before any signaling round trip. An unreachable server must not keep it on.
        do { try await track.stop() } catch { report(error, in: room) }
        if let publication = room.localParticipant.videoTracks.first(where: { $0.track === track }) as? LocalTrackPublication {
            do { try await room.localParticipant.unpublish(publication: publication) }
            catch { report(error, in: room) }
        }
        refresh(room)
    }

    private func report(_ error: Error, in room: Room) {
        guard self.room === room, !(error is CancellationError) else { return }
        problem = (error as? ClientFailure)?.message ?? "Couldn’t change video. Check device access and try again."
    }
}
