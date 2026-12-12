#if canImport(ScreenCaptureKit)
import AVFoundation
import LiveKit
import ScreenCaptureKit

/// The system picker is the only source selector. Never fall back to the main display.
@available(iOS 27.0, *)
@MainActor
final class WindowShare: NSObject, SCContentSharingPickerObserver, SCStreamDelegate, ShareSource {
    let track = LocalVideoTrack.createBufferTrack()
    var ended: (@MainActor () async -> Void)?
    private var selection: CheckedContinuation<SCContentFilter, Error>?
    private var stream: SCStream?
    private var output: Frames?
    private var observing = false

    func choose() async throws -> SCContentFilter {
        try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                selection = continuation
                let picker = SCContentSharingPicker.shared
                #if os(macOS)
                var options = SCContentSharingPickerConfiguration()
                options.allowedPickerModes = [.singleWindow, .singleDisplay]
                options.allowsChangingSelectedContent = false
                picker.defaultConfiguration = options
                picker.maximumStreamCount = 1
                #else
                guard picker.isAvailable else {
                    cancelSelection(ClientFailure("App sharing is unavailable on this device."))
                    return
                }
                #endif
                picker.add(self); observing = true
                picker.isActive = true
                #if os(macOS)
                picker.present()
                #else
                picker.presentForCurrentApplication()
                #endif
            }
        } onCancel: { Task { @MainActor in self.cancelSelection() } }
    }

    private func cancelSelection(_ error: Error = CancellationError()) {
        let pending = selection
        selection = nil
        if observing {
            let picker = SCContentSharingPicker.shared
            picker.remove(self); picker.isActive = false
            observing = false
        }
        pending?.resume(throwing: error)
    }

    nonisolated func contentSharingPicker(_ picker: SCContentSharingPicker, didCancelFor stream: SCStream?) {
        Task { @MainActor in if selection != nil { cancelSelection() } }
    }
    nonisolated func contentSharingPickerStartDidFailWithError(_ error: Error) {
        Task { @MainActor in cancelSelection(ClientFailure("Couldn’t open the sharing picker.")) }
    }
    nonisolated func contentSharingPicker(_ picker: SCContentSharingPicker, didUpdateWith filter: SCContentFilter, for stream: SCStream?) {
        guard stream == nil else { return }
        Task { @MainActor in
            let pending = selection
            selection = nil
            pending?.resume(returning: filter)
        }
    }

    func start(_ filter: SCContentFilter) async throws {
        guard let capturer = track.capturer as? BufferCapturer else { throw ClientFailure("Cannot start screen capture.") }
        let size = filter.contentRect.size
        guard size.width > 0 && size.height > 0 else { throw ClientFailure("Choose a visible window or display.") }
        let scale = min(CGFloat(filter.pointPixelScale), 1920 / size.width, 1080 / size.height)
        let config = SCStreamConfiguration()
        config.width = max(16, Int(size.width * scale) & ~1)
        config.height = max(16, Int(size.height * scale) & ~1)
        #if os(macOS)
        config.minimumFrameInterval = CMTime(value: 1, timescale: 15)
        config.queueDepth = 4
        config.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        #endif
        config.capturesAudio = false
        let next = SCStream(filter: filter, configuration: config, delegate: self)
        let frames = Frames(capturer)
        try next.addStreamOutput(frames, type: .screen, sampleHandlerQueue: frames.queue)
        stream = next; output = frames
        try await next.startCapture()
        guard stream === next else { try? await next.stopCapture(); throw CancellationError() }
    }

    func stop() async {
        cancelSelection()
        ended = nil
        let previous = stream
        stream = nil
        output?.finish(); output = nil
        try? await previous?.stopCapture()
    }

    nonisolated func stream(_ stream: SCStream, didStopWithError error: Error) {
        Task { @MainActor in if self.stream === stream { await ended?() } }
    }

    #if os(macOS)
    @available(macOS 15.2, *)
    nonisolated func streamDidBecomeInactive(_ stream: SCStream) {
        Task { @MainActor in if self.stream === stream { await ended?() } }
    }
    #endif

    private final class Frames: NSObject, SCStreamOutput {
        let queue = DispatchQueue(label: "com.kachd.screen-frames")
        private let capturer: BufferCapturer
        private var finished = false
        private var last: CVPixelBuffer?
        private var timer: DispatchSourceTimer?
        init(_ capturer: BufferCapturer) { self.capturer = capturer }

        func stream(_ stream: SCStream, didOutputSampleBuffer sample: CMSampleBuffer, of type: SCStreamOutputType) {
            guard !finished, type == .screen, sample.isValid,
                  let metadata = (CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]])?.first,
                  let raw = metadata[.status] as? Int, let status = SCFrameStatus(rawValue: raw) else { return }
            if status == .idle { return }
            guard status == .complete, let frame = sample.imageBuffer else { last = nil; return }
            last = frame
            capturer.capture(frame)
            // A paused slide needs a keyframe for late subscribers even with no window damage.
            if timer == nil {
                let tick = DispatchSource.makeTimerSource(queue: queue)
                tick.setEventHandler { [weak self] in
                    guard let self, let frame = self.last else { return }
                    self.capturer.capture(frame)
                }
                tick.resume(); timer = tick
            }
            timer?.schedule(deadline: .now() + 1, repeating: 1)
        }

        func finish() {
            queue.sync {
                finished = true
                timer?.cancel(); timer = nil; last = nil
            }
        }
    }
}
#endif
