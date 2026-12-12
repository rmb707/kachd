import SwiftUI
import LiveKit

struct CallVideoView: View {
    @ObservedObject var video: CallVideo
    @State private var enlarged: String?
    #if os(iOS)
    @State private var confirmAppShare = false
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let message = video.problem {
                InlineError(message: message) { video.problem = nil }
            }
            if video.canPublish || video.broadcasting || video.changingShare {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { controls }.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .leading, spacing: 8) { controls }
                }
            } else {
                Label("Watching only", systemImage: "eye").font(KachdTheme.small)
            }
            ForEach(video.tiles) { tile in
                Button { enlarged = tile.id } label: {
                    tileView(tile).aspectRatio(16/9, contentMode: .fit)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Enlarge \(tile.title) · \(tile.screen ? "Screen" : "Camera")")
            }
        }
        .sheet(isPresented: Binding(get: { enlarged != nil }, set: { if !$0 { enlarged = nil } })) {
            if let tile = video.tiles.first(where: { $0.id == enlarged }) {
                VStack(alignment: .trailing) {
                    Button("Done") { enlarged = nil }.keyboardShortcut(.cancelAction)
                    tileView(tile)
                }.padding().background(KachdTheme.canvasDeep)
                #if os(macOS)
                .frame(minWidth: 640, idealWidth: 960, minHeight: 420, idealHeight: 600)
                #endif
            }
        }
        .onChange(of: video.tiles.map(\.id)) { _, ids in
            if let enlarged, !ids.contains(enlarged) { self.enlarged = nil }
        }
        #if os(iOS)
        .confirmationDialog("Share Kachd with everyone in this call?", isPresented: $confirmAppShare, titleVisibility: .visible) {
            Button("Share Kachd") { Task { await video.startSharing() } }
        } message: {
            Text("Anything you open in this app, including private messages, will be visible. Other apps and device audio are not shared.")
        }
        #endif
    }

    @ViewBuilder private var controls: some View {
        Button { Task { await video.toggleCamera() } } label: {
            Label(video.cameraOn ? "Stop camera" : "Start camera", systemImage: video.cameraOn ? "video.slash" : "video")
        }.buttonStyle(KachdButtonStyle(video.cameraOn ? .danger : .secondary))
            .disabled(video.changingCamera || (!video.cameraOn && !video.canUseCamera))
        #if os(iOS)
        if video.cameraOn {
            Button { Task { await video.flipCamera() } } label: {
                Label("Flip camera", systemImage: "arrow.triangle.2.circlepath.camera").labelStyle(.iconOnly)
            }.buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).disabled(video.changingCamera)
        }
        #endif
        if video.sharing {
            Button { Task { await video.stopSharing() } } label: {
                Label("Stop sharing", systemImage: "stop.circle.fill")
            }.buttonStyle(KachdButtonStyle(.danger))
        } else {
            #if os(macOS)
            Button { Task { await video.startSharing() } } label: {
                Label("Share screen…", systemImage: "rectangle.on.rectangle")
            }.buttonStyle(KachdButtonStyle(.secondary)).disabled(video.changingShare || !video.canShare)
            #else
            Button { confirmAppShare = true } label: {
                Label("Share app…", systemImage: "rectangle.on.rectangle")
            }.buttonStyle(KachdButtonStyle(.secondary)).disabled(video.changingShare || !video.canShare)
            #endif
        }
    }

    private func tileView(_ tile: CallVideo.Tile) -> some View {
        Color.black.overlay {
            SwiftUIVideoView(tile.track, layoutMode: .fit, mirrorMode: tile.local ? .auto : .off)
        }.overlay(alignment: .bottomLeading) {
            Label(tile.title + (tile.screen ? " · Screen" : " · Camera"), systemImage: tile.screen ? "display" : "video.fill")
                .font(KachdTheme.caption).foregroundStyle(.white).lineLimit(1)
                .padding(7).background(.black.opacity(0.72), in: Capsule()).padding(8)
        }.clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

struct CaptureBadge: View {
    @ObservedObject var video: CallVideo
    var body: some View {
        if video.broadcasting {
            Image(systemName: video.sharing ? "rectangle.on.rectangle.fill" : "video.fill")
                .foregroundStyle(KachdTheme.statusWarning)
                .accessibilityLabel(video.sharing ? "Sharing screen" : "Camera on")
        }
    }
}
