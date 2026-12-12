import SwiftUI
import UniformTypeIdentifiers

struct ConversationDevices: View {
    @EnvironmentObject private var engine: KachdEngine
    let conversation: DmConversationSummary
    let canApprove: Bool
    let restored: () -> Void
    @State private var history = false
    @State private var ownCode = ""
    @State private var otherCode = ""
    @State private var confirming = false
    @State private var working = false
    @State private var approved = false

    var body: some View {
        SheetPage(title: "Conversation devices") {
            Text(conversation.title(me: engine.bootstrap?.user.id)).font(KachdTheme.title)
            Text("On the new device, copy this code to a device that already reads this conversation.")
                .foregroundStyle(KachdTheme.inkSecondary)
            if !ownCode.isEmpty {
                Text(ownCode).font(KachdTheme.mono).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Button("Copy This Device’s Code") {
                    #if os(iOS)
                    UIPasteboard.general.string = ownCode
                    #else
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(ownCode, forType: .string)
                    #endif
                }.buttonStyle(KachdButtonStyle(.secondary))
            }
            Hairline()
            if !canApprove {
                Text("On an approved device, open this conversation and choose Conversation devices to enter the code above.")
                    .foregroundStyle(KachdTheme.inkSecondary)
            } else if approved {
                Label("Device approved for future messages.", systemImage: "checkmark.circle")
            } else {
                Text("Only approve a code you copied directly from your own device. Earlier messages won’t be shared.")
                    .foregroundStyle(KachdTheme.inkSecondary)
                TextField("Other device’s code", text: $otherCode, axis: .vertical)
                    .lineLimit(1...5).font(KachdTheme.mono).autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                Button(working ? "Approving…" : "Approve Device") { confirming = true }
                    .buttonStyle(KachdButtonStyle(.primary))
                    .disabled(working || ownCode.isEmpty || otherCode.isEmpty || otherCode == ownCode)
            }
            Hairline()
            Button("Transfer earlier messages") { history = true }
                .buttonStyle(KachdButtonStyle(.secondary)).disabled(working || ownCode.isEmpty)
        }
        .sheet(isPresented: $history) { HistoryTransfer(conversation: conversation, restored: restored) }
        .task { await engine.run { ownCode = try await engine.call(.mlsDeviceCode).decode() } }
        .confirmationDialog("Allow this device to read and send future messages here?", isPresented: $confirming,
                            titleVisibility: .visible) {
            Button("Approve Device") {
                let code = otherCode
                working = true
                engine.perform {
                    defer { working = false }
                    try await engine.call(.mlsApproveDevice(conversationId: conversation.id, deviceCode: code))
                    approved = true
                    otherCode = ""
                }
            }
        } message: { Text("Compare this code with your new device:\n\(otherCode)") }
    }
}

// Only the encrypted bytes are handed to the user's file provider. Never put
// the words in a filename, pasteboard, persistent state or general attachment.
private struct HistoryFile: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    let bytes: Data
    init(_ bytes: Data) { self.bytes = bytes }
    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else { throw ClientFailure("Choose a history file.") }
        bytes = data
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: bytes) }

    static func read(_ url: URL) async throws -> String {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard url.isFileURL, try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
            throw ClientFailure("Choose a history file.")
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let limit = 8 * 1024 * 1024
        var bytes = Data()
        while let chunk = try handle.read(upToCount: 65536), !chunk.isEmpty {
            guard bytes.count + chunk.count <= limit else { throw ClientFailure("Use Kachd desktop for files over 8 MiB.") }
            bytes.append(chunk)
        }
        guard !bytes.isEmpty else { throw ClientFailure("The file is empty.") }
        return bytes.base64EncodedString()
    }
}

private struct HistoryTransfer: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.scenePhase) private var phase
    let conversation: DmConversationSummary
    let restored: () -> Void
    @State private var file: HistoryFile?
    @State private var saving = false
    @State private var picking = false
    @State private var busy = false
    @State private var words = ""
    @State private var selected: String?
    @State private var notice = ""
    @State private var failure = ""

    var body: some View {
        SheetPage(title: "Transfer earlier messages") {
            Text(conversation.title(me: engine.bootstrap?.user.id)).font(KachdTheme.title)
            Text("Only readable text in this chat moves. Use the same account and server, and keep the old device enrolled. This won’t approve a new device.")
            Text("Anyone with the file and its 24 words can read the export. Store them separately and delete both after checking the transfer.")
                .foregroundStyle(KachdTheme.inkSecondary)
            if !failure.isEmpty { InlineError(message: failure) { failure = "" } }
            if busy { ProgressView() }
            else if !notice.isEmpty {
                Text(notice)
                if !words.isEmpty && phase == .active {
                    Text(words).font(KachdTheme.mono).privacySensitive().fixedSize(horizontal: false, vertical: true)
                    Button("I’ve recorded the words") { words = ""; notice = "" }.buttonStyle(KachdButtonStyle(.primary))
                }
            } else if let selected {
                SecureField("24 words separated by spaces", text: $words)
                    .autocorrectionDisabled().privacySensitive()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                Button("Restore messages") { restore(selected) }.buttonStyle(KachdButtonStyle(.primary))
                    .disabled(words.split(whereSeparator: \.isWhitespace).count != 24)
                Button("Choose another file") { reset(); picking = true }.buttonStyle(KachdButtonStyle(.secondary))
            } else {
                Button("Save encrypted file") { export() }.buttonStyle(KachdButtonStyle(.primary))
                Button("Restore from file") { picking = true }.buttonStyle(KachdButtonStyle(.secondary))
            }
        }
        .fileExporter(isPresented: $saving, document: file, contentTypes: [.data], defaultFilename: "conversation.kachd-history") { result in
            file = nil
            busy = false
            switch result {
            case .success: notice = "File saved. Record these words now. They won’t be shown again."
            case .failure: words = ""; failure = "Couldn’t save this file. Try a different location."
            }
        } onCancellation: { reset() }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { result in
            do {
                let url = try result.get()
                run { selected = try await HistoryFile.read(url) }
            } catch { failure = "Couldn’t open this file." }
        }
    }

    private func reset() {
        file = nil; selected = nil; words = ""; busy = false; notice = ""; failure = ""
    }

    private func run(_ work: @escaping @MainActor () async throws -> Void) {
        failure = ""; busy = true
        Task { @MainActor in
            defer { if !saving { busy = false } }
            do { try await work() }
            catch { failure = error.localizedDescription }
        }
    }

    private func export() {
        run {
            let data = try await engine.platformCall("mls_export_history", fields: ["conversation_id": .string(conversation.id)])
            guard case let .string(encoded) = data["fileB64"], let bytes = Data(base64Encoded: encoded),
                  case let .string(phrase) = data["words"] else { throw ClientFailure("No history file returned.") }
            file = HistoryFile(bytes); words = phrase; saving = true
        }
    }

    private func restore(_ encoded: String) {
        run {
            let phrase = words.split(whereSeparator: \.isWhitespace).joined(separator: " ")
            let result = try await engine.platformCall("mls_import_history", fields: [
                "conversation_id": .string(conversation.id), "file_b64": .string(encoded), "words": .string(phrase)
            ])
            reset()
            let count = try result["inserted"]?.decode(Int.self) ?? 0
            notice = count == 0 ? "Already restored. No duplicates added." : "Restored \(count) messages."
            restored()
        }
    }
}
