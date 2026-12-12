import SwiftUI
import UniformTypeIdentifiers

struct DmThreadView: View {
    @EnvironmentObject private var engine: KachdEngine
    let conversation: DmConversationSummary

    var body: some View {
        Loaded(key: conversation.id, fetch: {
            try await engine.call(.listConversations).rows("conversations") as [DmConversationSummary]
        }) { rows in
            if let latest = rows.first(where: { $0.id == conversation.id }) {
                DmThreadContent(conversation: latest).id(latest.id)
            } else {
                Empty(title: "Conversation unavailable", icon: "bubble.left")
            }
        }
    }
}

private struct DmThreadContent: View {
    @EnvironmentObject private var engine: KachdEngine
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif
    @Environment(\.dismiss) private var dismiss
    @Environment(\.closeThread) private var closeThread
    var conversation: DmConversationSummary
    @State private var draft = ""
    @State private var managing = false
    @State private var showingDevices = false
    @State private var membership: String?
    @State private var enrolling = false
    @State private var checkingSetup = false
    @State private var sending = false
    @State private var reply: DmMessageItem?
    @State private var focus: UUID?
    @State private var editing: DmMessageItem?
    @State private var reactionTarget: DmMessageItem?
    @State private var pending: DestructiveAction?
    @State private var importing = false
    @State private var uploading = false
    @State private var attachments: [AttachmentRef] = []
    @State private var sent = 0
    @State private var copied = 0
    @State private var reacted = 0
    @State private var before: String?
    @State private var previousHead: [DmMessageItem] = []
    @State private var older: [DmMessageItem] = []
    @State private var loadingHistory = false

    var body: some View {
        VStack(spacing: 0) {
            header
            if engine.bootstrap?.capabilities.mlsDms == true && (conversation.encryptionMode == "openmls-v1" || conversation.encryptionMode == "pending-setup") {
                Loaded(fetch: { try await engine.call(.mlsStatus).decode(MlsStatusSummary.self) }) { status in
                    Group {
                        if !status.enrolled {
                            Empty(title: "Set up private messaging",
                                  icon: "lock.shield", action: "Set Up This Device") { enrolling = true }
                                .modifier(MonolithCard())
                                .frame(maxWidth: 460).padding(16)
                                .frame(maxWidth: .infinity, maxHeight: conversation.isPrivate ? .infinity : nil)
                            if !conversation.isPrivate { timeline }
                        } else if conversation.isPrivate {
                            timeline
                        } else if conversation.encryptionMode == "pending-setup" {
                            Empty(title: peer.map { "Waiting for @\($0.username) to set up E2EE" } ?? "Waiting for members to set up E2EE",
                                  icon: "lock.badge.clock",
                                  action: checkingSetup ? "Checking…" : "Check Again") {
                                guard !checkingSetup else { return }
                                checkingSetup = true
                                engine.perform {
                                    defer { checkingSetup = false }
                                    _ = try? await engine.syncPrivateInbox(conversation: conversation.id)
                                    engine.revision += 1
                                }
                            }
                            .modifier(MonolithCard())
                            .frame(maxWidth: 460).padding(16).frame(maxWidth: .infinity)
                            timeline
                        } else {
                            Empty(title: "Private messaging unavailable", icon: "lock")
                        }
                    }
                    .task(id: "\(conversation.id)|\(conversation.encryptionMode)|\(status.enrolled)") {
                        if conversation.encryptionMode == "pending-setup", status.enrolled, !checkingSetup {
                            checkingSetup = true
                            defer { checkingSetup = false }
                            _ = try? await engine.syncPrivateInbox(conversation: conversation.id)
                            engine.revision += 1
                        }
                    }
                }
            } else { timeline }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(KachdTheme.surface1)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(sizeClass == .regular ? .visible : .hidden, for: .tabBar)
        .toolbarBackground(KachdTheme.surface1, for: .navigationBar)
        .toolbar {
            ToolbarItem(placement: .principal) { conversationTitle }
            ToolbarItemGroup(placement: .topBarTrailing) { actions }
        }
        #endif
        .sheet(isPresented: $managing) {
            GroupView(group: conversation) {
                managing = false
                if let closeThread { closeThread() }
                else { dismiss() }
            }
        }
        .sheet(isPresented: $showingDevices, onDismiss: { engine.refresh() }) {
            ConversationDevices(conversation: conversation, canApprove: membership == "ready") {
                previousHead.removeAll()
                older.removeAll()
                before = nil
                engine.refresh()
            }
        }
        .sheet(isPresented: $enrolling) { MlsEnrollmentView() }
        .sheet(item: $reactionTarget) { message in ReactionPicker { react(message, $0) } }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { importFile($0) }
        .confirmDestructive($pending)
        .kachdFeedback(.light, trigger: sent)
        .kachdFeedback(.success, trigger: copied)
        .kachdFeedback(.selection, trigger: reacted)
    }

    @ViewBuilder private var header: some View {
        let isPrivate = conversation.isPrivate
        #if os(macOS)
        WorkspaceHeader {
            conversationTitle
            if isPrivate { EncryptionBadge(label: "OpenMLS E2EE") }
        } actions: {
            actions
            if let closeThread {
                Button(action: closeThread) { Label("Close conversation", systemImage: "xmark").labelStyle(.iconOnly) }
                    .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
            }
        }
        #else
        if isPrivate { EncryptionBadge(label: "OpenMLS E2EE")
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16).padding(.vertical, 6)
            Hairline()
        }
        #endif
    }

    private var conversationTitle: some View {
        HStack(spacing: 6) {
            if peer?.status == "online" { LiveDot() }
            Text(peer.map { "@\($0.username)" } ?? conversation.title(me: engine.bootstrap?.user.id))
                .font(KachdTheme.title).tracking(-0.25).lineLimit(1)
        }.accessibilityElement(children: .combine).accessibilityAddTraits(.isHeader)
    }

    private var peer: FriendUser? {
        guard conversation.kind != "group" else { return nil }
        return conversation.participants.first { $0.userId != engine.bootstrap?.user.id }
    }

    private var prompt: String {
        let label = conversation.isPrivate ? "Encrypted message" : "Message"
        if let peer { return "\(label) to @\(peer.username)" }
        return label
    }

    @ViewBuilder private var actions: some View {
        if conversation.isPrivate && membership != nil {
            Button { showingDevices = true } label: {
                Label("Conversation devices", systemImage: "laptopcomputer.and.iphone").labelStyle(.iconOnly)
            }.buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).help("Conversation devices")
        }
        if let peer {
            Menu {
                Button("Block User", systemImage: "hand.raised", role: .destructive) {
                    pending = DestructiveAction(label: "Block User", detail: "@\(peer.username)") {
                        engine.perform {
                            try await engine.mutate(.blockUser(userId: peer.userId))
                            if let closeThread { closeThread() } else { dismiss() }
                        }
                    }
                }
            } label: { Label("Conversation Actions", systemImage: "ellipsis.circle").labelStyle(.iconOnly) }
        }
        if engine.bootstrap?.capabilities.dmCalls == true, engine.bootstrap?.capabilities.livekitConfigured == true {
            if conversation.kind == "group", let invite = engine.ongoingCalls[conversation.id] {
                Button {
                    guard !startingCall else { return }
                    startingCall = true
                    engine.perform {
                        defer { startingCall = false }
                        try await engine.joinOngoingCall(invite)
                    }
                } label: { Label("Join ongoing call", systemImage: "phone.fill").labelStyle(.iconOnly) }
                    .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
                    .disabled(engine.activeCall != nil || startingCall).help("Join ongoing call")
            } else {
                Menu {
                    Button("Voice call", systemImage: "phone") { startCall(video: false) }
                    Button("Video call", systemImage: "video") { startCall(video: true) }
                } label: { Label("Start call", systemImage: "phone").labelStyle(.iconOnly) }
                    .disabled(engine.activeCall != nil || startingCall).help("Start call")
            }
        }
        if conversation.kind == "group" {
            Button { managing = true } label: { Label("Manage group", systemImage: "person.2").labelStyle(.iconOnly) }
                .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).help("Manage group")
        }
    }

    @State private var startingCall = false
    private func startCall(video: Bool) {
        guard !startingCall, engine.activeCall == nil else { return }
        guard engine.voiceChannel == nil else { engine.error = "Leave the voice channel before starting a call."; return }
        startingCall = true
        engine.perform {
            defer { startingCall = false }
            let result = try await engine.call(.startDmCall(conversationId: conversation.id, video: video))
            engine.activeCall = try (result["activeCall"] ?? result).decode()
        }
    }

    private var history: some View {
        Loaded(key: "\(conversation.id)|\(conversation.encryptionMode)", skeletons: 3, fetch: fetchMessages) { items in
            let currentIds = Set(items.map(\.id))
            let rows = older.filter { !currentIds.contains($0.id) } + items
            let byID = Dictionary(rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            ChatTimeline(rows: rows, stamp: \.createdAt, author: \.senderId,
                         emptyTitle: "No messages yet", loadOlder: before == nil ? nil : { loadOlder() }, loadingOlder: loadingHistory,
                         canRead: (!conversation.isPrivate || writable) && !showingDevices && !managing,
                         onRead: { last in
                             _ = try? await engine.call(.markConversationRead(conversationId: conversation.id, lastReadMessageId: last.id))
                         }) { msg, grouped in
                ChatRow(author: msg.senderDisplayName, stamp: msg.createdAt, grouped: grouped, edited: msg.editedAt != nil,
                        replyAction: msg.deletedAt == nil && writable ? { startReply(msg) } : nil) {
                    if let key = msg.replyToId {
                        let parent = byID[key]
                        ReplyQuote(title: parent.map { "Reply to \($0.senderDisplayName)" } ?? "Reply",
                                   detail: parent?.deletedAt == nil ? parent?.content : "Message deleted")
                    }
                    Text(displayText(msg)).foregroundStyle(msg.deletedAt == nil ? KachdTheme.ink : KachdTheme.inkMuted).textSelection(.enabled)
                    ForEach(msg.attachments) { AttachmentRow(file: $0) }
                    if isPlaintext(msg), canReact, msg.deletedAt == nil {
                        ReactionFlow {
                            ForEach(msg.reactions, id: \.emoji) { reaction in
                                ReactionChip(reaction: reaction) { react(msg, reaction.emoji) }
                            }
                            Button { reactionTarget = msg } label: {
                                Label("Add Reaction", systemImage: "face.smiling").labelStyle(.iconOnly)
                            }.buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
                        }
                    }
                }.contextMenu {
                    if msg.deletedAt == nil {
                        if writable { Button("Reply", systemImage: "arrowshape.turn.up.left") { startReply(msg) } }
                        if !msg.content.isEmpty {
                            Button("Copy Text", systemImage: "doc.on.doc") { copyText(msg.content); copied += 1 }
                        }
                        if conversation.encryptionMode != "legacy-archive", isPlaintext(msg), msg.senderId == engine.bootstrap?.user.id {
                            Button("Edit Message", systemImage: "pencil") {
                                reply = nil
                                editing = msg
                                draft = msg.content
                                focus = UUID()
                            }
                            Button("Delete Message", systemImage: "trash", role: .destructive) {
                                pending = DestructiveAction(label: "Delete Message") {
                                    engine.perform {
                                        try await engine.rest(messagePath + "/\(msg.id)", method: "DELETE")
                                        if let index = older.firstIndex(where: { $0.id == msg.id }) {
                                            older[index].deletedAt = Date.now.ISO8601Format()
                                            older[index].content = ""
                                            older[index].attachments = []
                                            older[index].reactions = []
                                        }
                                        if editing?.id == msg.id { clearContext() }
                                        if reply?.id == msg.id { reply = nil }
                                        engine.revision += 1
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private var timeline: some View {
        VStack(spacing: 0) {
            history.frame(maxHeight: .infinity)
            if writable || editing != nil {
                ChatComposer(draft: $draft, prompt: prompt,
                             context: editing != nil ? "Editing message" : reply.map { "Reply to \($0.senderDisplayName)" },
                             detail: (editing ?? reply).map(displayText), busy: sending, focus: focus,
                             add: plaintext && editing == nil ? { importing = true } : nil,
                             files: editing == nil ? attachments : [], uploading: uploading,
                             removeFile: { id in attachments.removeAll { $0.id == id } },
                             cancel: clearContext, send: send)
            } else if conversation.isPrivate, let membership {
                VStack(spacing: 8) {
                    Text(membership == "not_member" ? "Approve this device from one that already reads this chat." : "Can’t confirm access to this private chat yet.")
                        .font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary)
                    HStack {
                        if membership == "not_member" {
                            Button("Conversation devices") { showingDevices = true }
                        }
                        Button("Check Again") { engine.refresh() }
                    }.buttonStyle(KachdButtonStyle(.secondary))
                }.padding(12)
            } else if conversation.encryptionMode == "legacy-archive" {
                Text("This conversation is read-only.")
                    .font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary).padding(12)
            }
        }
    }

    private var plaintext: Bool {
        conversation.encryptionMode == "plaintext" ||
            (conversation.encryptionMode == "pending-setup" && engine.bootstrap?.capabilities.mlsDms == false)
    }

    private var writable: Bool { conversation.isPrivate ? membership == "ready" : plaintext }

    private var messagePath: String { "/api/v1/conversations/\(conversation.id)/messages" }

    private func startReply(_ message: DmMessageItem) {
        if editing != nil { draft = "" }
        editing = nil
        reply = message
        focus = UUID()
    }

    private func clearContext() {
        if editing != nil { draft = "" }
        editing = nil
        reply = nil
    }

    private func send() {
        guard !sending, !uploading else { return }
        sending = true
        let content = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        let request = PlainDmSend(content: content, replyToId: reply?.id, attachmentIds: attachments.map(\.id))
        engine.perform {
            defer { sending = false }
            if let editing {
                let updated: DmMessageItem = try await engine.rest(messagePath + "/\(editing.id)", method: "PATCH",
                    body: JSONEncoder().encode(["content": content])).decode()
                if let index = older.firstIndex(where: { $0.id == updated.id }) { older[index] = updated }
                engine.revision += 1
            } else if plaintext, !request.attachmentIds.isEmpty {
                let path = conversation.kind == "group" ? "/api/v1/groups/\(conversation.id)/messages" : messagePath
                try await engine.rest(path, method: "POST", body: JSONEncoder().encode(request))
                attachments.removeAll()
                engine.revision += 1
                sent += 1
            } else {
                try await engine.mutate(.sendDmMessage(conversationId: conversation.id, content: content, replyToId: reply?.id))
                sent += 1
            }
            draft = ""
            clearContext()
        }
    }

    private func importFile(_ result: Result<URL, Error>) {
        guard plaintext, !uploading, attachments.count < 10 else { return }
        uploading = true
        engine.perform {
            defer { uploading = false }
            let file = try result.get()
            let access = file.startAccessingSecurityScopedResource()
            defer { if access { file.stopAccessingSecurityScopedResource() } }
            let upload = try PickedUpload(file)
            let origin = engine.origin
            let fields = AttachmentPresign(filename: upload.filename, contentType: upload.contentType, sizeBytes: upload.sizeBytes, channelId: nil)
            let ticket: AttachmentTicket = try await engine.rest("/api/v1/attachments/presign", method: "POST", body: JSONEncoder().encode(fields)).decode()
            try await upload.put(ticket.uploadUrl, method: ticket.uploadMethod, origin: origin)
            guard engine.origin == origin else { throw CancellationError() }
            let confirmed: AttachmentRef = try await engine.rest("/api/v1/attachments/confirm", method: "POST",
                body: JSONEncoder().encode(["attachmentId": ticket.attachmentId])).decode()
            attachments.append(confirmed)
        }
    }

    private var canReact: Bool {
        engine.bootstrap?.capabilities.dmReactions == true && conversation.encryptionMode != "legacy-archive"
    }

    private func isPlaintext(_ message: DmMessageItem) -> Bool {
        message.ciphertextB64 == nil && ["plaintext", "pending-setup"].contains(message.encryptionMode)
    }

    private func displayText(_ msg: DmMessageItem) -> String {
        if msg.deletedAt != nil { return "Message deleted" }
        if msg.ciphertextB64 != nil && msg.content.isEmpty { return "Encrypted message" }
        return msg.content
    }

    private func chronological(_ messages: [DmMessageItem]) -> [DmMessageItem] {
        if messages.allSatisfy({ $0.seq != nil }) {
            return messages.sorted { ($0.seq ?? 0) < ($1.seq ?? 0) }
        }
        return messages.sorted { (messageDate($0.createdAt) ?? .distantPast) < (messageDate($1.createdAt) ?? .distantPast) }
    }

    private func fetchMessages() async throws -> [DmMessageItem] {
        let data = try await engine.call(.listDmMessages(conversationId: conversation.id, cursor: nil))
        try Task.checkCancellation()
        if conversation.isPrivate { membership = (try? data["mlsState"]?.decode(String.self)) ?? "unknown" }
        let head = chronological(try data.rows("dmMessages"))
        // Preserve rows displaced by new arrivals once we have paged back.
        // Without an overlap, restart at the new cursor rather than show a gap.
        if !older.isEmpty, let first = head.first, let overlap = previousHead.firstIndex(where: { $0.id == first.id }) {
            if overlap > 0 {
                let known = Set(older.map(\.id))
                older += previousHead.prefix(overlap).filter { !known.contains($0.id) }
            }
        } else {
            older.removeAll()
            before = try? data["next_cursor"]?.decode(String.self)
        }
        previousHead = head
        return head
    }

    private func loadOlder() {
        guard !loadingHistory, let before else { return }
        loadingHistory = true
        engine.perform {
            defer { loadingHistory = false }
            let data = try await engine.call(.listDmMessages(conversationId: conversation.id, cursor: before))
            guard self.before == before else { return }
            let page = chronological(try data.rows("dmMessages"))
            let known = Set(older.map(\.id))
            older = page.filter { !known.contains($0.id) } + older
            let next = try? data["next_cursor"]?.decode(String.self)
            self.before = page.isEmpty || next == before ? nil : next
        }
    }

    private func react(_ message: DmMessageItem, _ emoji: String) {
        engine.perform {
            let selected = message.reactions.contains { $0.emoji == emoji && $0.reactedByMe }
            let reactions: [ReactionSummary] = try await engine.rest(messagePath + "/\(message.id)/reactions",
                method: selected ? "DELETE" : "POST", body: JSONEncoder().encode(ToggleReactionRequest(emoji: emoji))).rows("reactions")
            if let index = older.firstIndex(where: { $0.id == message.id }) { older[index].reactions = reactions }
            engine.revision += 1
            reacted += 1
        }
    }
}

private struct PlainDmSend: Encodable {
    let content: String
    let replyToId: String?
    let attachmentIds: [String]
    let clientNonce = UUID().uuidString
}

struct GroupView: View {
    @EnvironmentObject private var engine: KachdEngine
    let group: DmConversationSummary
    var leave: () -> Void
    @State private var name = ""
    @State private var adding = false
    @State private var pending: DestructiveAction?
    var body: some View {
        SheetPage(title: "Manage Group") {
            Loaded(fetch: { try await engine.call(.listConversations).rows("conversations") as [DmConversationSummary] }) { rows in
                if let current = rows.first(where: { $0.id == group.id }) {
                    let owner = current.ownerId == engine.bootstrap?.user.id
                    let mutableRoster = current.encryptionMode != "openmls-v1"
                    if owner {
                        TextField("Group name", text: $name).field()
                        Button("Rename") { engine.perform { try await engine.mutate(.renameGroupDm(groupId: group.id, name: name)) } }.buttonStyle(KachdButtonStyle(.secondary)).disabled(name.isEmpty)
                    }
                    ForEach(current.participants, id: \.userId) { member in
                        HStack {
                            PresenceAvatar(name: member.displayName, size: 36, online: member.status == "online")
                            Text(member.displayName); Spacer()
                            if member.userId == current.ownerId { Text("Owner") }
                            else if owner {
                                Menu("Manage") {
                                    Button("Make Owner") { change("transfer", "POST", TransferGroupOwnerRequest(newOwnerUserId: member.userId)) }
                                    if mutableRoster {
                                        Button("Remove Member", role: .destructive) {
                                            pending = DestructiveAction(label: "Remove Member", detail: member.displayName) {
                                                change("members/\(member.userId)", "DELETE", Optional<String>.none)
                                            }
                                        }
                                    }
                                }
                            }
                        }.insetRow(leading: 64)
                    }
                    if owner && mutableRoster { Button("Add Members") { adding.toggle() }.buttonStyle(KachdButtonStyle(.secondary)) }
                    if adding && owner && mutableRoster {
                        Loaded(fetch: { try await engine.call(.listFriends).rows("friends") as [FriendUser] }) { rows in
                            ForEach(rows.filter { friend in !current.participants.contains { $0.userId == friend.userId } }, id: \.userId) { friend in
                                Button { change("members", "POST", GroupDmMembersRequest(userIds: [friend.userId])) } label: {
                                    SelectRow(title: friend.displayName, selected: false)
                                }.buttonStyle(PressRowStyle())
                            }
                        }
                    }
                    Button("Leave Group", role: .destructive) {
                        pending = DestructiveAction(label: "Leave Group", detail: current.title(me: engine.bootstrap?.user.id)) {
                            engine.perform { try await engine.mutate(.leaveGroupDm(groupId: group.id)); leave() }
                        }
                    }.buttonStyle(KachdButtonStyle(.danger))
                }
            }
        }.confirmDestructive($pending)
    }

    private func change<T: Encodable>(_ path: String, _ method: String, _ body: T) {
        engine.perform {
            if path == "members" || path.hasPrefix("members/") {
                let latest: DmConversationSummary = try await engine.rest("/api/v1/groups/\(group.id)").decode()
                guard latest.encryptionMode != "openmls-v1" else {
                    throw ClientFailure("Membership changes require a secure roster update for this group.")
                }
            }
            _ = try await engine.rest("/api/v1/groups/\(group.id)/\(path)", method: method, body: method == "DELETE" ? nil : JSONEncoder().encode(body))
            engine.revision += 1
        }
    }
}
