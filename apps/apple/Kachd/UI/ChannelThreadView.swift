import SwiftUI
import UniformTypeIdentifiers

struct ChannelThreadView: View {
    private enum Panel: String, Identifiable {
        case poll, threads, search, pins, members, voice
        var id: Self { self }
    }

    @EnvironmentObject private var engine: KachdEngine
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif
    @Environment(\.closeThread) private var closeThread
    @Environment(\.dismiss) private var dismiss
    let channelId: String, communityId: String, name: String
    var communityName = ""
    @State private var draft = ""
    @State private var query = ""
    @State private var reply: MessageItem?
    @State private var editing: MessageItem?
    @State private var deleting: MessageItem?
    @State private var deferredDeletion: MessageItem?
    @State private var voting: PollInfo?
    @State private var panel: Panel?
    @State private var focus: UUID?
    @State private var threadRoot: MessageItem?
    @State private var sending = false
    @State private var topic: String?
    @State private var pickingFile = false
    @State private var uploading = false
    @State private var attachments: [AttachmentRef] = []
    @State private var joiningVoice = false
    @State private var reactionTarget: MessageItem?
    @State private var permissions: UInt64 = 0
    @State private var channel: ChannelInfo?
    @State private var customEmojis: [String: CustomEmoji] = [:]
    @State private var editingChannel = false
    @State private var managingChannelPermissions = false
    @State private var reportingMessage: MessageItem?
    @State private var deletingChannel = false
    @State private var before: String?
    @State private var older: [MessageItem] = []
    @State private var sent = 0
    @State private var reacted = 0
    @State private var copiedText = 0
    @State private var loadingHistory = false

    private var canModerate: Bool { permissions & CommunityPermission.deleteMessages.mask != 0 }
    private var canManageChannel: Bool { permissions & CommunityPermission.manageChannels.mask != 0 }
    private var canManageRoles: Bool { permissions & CommunityPermission.manageRoles.mask != 0 }


    private var capabilities: ServerCapabilities? { engine.bootstrap?.capabilities }

    var body: some View {
        VStack(spacing: 0) {
            header
            Loaded(key: channelId, skeletons: 3, fetch: {
                let data = try await engine.call(.listMessages(channelId: channelId, cursor: nil))
                if older.isEmpty { before = try? data["next_cursor"]?.decode(String.self) }
                return try data.rows("messages") as [MessageItem]
            }) { items in
                let currentIds = Set(items.map(\.id))
                let rows = (older.filter { !currentIds.contains($0.id) } + items).sorted { (messageDate($0.createdAt) ?? .distantPast) < (messageDate($1.createdAt) ?? .distantPast) }
                let byID = Dictionary(rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
                ChatTimeline(rows: rows, stamp: \.createdAt, author: \.authorId,
                    emptyTitle: "No messages yet",
                    loadOlder: before == nil ? nil : { loadOlder() }, loadingOlder: loadingHistory,
                    onRead: { last in
                        _ = try? await engine.call(.markChannelRead(channelId: channelId, lastReadMessageId: last.id))
                    }) { msg, grouped in
                    messageRow(msg, grouped: grouped, parent: msg.replyToId.flatMap { byID[$0] })
                }
            }
            // Reserve the composer's actual height in the timeline viewport. A
            // safe-area overlay can cover the last row when the keyboard opens.
            .frame(maxHeight: .infinity)
            ChatComposer(draft: $draft, prompt: "Message #\(name)",
                         context: editing != nil ? "Editing message" : reply.map { "Reply to \($0.authorDisplayName)" },
                         detail: (editing ?? reply)?.content, busy: sending, focus: focus,
                         add: editing == nil && capabilities?.channelAttachments == true ? { pickingFile = true } : nil,
                         poll: editing == nil && capabilities?.channelPolls == true ? { panel = .poll } : nil,
                         files: editing == nil ? attachments : [], uploading: uploading,
                         removeFile: { id in attachments.removeAll { $0.id == id } },
                         cancel: clearContext, send: send)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(KachdTheme.surface1)
        #if os(iOS)
        .navigationTitle("").navigationBarTitleDisplayMode(.inline)
        .toolbar(sizeClass == .regular ? .visible : .hidden, for: .tabBar)
        .toolbar {
            ToolbarItem(placement: .principal) { channelTitle }
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    channelActions(compact: true)
                } label: { Label("Channel actions", systemImage: "ellipsis.circle") }
            }
        }
        .toolbarBackground(KachdTheme.surface1, for: .navigationBar)
        #endif
        .task {
            if engine.bootstrap?.capabilities.websocketRealtime == true {
                try? await engine.subscribe(channel: channelId)
                engine.revision += 1
            }
        }
        .task(id: communityId) {
            if capabilities?.channelReactions == true,
               let emojis: [CustomEmoji] = try? await engine.rest("/api/v1/communities/\(communityId)/emojis").rows("emojis"),
               !Task.isCancelled {
                customEmojis = Dictionary(emojis.map { (":\($0.name):", $0) }, uniquingKeysWith: { first, _ in first })
            }
        }
        .task {
            let channels: [ChannelInfo]? = try? await engine.call(.listChannels(communityId: communityId)).rows("channels")
            channel = channels?.first { $0.id == channelId }
            topic = channel?.topic
            permissions = await loadPermissions()
        }
        .fileImporter(isPresented: $pickingFile, allowedContentTypes: [.item]) { result in
            importFile(result)
        }
        .onDisappear {
            if engine.bootstrap?.capabilities.websocketRealtime == true {
                engine.perform { try? await engine.subscribe(channel: channelId, enabled: false) }
            }
        }
        #if os(macOS)
        .inspector(isPresented: Binding(
            get: { panel.map(isInspector) ?? false },
            set: { if !$0, panel.map(isInspector) == true { panel = nil } })) {
                if let panel { panelContent(panel).inspectorColumnWidth(min: 260, ideal: 320, max: 440) }
            }
        #endif
        .sheet(item: Binding(get: {
            #if os(macOS)
            return panel.flatMap { isInspector($0) ? nil : $0 }
            #else
            return panel
            #endif
        }, set: { panel = $0 }), onDismiss: {
            deleting = deferredDeletion
            deferredDeletion = nil
        }) { panelContent($0) }
        .sheet(item: $reactionTarget) { message in
            ReactionPicker(communityId: communityId) { emoji in
                if customEmojis[emoji] == nil && emoji.hasPrefix(":") {
                    engine.perform {
                        let emojis: [CustomEmoji] = try await engine.rest("/api/v1/communities/\(communityId)/emojis").rows("emojis")
                        customEmojis = Dictionary(emojis.map { (":\($0.name):", $0) }, uniquingKeysWith: { first, _ in first })
                    }
                }
                react(message, emoji)
            }
        }
        .sheet(item: $reportingMessage) { message in
            ContentReportForm(title: "Report Message", communityId: communityId, targetType: "message", targetId: message.id)
        }
        .sheet(isPresented: $managingChannelPermissions, onDismiss: {
            Task { permissions = await loadPermissions() }
        }) {
            if let channel {
                SheetPage(title: "Manage Channel Permissions") { ChannelPermissionsView(channel: channel, inSheet: true) }
            }
        }
        .sheet(isPresented: $editingChannel, onDismiss: {
            Task { permissions = await loadPermissions() }
        }) {
            if let channel {
                ChannelEditor(communityId: communityId, channel: channel) { saved in
                    self.channel = saved
                    topic = saved.topic
                }
            }
        }
        .confirmationDialog("Delete Channel", isPresented: $deletingChannel, titleVisibility: .visible) {
            Button("Delete Channel", role: .destructive) {
                engine.perform {
                    try await engine.rest("/api/v1/channels/\(channelId)", method: "DELETE")
                    engine.revision += 1
                    if let closeThread { closeThread() } else { dismiss() }
                }
            }
        }
        .kachdFeedback(.light, trigger: sent)
        .kachdFeedback(.selection, trigger: reacted)
        .kachdFeedback(.success, trigger: copiedText)
        .sheet(item: $voting) { VoteView(poll: $0, updated: updatePoll) }
        .confirmationDialog("Delete this message?", isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible, presenting: deleting) { msg in
                Button("Delete Message", role: .destructive) {
                    engine.perform {
                        try await engine.mutate(.deleteMessage(channelId: channelId, messageId: msg.id))
                        if let index = older.firstIndex(where: { $0.id == msg.id }) {
                            older[index].deletedAt = Date.now.ISO8601Format()
                            older[index].content = ""
                            older[index].attachments = []
                            older[index].reactions = []
                            older[index].poll = nil
                            older[index].pinned = false
                        }
                        if editing?.id == msg.id { clearContext() }
                        if reply?.id == msg.id { reply = nil }
                    }
                }
            }
    }

    private func loadPermissions() async -> UInt64 {
        guard let membership: CommunitySummary = try? await engine.rest("/api/v1/communities/\(communityId)").decode() else { return 0 }
        let base = membership.myPermissions
        if membership.myRole == "owner" || membership.myRole == "admin" { return base }
        let management = CommunityPermission.manageChannels.mask | CommunityPermission.manageRoles.mask
        // Only channel or role managers can see the server's active overrides.
        guard let overrides: [ChannelOverride] = try? await engine.rest("/api/v1/channels/\(channelId)/overrides").rows("overrides") else {
            return base & ~management
        }
        if overrides.isEmpty { return base }
        guard let user = engine.bootstrap?.user,
              let members: [CommunityMember] = try? await engine.rest("/api/v1/communities/\(communityId)/members?q=\(user.username)").rows("members"),
              let member = members.first(where: { $0.userId == user.id }),
              let roles: [CommunityRole] = try? await engine.call(.listRoles(communityId: communityId)).rows("roles") else { return base }
        let applicable = Set(member.roleIds + roles.filter(\.isDefault).map(\.id))
        let allow = overrides.filter { applicable.contains($0.roleId) }.reduce(UInt64(0)) { $0 | $1.allow }
        let deny = overrides.filter { applicable.contains($0.roleId) }.reduce(UInt64(0)) { $0 | $1.deny }
        return (base & ~deny) | allow
    }

    private func isInspector(_ panel: Panel) -> Bool {
        panel == .threads || panel == .search || panel == .pins || panel == .members
    }

    @ViewBuilder private func panelContent(_ item: Panel) -> some View {
        let embedded = KachdEngine.platform == "macos" && isInspector(item)
        switch item {
        case .poll: CreatePollView(channelId: channelId)
        case .threads: ChannelThreadsView(channelId: channelId, root: threadRoot, embedded: embedded) { panel = nil }
        case .search: resultSheet(pinned: false, embedded: embedded)
        case .pins: resultSheet(pinned: true, embedded: embedded)
        case .members: MembersView(communityId: communityId, embedded: embedded) { panel = nil }
        case .voice: voiceSheet
        }
    }

    private func loadOlder() {
        guard !loadingHistory, let before else { return }
        loadingHistory = true
        engine.perform {
            defer { loadingHistory = false }
            let data = try await engine.call(.listMessages(channelId: channelId, cursor: before))
            let page: [MessageItem] = try data.rows("messages")
            older.append(contentsOf: page)
            self.before = try? data["next_cursor"]?.decode(String.self)
        }
    }

    @ViewBuilder private var header: some View {
        #if os(macOS)
        WorkspaceHeader {
            channelTitle
            if let detail = topic?.isEmpty == false ? topic : (communityName.isEmpty ? nil : communityName) {
                Hairline(vertical: true).frame(height: 16)
                Text(detail).font(KachdTheme.small).foregroundStyle(KachdTheme.inkSecondary)
                    .lineLimit(1).help(detail)
            }
        } actions: {
            channelActions(compact: false)
            if let closeThread {
                Button(action: closeThread) { Label("Close channel", systemImage: "xmark").labelStyle(.iconOnly) }
                    .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
            }
        }
        #else
        if let topic, !topic.isEmpty {
            Text(topic).font(KachdTheme.small).foregroundStyle(KachdTheme.inkSecondary).lineLimit(1)
                .padding(.horizontal, 16).padding(.vertical, 6).frame(maxWidth: .infinity, alignment: .leading)
            Hairline()
        }
        #endif
    }

    private var channelTitle: some View {
        HStack(spacing: 6) {
            Text("#").font(KachdTheme.mono).foregroundStyle(KachdTheme.inkMuted)
            Text(channel?.name ?? name).font(KachdTheme.title).tracking(-0.25).lineLimit(1)
        }
        .accessibilityElement(children: .combine).accessibilityAddTraits(.isHeader)
        .layoutPriority(1)
    }

    @ViewBuilder private func channelActions(compact: Bool) -> some View {
        if channel != nil, canManageChannel || canManageRoles {
            Menu {
                if canManageChannel {
                    Button("Edit Channel", systemImage: "pencil") { editingChannel = true }
                    Button("Delete Channel", systemImage: "trash", role: .destructive) { deletingChannel = true }
                }
                Button("Channel Permissions", systemImage: "person.badge.key") { managingChannelPermissions = true }
            } label: { Label("Manage Channel", systemImage: "gearshape").labelStyle(.iconOnly) }
        }
        if capabilities?.pins == true { headerButton("Pins", "pin", .pins, compact: compact) }
        if capabilities?.channelPolls == true { headerButton("Create Poll", "chart.bar", .poll, compact: compact) }
        if capabilities?.threads == true { headerButton("Threads", "bubble.left.and.bubble.right", .threads, compact: compact) }
        if capabilities?.communitySearch == true { headerButton("Search", "magnifyingglass", .search, compact: compact) }
        if capabilities?.communityMembers == true { headerButton("Members & moderation", "person.2", .members, compact: compact) }
        if capabilities?.voiceChannels == true && capabilities?.livekitConfigured == true {
            headerButton("Voice channels", "speaker.wave.2", .voice, compact: compact)
        }
    }

    private func headerButton(_ title: String, _ icon: String, _ item: Panel, compact: Bool) -> some View {
        let show = {
            if item == .threads { threadRoot = nil }
            panel = item
        }
        return Group {
            if compact {
                Button(action: show) { Label(title, systemImage: icon) }
            } else {
                Button(action: show) { Label(title, systemImage: icon).labelStyle(.iconOnly) }
                    .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).help(title)
            }
        }
    }

    private var voiceSheet: some View {
        SheetPage(title: "Voice channels") {
            Loaded(fetch: { try await engine.call(.listChannels(communityId: communityId)).rows("channels") as [ChannelInfo] }) { channels in
                let voice = channels.filter(\.isVoiceChannel).sorted { $0.position < $1.position }
                if voice.isEmpty { Empty(title: "No voice channels", icon: "speaker.wave.2") }
                ForEach(voice) { channel in
                    let joined = engine.voiceChannel?.id == channel.id
                    Button {
                        joiningVoice = true
                        engine.perform {
                            defer { joiningVoice = false }
                            try await engine.toggleVoiceChannel(channel)
                        }
                    } label: {
                        InfoRow(icon: "speaker.wave.2", title: channel.name, detail: joined ? "Leave Voice" : "Join Voice")
                    }.buttonStyle(PressRowStyle()).disabled(joiningVoice)
                }
            }
        }
    }

    private func importFile(_ result: Result<URL, Error>) {
        guard !uploading, attachments.count < 10 else { return }
        uploading = true
        engine.perform {
            defer { uploading = false }
            let file = try result.get()
            let access = file.startAccessingSecurityScopedResource()
            defer { if access { file.stopAccessingSecurityScopedResource() } }
            let upload = try PickedUpload(file)
            let origin = engine.origin
            let request = AttachmentPresign(filename: upload.filename, contentType: upload.contentType,
                                            sizeBytes: upload.sizeBytes, channelId: channelId)
            let ticket: AttachmentTicket = try await engine.rest("/api/v1/attachments/presign", method: "POST",
                                                                  body: JSONEncoder().encode(request)).decode()
            try await upload.put(ticket.uploadUrl, method: ticket.uploadMethod, origin: origin)
            guard engine.origin == origin else { throw CancellationError() }
            let confirmed: AttachmentRef = try await engine.rest("/api/v1/attachments/confirm", method: "POST",
                body: JSONEncoder().encode(["attachmentId": ticket.attachmentId])).decode()
            attachments.append(confirmed)
        }
    }

    private func resultSheet(pinned: Bool, embedded: Bool) -> some View {
        SheetPage(title: pinned ? "Pinned messages" : "Search messages", embedded: embedded, close: { panel = nil }) {
            if !pinned { SearchField(prompt: "Search #\(name)", text: $query) }
            if pinned || !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Loaded(key: pinned ? "pins" : query, fetch: {
                    if pinned {
                        return try await engine.rest("/api/v1/channels/\(channelId)/messages?pinned=true").rows("messages") as [MessageItem]
                    }
                    try await Task.sleep(for: .milliseconds(250))
                    let result: SearchResponse = try await engine.call(.search(query: query, communityId: communityId)).decode()
                    return result.messages.filter { $0.channelId == channelId && $0.threadId == nil }
                }) { rows in
                    if rows.isEmpty {
                        Empty(title: pinned ? "No pinned messages" : "No matches",
                              icon: pinned ? "pin" : "magnifyingglass")
                    }
                    ForEach(rows) { msg in
                        messageRow(msg, grouped: false, parent: nil, browsingPanel: true)
                        Button("Reply") { startReply(msg); panel = nil }.buttonStyle(KachdButtonStyle(.ghost))
                        Hairline()
                    }
                }
            }
        }
    }

    private func messageRow(_ msg: MessageItem, grouped: Bool, parent: MessageItem?, browsingPanel: Bool = false) -> some View {
        ChatRow(author: msg.authorDisplayName, stamp: msg.createdAt, grouped: grouped, edited: msg.editedAt != nil,
                replyAction: msg.deletedAt == nil ? { startReply(msg); panel = nil } : nil) {
            if msg.replyToId != nil {
                ReplyQuote(title: parent.map { "Reply to \($0.authorDisplayName)" } ?? "Reply",
                           detail: parent?.deletedAt == nil ? parent?.content : "Message deleted")
            }
            if msg.pinned { StatusPill(text: "Pinned") }
            if msg.poll == nil || msg.poll?.question != msg.content {
                Text(msg.deletedAt == nil ? msg.content : "Message deleted")
                    .foregroundStyle(msg.deletedAt == nil ? KachdTheme.ink : KachdTheme.inkMuted)
                    .textSelection(.enabled)
            }
            ForEach(msg.attachments) { AttachmentRow(file: $0) }
            if let poll = msg.poll { PollCard(poll: poll, vote: { voting = poll }, updated: updatePoll) }
            let canAddReaction = !browsingPanel && capabilities?.channelReactions == true
            if msg.deletedAt == nil && !msg.reactions.isEmpty {
                ReactionFlow {
                    ForEach(msg.reactions, id: \.emoji) { reaction in
                        ReactionChip(reaction: reaction, customEmoji: customEmojis[reaction.emoji]) { react(msg, reaction.emoji) }
                    }
                    if canAddReaction {
                        Button { reactionTarget = msg } label: {
                            Label("Add Reaction", systemImage: "plus").labelStyle(.iconOnly)
                        }.buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
                    }
                }
            }
        }.contextMenu {
            if msg.deletedAt == nil {
                Button("Reply", systemImage: "arrowshape.turn.up.left") { startReply(msg); panel = nil }
                if !browsingPanel && capabilities?.channelReactions == true {
                    Button("Add Reaction", systemImage: "face.smiling") { reactionTarget = msg }
                }
                Button("Copy Text", systemImage: "doc.on.doc") { copyText(msg.content); copiedText += 1 }
                if capabilities?.threads == true {
                    Button("Start Thread", systemImage: "bubble.left.and.bubble.right") { threadRoot = msg; panel = .threads }
                }
                if capabilities?.pins == true, canModerate || canManageChannel {
                    Button(msg.pinned ? "Unpin Message" : "Pin Message", systemImage: msg.pinned ? "pin.slash" : "pin") {
                        engine.perform {
                            let updated: MessageItem = try await engine.rest("/api/v1/channels/\(channelId)/messages/\(msg.id)/pin",
                                method: msg.pinned ? "DELETE" : "POST").decode()
                            if let index = older.firstIndex(where: { $0.id == updated.id }) { older[index] = updated }
                            engine.revision += 1
                        }
                    }
                }
                if msg.authorId == engine.bootstrap?.user.id, capabilities?.channelMessageMutations == true {
                    Button("Edit Message", systemImage: "pencil") { reply = nil; editing = msg; draft = msg.content; focus = UUID(); panel = nil }
                }
                if capabilities?.channelMessageMutations == true, canModerate || msg.authorId == engine.bootstrap?.user.id {
                    Button("Delete Message", systemImage: "trash", role: .destructive) {
                        if browsingPanel && KachdEngine.platform == "ios" {
                            deferredDeletion = msg
                            panel = nil
                        } else {
                            deleting = msg
                        }
                    }
                }
                if !browsingPanel && engine.bootstrap?.user.id != msg.authorId {
                    Button("Report Message", systemImage: "flag", role: .destructive) { reportingMessage = msg }
                }
            }
        }
    }

    private func updatePoll(_ poll: PollInfo) {
        if let index = older.firstIndex(where: { $0.poll?.id == poll.id }) { older[index].poll = poll }
    }

    private func startReply(_ msg: MessageItem) {
        if editing != nil { draft = "" }
        editing = nil; reply = msg; focus = UUID()
    }

    private func clearContext() {
        if editing != nil { draft = "" }
        editing = nil; reply = nil
    }

    private func send() {
        guard !sending, !uploading else { return }
        sending = true
        let staged = attachments.map(\.id)
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        engine.perform {
            defer { sending = false }
            if let editing {
                let updated: MessageItem = try await engine.call(.editMessage(channelId: channelId, messageId: editing.id, content: text)).decode()
                if let index = older.firstIndex(where: { $0.id == updated.id }) { older[index] = updated }
                engine.refresh()
            } else {
                try await engine.mutate(.sendMessage(channelId: channelId, content: text, replyToId: reply?.id, attachmentIds: staged.isEmpty ? nil : staged))
                attachments.removeAll()
                sent += 1
            }
            draft = ""; clearContext()
        }
    }

    private func react(_ message: MessageItem, _ emoji: String) {
        engine.perform {
            let reaction: ReactionSummary = try await engine.call(.toggleReaction(channelId: channelId, messageId: message.id, emoji: emoji)).decode()
            if let index = older.firstIndex(where: { $0.id == message.id }) {
                older[index].reactions.removeAll { $0.emoji == reaction.emoji }
                if reaction.count > 0 { older[index].reactions.append(reaction) }
            }
            engine.refresh()
            reacted += 1
        }
    }
}

struct ChatTimeline<Row: Identifiable, Content: View>: View {
    let rows: [Row]
    let stamp: KeyPath<Row, String>
    let author: KeyPath<Row, String>
    let emptyTitle: String
    var loadOlder: (() -> Void)? = nil
    var loadingOlder = false
    var canRead = true
    let onRead: (Row) async -> Void
    @ViewBuilder var row: (Row, Bool) -> Content
    @Environment(\.scenePhase) private var phase
    @State private var following = true
    @State private var endVisible = false

    var body: some View {
        ScrollViewReader { proxy in
            GeometryReader { viewport in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        if rows.isEmpty { Empty(title: emptyTitle, icon: "bubble.left") }
                        if let loadOlder {
                            Button(loadingOlder ? "Loading…" : "Load Older Messages", action: loadOlder)
                                .buttonStyle(KachdButtonStyle(.ghost)).disabled(loadingOlder)
                        }
                        ForEach(Array(rows.enumerated()), id: \.element.id) { index, item in
                            let previous = index > 0 ? rows[index - 1] : nil
                            let newDay = previous.map { localDay($0[keyPath: stamp]) != localDay(item[keyPath: stamp]) } ?? true
                            if newDay {
                                DayDivider(stamp: item[keyPath: stamp])
                            }
                            let grouped = !newDay && previous?[keyPath: author] == item[keyPath: author] &&
                                isClose(previous?[keyPath: stamp], item[keyPath: stamp])
                            row(item, grouped).id(item.id)
                        }
                        // Lazy stacks can construct offscreen rows. Acknowledge only when
                        // the bottom edge is actually in view and this scene is active.
                        Color.clear.frame(height: 1).id("latest")
                            .onAppear { following = true }
                            .onDisappear { following = false; endVisible = false }
                            .onGeometryChange(for: Bool.self) { proxy in
                                let edge = proxy.frame(in: .scrollView).maxY
                                return edge >= 0 && edge <= viewport.size.height + 1
                            } action: { endVisible = $0 }
                            .task(id: canRead && endVisible && phase == .active ? rows.last?.id : nil) {
                                if canRead, endVisible, phase == .active, let last = rows.last {
                                    await onRead(last)
                                }
                            }
                    }
                    .padding(.horizontal, 16).padding(.bottom, 8)
                    // Keeping even a short history as tall as the visible area
                    // avoids an invalid bottom offset as the keyboard changes size.
                    .frame(maxWidth: .infinity, minHeight: viewport.size.height, alignment: .bottomLeading)
                }
                .defaultScrollAnchor(.bottom)
                .onChange(of: rows.last?.id) {
                    if following { proxy.scrollTo("latest", anchor: .bottom) }
                }
            }
        }.frame(maxHeight: .infinity)
    }
    private func isClose(_ previous: String?, _ current: String) -> Bool {
        guard let previous, let earlier = messageDate(previous), let later = messageDate(current) else { return false }
        return (0...300).contains(later.timeIntervalSince(earlier))
    }

}

struct ChatRow<Content: View>: View {
    let author: String
    let stamp: String
    let grouped: Bool
    var edited = false
    var replyAction: (() -> Void)? = nil
    @ViewBuilder var content: Content
    @State private var hovered = false

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            if grouped { Color.clear.frame(width: 36, height: 1).accessibilityHidden(true) }
            else { PresenceAvatar(name: author, size: 36) }
            VStack(alignment: .leading, spacing: 5) {
                if !grouped || edited {
                    HStack(spacing: 8) {
                        if !grouped {
                            Text(author).font(KachdTheme.author).foregroundStyle(KachdTheme.ink)
                            Text(formatTime(stamp)).font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkMuted)
                        }
                        if edited { Text("edited").font(KachdTheme.caption).foregroundStyle(KachdTheme.inkMuted) }
                    }
                }
                content
            }
            .frame(maxWidth: 560, alignment: .leading)
        }
        .padding(.top, grouped ? 3 : 12).padding(.bottom, 3)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        #if os(macOS)
        .background(hovered ? KachdTheme.surface2 : .clear, in: .rect(cornerRadius: 6, style: .continuous))
        .overlay(alignment: .topTrailing) {
            if hovered, let replyAction {
                Button(action: replyAction) { Label("Reply", systemImage: "arrowshape.turn.up.left").labelStyle(.iconOnly) }
                    .buttonStyle(KachdButtonStyle(.secondary, iconOnly: true))
            }
        }
        .onHover { hovered = $0 }
        #endif
    }
}

private struct DayDivider: View {
    let stamp: String
    var body: some View {
        HStack(spacing: 10) {
            Rectangle().fill(KachdTheme.hairline).frame(height: 1)
            StatusPill(text: formatDayHeader(stamp))
            Rectangle().fill(KachdTheme.hairline).frame(height: 1)
        }.padding(.vertical, 8).accessibilityAddTraits(.isHeader)
    }
}

struct ReplyQuote: View {
    let title: String
    var detail: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(KachdTheme.caption.weight(.semibold))
            if let detail, !detail.isEmpty { Text(detail).font(KachdTheme.caption).lineLimit(1) }
        }.foregroundStyle(KachdTheme.inkSecondary)
            .padding(.leading, 8)
            .overlay(alignment: .leading) { Rectangle().fill(KachdTheme.primary).frame(width: 2) }
    }
}

struct ChatComposer: View {
    @Binding var draft: String
    let prompt: String
    var context: String? = nil
    var detail: String? = nil
    var busy = false
    var focus: UUID? = nil
    var add: (() -> Void)? = nil
    var poll: (() -> Void)? = nil
    var files: [AttachmentRef] = []
    var uploading = false
    var removeFile: ((String) -> Void)? = nil
    var cancel: (() -> Void)? = nil
    let send: () -> Void
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 0) {
            if let context {
                HStack {
                    ReplyQuote(title: context, detail: detail)
                    Spacer(minLength: 0)
                    Button { cancel?() } label: { Label("Cancel", systemImage: "xmark").labelStyle(.iconOnly) }
                        .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
                }.padding(.leading, 8)
                Hairline()
            }
            if uploading || !files.isEmpty {
                ScrollView(.horizontal) {
                    HStack(spacing: 8) {
                        ForEach(files) { file in
                            HStack(spacing: 0) {
                                Label(file.filename, systemImage: "paperclip").font(KachdTheme.monoSmall).lineLimit(1)
                                Button { removeFile?(file.id) } label: {
                                    Label("Remove \(file.filename)", systemImage: "xmark").labelStyle(.iconOnly)
                                }.buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
                            }
                            .padding(.leading, 8).background(KachdTheme.surface3, in: .rect(cornerRadius: 6, style: .continuous))
                        }
                        if uploading { Text("Uploading…").font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkSecondary) }
                    }.padding(.vertical, 4)
                }.scrollIndicators(.hidden)
            }
            HStack(alignment: .bottom, spacing: 6) {
                if add != nil || poll != nil {
                    Menu {
                        if let add {
                            Button(action: add) { Label("Attach file", systemImage: "paperclip") }.disabled(uploading || files.count >= 10)
                        }
                        if let poll { Button(action: poll) { Label("Create Poll", systemImage: "chart.bar") } }
                    } label: {
                        Label("Add to message", systemImage: "plus").labelStyle(.iconOnly)
                            .frame(width: KachdTheme.iconTarget, height: KachdTheme.iconTarget)
                            .contentShape(Rectangle())
                    }
                    #if os(macOS)
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                    #endif
                    .foregroundStyle(KachdTheme.inkSecondary)
                }
                TextField(prompt, text: $draft, prompt: Text(prompt).foregroundStyle(KachdTheme.inkMuted), axis: .vertical)
                    .textFieldStyle(.plain).focusEffectDisabled().focused($focused).lineLimit(1...5)
                    .padding(.horizontal, 4).padding(.vertical, 6)
                    .frame(minHeight: KachdTheme.iconTarget, alignment: .center)
                    .tint(KachdTheme.primary)
                Button(action: send) {
                    Label("Send", systemImage: "arrow.up").labelStyle(.iconOnly)
                }.buttonStyle(KachdButtonStyle(.primary, iconOnly: true)).disabled(!canSend)
            }
            .padding(.top, 4)
        }
        .disabled(busy).padding(8)
        .background(KachdTheme.surface2, in: .rect(cornerRadius: 12, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(focused ? KachdTheme.primary : KachdTheme.hairlineStrong)
                .allowsHitTesting(false)
        }
        .padding(.horizontal, 16).padding(.vertical, 8)
        .background(KachdTheme.surface1)
        .onChange(of: focus) { if focus != nil { focused = true } }
    }

    private var canSend: Bool {
        !busy && !uploading && (!files.isEmpty || !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
    }
}

struct ReactionChip: View {
    let reaction: ReactionSummary
    var customEmoji: CustomEmoji? = nil
    let toggle: () -> Void

    var body: some View {
        Button(action: toggle) {
            HStack(spacing: 4) {
                if let customEmoji {
                    AsyncImage(url: URL(string: customEmoji.imageUrl)) { image in image.resizable().scaledToFit() }
                        placeholder: { Image(systemName: "face.smiling") }
                        .frame(width: 18, height: 18).accessibilityLabel(customEmoji.name)
                } else {
                    Text(reaction.emoji)
                }
                Text(compactCount(reaction.count))
            }.font(KachdTheme.monoSmall)
                .foregroundStyle(reaction.reactedByMe ? KachdTheme.ink : KachdTheme.inkSecondary)
                .padding(.horizontal, 7).padding(.vertical, 4)
                .background(reaction.reactedByMe ? KachdTheme.primaryTint : KachdTheme.surface2, in: .rect(cornerRadius: 6, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(reaction.reactedByMe ? KachdTheme.primary : KachdTheme.hairline))
                .frame(minWidth: KachdTheme.iconTarget, minHeight: KachdTheme.iconTarget)
                .contentShape(Rectangle())
        }.buttonStyle(PressRowStyle())
            .accessibilityAddTraits(reaction.reactedByMe ? .isSelected : [])
    }
}

struct ReactionFlow: Layout {
    private func positions(width: CGFloat, subviews: Subviews) -> (CGFloat, [CGPoint]) {
        var points: [CGPoint] = []
        var x: CGFloat = 0, y: CGFloat = 0, height: CGFloat = 0
        for view in subviews {
            let size = view.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > width { x = 0; y += height + 6; height = 0 }
            points.append(CGPoint(x: x, y: y))
            x += size.width + 6
            height = max(height, size.height)
        }
        return (y + height, points)
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? subviews.reduce(0) { $0 + $1.sizeThatFits(.unspecified).width + 6 }
        return CGSize(width: width, height: positions(width: width, subviews: subviews).0)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let points = positions(width: bounds.width, subviews: subviews).1
        for (view, point) in zip(subviews, points) {
            view.place(at: CGPoint(x: bounds.minX + point.x, y: bounds.minY + point.y), proposal: .unspecified)
        }
    }
}

private struct PollCard: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let poll: PollInfo
    let vote: () -> Void
    let updated: (PollInfo) -> Void
    @State private var saving = false
    @State private var feedback = 0

    private var closed: Bool { poll.closed || (poll.expiresAt.flatMap(messageDate).map { $0 <= .now } ?? false) }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(poll.question).font(KachdTheme.section)
            ForEach(poll.options) { option in
                if closed {
                    optionRow(option)
                } else {
                    Button {
                        if poll.allowMultiple { vote() } else { update(vote: option.id) }
                    } label: { optionRow(option) }
                        .buttonStyle(PressRowStyle()).disabled(saving)
                        .accessibilityAddTraits(option.votedByMe ? .isSelected : [])
                }
            }
            HStack {
                Text("^[\(poll.totalVotes) vote](inflect: true)").font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkMuted)
                Spacer()
                if closed {
                    Text("Closed").font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary)
                } else {
                    if poll.allowMultiple {
                        Button(poll.options.contains(where: \.votedByMe) ? "Change Vote" : "Vote", action: vote)
                            .buttonStyle(KachdButtonStyle(.secondary)).disabled(saving)
                    }
                    if poll.options.contains(where: \.votedByMe) {
                        Button("Clear Vote") { update(vote: nil) }.buttonStyle(KachdButtonStyle(.ghost)).disabled(saving)
                    }
                }
            }
        }.card().kachdFeedback(.selection, trigger: feedback)
    }

    private func optionRow(_ option: PollOptionInfo) -> some View {
        let fraction = min(1, Double(option.votes) / Double(max(1, poll.totalVotes)))
        return VStack(alignment: .leading, spacing: 5) {
            HStack {
                if option.votedByMe { Image(systemName: "checkmark.circle.fill").foregroundStyle(KachdTheme.primary) }
                Text(option.label).frame(maxWidth: .infinity, alignment: .leading)
                Text("\(fraction.formatted(.percent.precision(.fractionLength(0)))) · \(option.votes)")
                    .font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkSecondary)
            }
            GeometryReader { geometry in
                Capsule().fill(KachdTheme.surface4)
                    .overlay(alignment: .leading) {
                        Capsule().fill(option.votedByMe ? KachdTheme.primary : KachdTheme.inkMuted)
                            .frame(width: geometry.size.width * fraction)
                            .animation(reduceMotion ? nil : .easeOut(duration: 0.24), value: fraction)
                    }
            }.frame(height: 2).accessibilityHidden(true)
        }
        .padding(.horizontal, 8).padding(.vertical, 6)
        .frame(minHeight: KachdTheme.iconTarget)
        .background(option.votedByMe ? KachdTheme.primaryTint : .clear, in: .rect(cornerRadius: 6, style: .continuous))
        .contentShape(Rectangle())
    }

    private func update(vote option: String?) {
        saving = true
        engine.perform {
            defer { saving = false }
            let result: PollInfo
            if let option {
                result = try await engine.call(.votePoll(channelId: poll.channelId, pollId: poll.id, optionIds: [option])).decode()
            } else {
                result = try await engine.rest("/api/v1/channels/\(poll.channelId)/polls/\(poll.id)/vote", method: "DELETE").decode()
            }
            updated(result)
            engine.refresh()
            feedback += 1
        }
    }
}

private struct VoteView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let poll: PollInfo
    let updated: (PollInfo) -> Void
    @State private var selected: Set<String> = []
    @State private var saving = false
    @State private var feedback = 0

    var body: some View {
        SheetPage(title: poll.question) {
            ForEach(poll.options) { option in
                Button {
                    if !selected.insert(option.id).inserted { selected.remove(option.id) }
                    feedback += 1
                } label: { SelectRow(title: option.label, selected: selected.contains(option.id)) }
                    .buttonStyle(PressRowStyle())
            }
            Button("Submit Vote") {
                saving = true
                engine.perform {
                    defer { saving = false }
                    let result: PollInfo = try await engine.call(.votePoll(channelId: poll.channelId, pollId: poll.id, optionIds: Array(selected))).decode()
                    updated(result)
                    engine.refresh()
                    dismiss()
                }
            }.buttonStyle(KachdButtonStyle(.primary)).disabled(selected.isEmpty || saving)
        }.onAppear { selected = Set(poll.options.filter(\.votedByMe).map(\.id)) }
            .kachdFeedback(.selection, trigger: feedback)
    }
}

private struct CreatePollView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let channelId: String
    @State private var question = ""
    @State private var options = ["", ""]
    @State private var multiple = false
    @State private var expiryHours = 0
    @State private var creating = false

    var body: some View {
        SheetPage(title: "Create Poll") {
            TextField("Question", text: $question).field()
            ForEach(options.indices, id: \.self) { index in
                HStack {
                    TextField("Option \(index + 1)", text: $options[index]).field()
                    if options.count > 2 {
                        Button { options.remove(at: index) } label: { Label("Remove Option \(index + 1)", systemImage: "minus.circle").labelStyle(.iconOnly) }
                            .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
                    }
                }
            }
            if options.count < 10 { Button("Add Option") { options.append("") }.buttonStyle(KachdButtonStyle(.secondary)) }
            Toggle("Allow multiple choices", isOn: $multiple)
            Picker("Closes after", selection: $expiryHours) {
                Text("No expiry").tag(0)
                Text("1 hour").tag(1)
                Text("24 hours").tag(24)
                Text("7 days").tag(168)
            }.pickerStyle(.menu)
            Button("Create Poll") {
                creating = true
                engine.perform {
                    defer { creating = false }
                    try await engine.mutate(.createPoll(channelId: channelId,
                        request: .init(question: cleanQuestion, options: cleanOptions, allowMultiple: multiple,
                                       expiresInSeconds: expiryHours == 0 ? nil : Int64(expiryHours) * 3600)))
                    dismiss()
                }
            }.buttonStyle(KachdButtonStyle(.primary))
                .disabled(creating || !(1...300).contains(cleanQuestion.unicodeScalars.count) ||
                          !cleanOptions.allSatisfy { (1...100).contains($0.unicodeScalars.count) })
        }
    }

    private var cleanQuestion: String { question.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var cleanOptions: [String] { options.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) } }
}

private struct ChannelThreadsView: View {
    @EnvironmentObject private var engine: KachdEngine
    let channelId: String
    let root: MessageItem?
    var embedded = false
    var close: (() -> Void)? = nil
    @State private var title = ""
    @State private var selected: ThreadSummary?
    @State private var creating = false
    @State private var saving = false

    private var path: String { "/api/v1/channels/\(channelId)/threads" }

    var body: some View {
        SheetPage(title: "Threads", destination: SheetDestination(item: $selected) { ThreadMessagesView(thread: $0) },
                  embedded: embedded, close: close) {
            if creating || root != nil {
                if let root { ReplyQuote(title: root.authorDisplayName, detail: root.content) }
                TextField("Thread title", text: $title).field()
                Button("Start Thread") {
                    saving = true
                    engine.perform {
                        defer { saving = false }
                        let request = CreateThreadRequest(title: title, rootMessageId: root?.id)
                        selected = try await engine.rest(path, method: "POST", body: JSONEncoder().encode(request)).decode()
                        engine.revision += 1; creating = false; title = ""
                    }
                }.buttonStyle(KachdButtonStyle(.primary))
                    .disabled(saving || !(1...100).contains(title.trimmingCharacters(in: .whitespacesAndNewlines).unicodeScalars.count))
            } else { Button("Start Thread") { creating = true }.buttonStyle(KachdButtonStyle(.primary)) }
            Loaded(fetch: { try await engine.rest(path).rows("threads") as [ThreadSummary] }) { rows in
                if rows.isEmpty { Empty(title: "No threads yet", icon: "bubble.left.and.bubble.right") }
                ForEach(rows) { thread in
                    Button { selected = thread } label: {
                        InfoRow(icon: "bubble.left", title: thread.title, detail: "\(thread.messageCount) \(thread.messageCount == 1 ? "reply" : "replies") · \(formatRelative(thread.lastMessageAt ?? thread.createdAt))")
                    }.buttonStyle(PressRowStyle())
                }
            }
        }
    }
}

private struct ThreadMessagesView: View {
    @EnvironmentObject private var engine: KachdEngine
    let thread: ThreadSummary
    @State private var draft = ""
    @State private var sending = false
    @State private var sent = 0

    var body: some View {
        Page(title: thread.title) {
            Loaded(fetch: { try await engine.rest("/api/v1/threads/\(thread.id)/messages").rows("messages") as [MessageItem] }) { rows in
                if rows.isEmpty { Empty(title: "No replies yet", icon: "bubble.left") }
                ForEach(rows.sorted { (messageDate($0.createdAt) ?? .distantPast) < (messageDate($1.createdAt) ?? .distantPast) }) { msg in
                    ChatRow(author: msg.authorDisplayName, stamp: msg.createdAt, grouped: false, edited: msg.editedAt != nil) {
                        Text(msg.deletedAt == nil ? msg.content : "Message deleted").textSelection(.enabled)
                        ForEach(msg.attachments) { AttachmentRow(file: $0) }
                    }
                }
            }
        }.safeAreaInset(edge: .bottom) {
            if !thread.archived {
                ChatComposer(draft: $draft, prompt: "Reply in thread", busy: sending) {
                    sending = true
                    engine.perform {
                        defer { sending = false }
                        let message = SendMessageRequest(content: draft.trimmingCharacters(in: .whitespacesAndNewlines))
                        try await engine.rest("/api/v1/threads/\(thread.id)/messages", method: "POST", body: JSONEncoder().encode(message))
                        engine.revision += 1; draft = ""; sent += 1
                    }
                }
            }
        }.kachdFeedback(.light, trigger: sent)
    }
}

struct AttachmentRow: View {
    let file: AttachmentRef

    var body: some View {
        DownloadButton(path: "/api/v1/attachments/\(file.id)", filename: file.filename,
                       label: "\(file.filename) · \(ByteCountFormatter.string(fromByteCount: file.sizeBytes, countStyle: .file))",
                       icon: "paperclip")
    }
}

struct CustomEmoji: Decodable, Identifiable {
    let id: String
    let name: String
    let imageUrl: String
}

struct ReactionPicker: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    var communityId: String? = nil
    let choose: (String) -> Void
    @State private var input = ""

    private let symbols: [UInt32] = [0x1F44D, 0x1F44E, 0x2764, 0x1F602, 0x1F389, 0x1F525, 0x1F440, 0x1F64C,
                                    0x1F60A, 0x1F62E, 0x1F622, 0x1F621, 0x1F914, 0x1F4AF, 0x2728, 0x2705,
                                    0x1F64F, 0x1F4A1, 0x1F680, 0x1F44F, 0x1F3C6, 0x1F4AA, 0x1F60D, 0x1F91D,
                                    0x1F923, 0x1F92F, 0x1F618, 0x1F607, 0x1F60E, 0x1F928, 0x1F634, 0x1F47B]

    var body: some View {
        SheetPage(title: "Add Reaction") {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 44))], spacing: 6) {
                ForEach(symbols, id: \.self) { value in
                    if let scalar = UnicodeScalar(value) {
                        let emoji = String(scalar) + (value == 0x2764 ? "\u{FE0F}" : "")
                        Button(emoji) { select(emoji) }.buttonStyle(KachdButtonStyle(.secondary, iconOnly: true))
                    }
                }
            }
            TextField("Emoji", text: $input).field().onSubmit { if valid { select(input) } }
            Button("Add Reaction") { select(input) }.buttonStyle(KachdButtonStyle(.primary)).disabled(!valid)
            if let communityId {
                Loaded(fetch: { try await engine.rest("/api/v1/communities/\(communityId)/emojis").rows("emojis") as [CustomEmoji] }) { emojis in
                    ForEach(emojis) { emoji in
                        Button { select(":\(emoji.name):") } label: {
                            HStack {
                                AsyncImage(url: URL(string: emoji.imageUrl)) { image in image.resizable().scaledToFit() }
                                    placeholder: { Image(systemName: "face.smiling") }
                                    .frame(width: 24, height: 24)
                                Text(emoji.name)
                            }
                        }.buttonStyle(KachdButtonStyle(.secondary))
                    }
                }
            }
        }
    }

    private var valid: Bool {
        input.count == 1 && input.unicodeScalars.contains {
            $0.properties.isEmojiPresentation || ($0.properties.isEmoji && input.unicodeScalars.count > 1)
        }
    }

    private func select(_ emoji: String) {
        choose(emoji)
        dismiss()
    }
}

struct AttachmentPresign: Encodable {
    let filename: String
    let contentType: String
    let sizeBytes: Int64
    let channelId: String?
}

struct AttachmentTicket: Decodable {
    let attachmentId: String
    let uploadUrl: String
    let uploadMethod: String
}

private final class UploadWithoutRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

struct PickedUpload {
    let file: URL
    let filename: String
    let contentType: String
    let sizeBytes: Int64

    init(_ file: URL) throws {
        let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey, .contentTypeKey])
        guard values.isRegularFile == true, let size = values.fileSize, size > 0 else {
            throw ClientFailure("Choose a nonempty file.")
        }
        self.file = file
        filename = file.lastPathComponent
        sizeBytes = Int64(size)
        contentType = values.contentType?.preferredMIMEType ?? "application/octet-stream"
    }

    func put(_ destination: String, method: String = "PUT", origin: String) async throws {
        guard let base = URL(string: origin), let url = URL(string: destination, relativeTo: base)?.absoluteURL,
              url.user == nil, url.password == nil, method == "PUT",
              url.scheme == "https" || (base.scheme == "http" && url.scheme == base.scheme && url.host == base.host && url.port == base.port) else {
            throw ClientFailure("The server returned an invalid upload URL.")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        let session = URLSession(configuration: config, delegate: UploadWithoutRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (_, response) = try await session.upload(for: request, fromFile: file)
        guard let status = (response as? HTTPURLResponse)?.statusCode, (200..<300).contains(status) else {
            throw ClientFailure("The storage service declined the upload.")
        }
    }
}
