import SwiftUI

extension DmConversationSummary {
    var isPrivate: Bool { encryptionMode == "openmls-v1" && !(mlsGroupId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    func title(me: String?) -> String {
        let title = name ?? participants.filter { $0.userId != me }.map(\.displayName).joined(separator: ", ")
        return title.isEmpty ? "Conversation" : title
    }
}

@MainActor
func directConversation(with friend: FriendUser, using engine: KachdEngine) async throws -> DmConversationSummary {
    let rows: [DmConversationSummary] = try await engine.call(.listConversations).rows("conversations")
    if let existing = rows.first(where: { row in
        row.kind != "group" && row.participants.contains { $0.userId == friend.userId }
    }) { return existing }
    let row: DmConversationSummary = try await engine.call(.createDm(request: .init(peerUserId: friend.userId))).decode()
    engine.revision += 1
    return row
}

struct ConversationSidebarRow: View {
    let conversation: DmConversationSummary
    let me: String?

    var body: some View {
        let title = conversation.title(me: me)
        let peer = conversation.kind == "group" ? nil : conversation.participants.first { $0.userId != me }
        HStack(spacing: 6) {
            PresenceAvatar(name: title, size: 22, online: peer?.status == "online", cutout: KachdTheme.canvas)
            Text(title).lineLimit(1)
            if conversation.isPrivate { ConversationLock() }
            Spacer(minLength: 0)
            if let stamp = conversation.lastMessageAt {
                Text(formatRelative(stamp)).font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkMuted).fixedSize()
            }
            UnreadBadge(count: conversation.unreadCount)
        }
    }
}

private struct ConversationLock: View {
    var body: some View {
        Image(systemName: "lock.fill").font(.system(size: 10, weight: .medium))
            .foregroundStyle(KachdTheme.statusEncrypted).accessibilityLabel("Encrypted")
    }
}

struct MessagesView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.openThread) private var openThread
    @State private var query = ""
    @State private var sheet: String?
    @State private var opened: DmConversationSummary?

    var body: some View {
        Page(title: "Messages", spacing: 0, inset: 0) {
            SearchField(prompt: "Search conversations", text: $query).padding(.horizontal, 16).padding(.top, 12)
            HStack(spacing: 8) {
                Button { sheet = "Compose" } label: {
                    Label("New DM", systemImage: "square.and.pencil").frame(maxWidth: .infinity)
                }
                .buttonStyle(KachdButtonStyle(.primary))
                Button { sheet = "Friends" } label: {
                    HStack(spacing: 6) {
                        Label("Friends", systemImage: "person.2")
                        Loaded(compact: true, fetch: { try await friendRequests().filter { $0.direction == "incoming" && $0.status == "pending" }.count }) { count in
                            UnreadBadge(count: Int64(count))
                        }
                    }
                    .frame(maxWidth: .infinity)
                }.buttonStyle(KachdButtonStyle(.secondary))
            }.padding(.horizontal, 16).padding(.vertical, 12)
            Hairline()
            if engine.bootstrap?.capabilities.mlsDms == true {
                Loaded(compact: true, fetch: { try await engine.call(.mlsStatus).decode(MlsStatusSummary.self) }) { status in
                    if !status.enrolled {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 10) {
                                Image(systemName: "lock.shield").foregroundStyle(KachdTheme.statusEncrypted)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Set up private messaging").font(KachdTheme.section)
                                }
                            }
                            Button { sheet = "Enroll" } label: {
                                Text("Set Up This Device").frame(maxWidth: .infinity)
                            }.buttonStyle(KachdButtonStyle(.primary))
                        }.card().padding(.horizontal, 16).padding(.top, 12)
                    }
                }
            }
            Loaded(skeletons: 4, fetch: { try await engine.call(.listConversations).rows("conversations") as [DmConversationSummary] }) { rows in
                let filtered = rows.filter { query.isEmpty || $0.title(me: engine.bootstrap?.user.id).localizedCaseInsensitiveContains(query) }
                if filtered.isEmpty {
                    Empty(title: query.isEmpty ? "No conversations" : "No matches",
                          icon: "bubble.left.and.bubble.right",
                          action: query.isEmpty ? "New DM" : "Clear search") {
                        if query.isEmpty { sheet = "Compose" } else { query = "" }
                    }
                }
                ForEach(filtered) { row in
                    ThreadLink(route: .dm(row)) { conversationRow(row) }
                }
            }
        }
        .navigationDestination(item: $opened) { row in DmThreadView(conversation: row) }
        .sheet(isPresented: Binding(get: { sheet != nil }, set: { if !$0 { sheet = nil } })) {
            if sheet == "Compose" {
                ComposeDMView { row in
                    if let openThread { openThread(.dm(row)) }
                    else { opened = row }
                }
            } else if sheet == "Enroll" { MlsEnrollmentView() }
            else { FriendsView() }
        }
    }

    private func friendRequests() async throws -> [FriendRequestItem] {
        try await engine.call(.listFriends).rows("requests")
    }

    private func conversationRow(_ row: DmConversationSummary) -> some View {
        let participant = row.kind == "group" ? nil : row.participants.first { $0.userId != engine.bootstrap?.user.id }
        let title = row.title(me: engine.bootstrap?.user.id)
        return HStack(spacing: 12) {
            PresenceAvatar(name: title, size: 40, online: participant.map { $0.status == "online" })
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Text(title).font(KachdTheme.author).lineLimit(1)
                    if row.isPrivate { ConversationLock() }
                }
                if let preview = row.lastMessagePreview, !preview.isEmpty {
                    Text(preview).font(KachdTheme.small).foregroundStyle(KachdTheme.inkSecondary).lineLimit(1)
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
            VStack(alignment: .trailing, spacing: 6) {
                if let stamp = row.lastMessageAt { Text(formatRelative(stamp)).font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkMuted) }
                UnreadBadge(count: row.unreadCount)
            }
        }.insetRow(leading: 68)
    }
}

struct ComposeDMView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let open: (DmConversationSummary) -> Void
    @State private var busy = false
    @State private var group = false
    @State private var name = ""
    @State private var selected: Set<String> = []
    var body: some View {
        SheetPage(title: "New DM") {
            KachdSegmentedControl(label: "Conversation", options: [(false, "Direct Message"), (true, "Group DM")], selection: $group)
                .onChange(of: group) { selected.removeAll() }
            if group { TextField("Group name", text: $name).field() }
            Loaded(fetch: { try await engine.call(.listFriends).rows("friends") as [FriendUser] }) { friends in
                if friends.isEmpty { Text("Add friends to start a conversation.") }
                ForEach(friends, id: \.userId) { friend in
                    Button { if !group { selected = [friend.userId] }
                        else if !selected.insert(friend.userId).inserted { selected.remove(friend.userId) }
                    } label: { SelectRow(title: friend.displayName, selected: selected.contains(friend.userId)) }
                        .buttonStyle(PressRowStyle())
                }
            }
            Button {
                guard let first = selected.first, !busy else { return }
                busy = true
                engine.perform {
                    defer { busy = false }
                    let command: Command = group ? .createGroupDm(request: .init(name: name, memberUserIds: Array(selected)))
                        : .createDm(request: .init(peerUserId: first))
                    let row: DmConversationSummary = try await engine.call(command).decode()
                    engine.revision += 1
                    dismiss()
                    open(row)
                }
            } label: {
                Text("Start Conversation").frame(maxWidth: .infinity)
            }.buttonStyle(KachdButtonStyle(.primary)).disabled(selected.isEmpty || busy)
        }
    }
}

struct FriendsView: View {
    @EnvironmentObject private var engine: KachdEngine
    @State private var tab: String
    init(initialTab: String = "Friends") { _tab = State(initialValue: initialTab) }
    @State private var username = ""
    @State private var pending: DestructiveAction?
    var body: some View {
        SheetPage(title: "People") {
            KachdSegmentedControl(label: "People", options: ["Friends", "Requests", "Blocked"].map { ($0, $0) }, selection: $tab)
            if tab == "Requests" {
                TextField("Username", text: $username).field()
                Button("Send Request") { engine.perform { try await engine.mutate(.sendFriendRequest(username: username)); username = "" } }.buttonStyle(KachdButtonStyle(.primary)).disabled(username.isEmpty)
                Loaded(fetch: {
                    try await engine.call(.listFriends).rows("requests") as [FriendRequestItem]
                }) { rows in
                    if rows.isEmpty { Text("No pending requests") }
                    ForEach(rows) { row in
                        HStack {
                            Text(row.peerDisplayName)
                            Spacer()
                            if row.direction == "incoming" {
                                Button("Accept") { engine.perform { try await engine.mutate(.acceptFriendRequest(requestId: row.id)) } }
                                    .buttonStyle(KachdButtonStyle(.secondary))
                            }
                            let incoming = row.direction == "incoming"
                            let label = incoming ? "Decline" : "Cancel Request"
                            Button(label, role: .destructive) {
                                pending = DestructiveAction(label: incoming ? "Decline Request" : label, detail: row.peerDisplayName) {
                                    removeFriend(incoming ? row.fromUserId : row.toUserId)
                                }
                            }.buttonStyle(KachdButtonStyle(.danger))
                        }.insetRow()
                    }
                }
            } else {
                Loaded(key: tab, fetch: {
                    let data: JSONValue
                    if tab == "Friends" { data = try await engine.call(.listFriends) }
                    else { data = try await engine.rest("/api/v1/blocks") }
                    return try data.rows(tab == "Friends" ? "friends" : "blocks") as [FriendUser]
                }) { rows in
                    if rows.isEmpty { Text(tab == "Friends" ? "No friends yet" : "No blocked users") }
                    ForEach(rows, id: \.userId) { row in
                        HStack(spacing: 12) {
                            PresenceAvatar(name: row.displayName, size: 36, online: tab == "Friends" ? row.status == "online" : nil)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(row.displayName).font(KachdTheme.author).lineLimit(1)
                                Text("@\(row.username)").font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary).lineLimit(1)
                            }
                            Spacer(minLength: 0)
                            if tab == "Friends" {
                                Menu {
                                    Button("Remove Friend", systemImage: "person.badge.minus", role: .destructive) {
                                        pending = DestructiveAction(label: "Remove Friend", detail: row.displayName) { removeFriend(row.userId) }
                                    }
                                    Button("Block User", systemImage: "hand.raised", role: .destructive) {
                                        pending = DestructiveAction(label: "Block User", detail: row.displayName) {
                                            engine.perform { try await engine.mutate(.blockUser(userId: row.userId)) }
                                        }
                                    }
                                } label: {
                                    Label("Manage Friend", systemImage: "ellipsis").labelStyle(.iconOnly)
                                        .frame(width: 36, height: 36)
                                        .background(KachdTheme.surface3, in: .rect(cornerRadius: 8, style: .continuous))
                                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(KachdTheme.hairlineStrong))
                                        .foregroundStyle(KachdTheme.ink)
                                }
                                #if os(macOS)
                                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                                #endif
                            } else {
                                Button("Unblock") { engine.perform { try await engine.mutate(.unblockUser(userId: row.userId)) } }
                                    .buttonStyle(KachdButtonStyle(.secondary))
                            }
                        }.insetRow(leading: 60)
                    }
                }
            }
        }.confirmDestructive($pending)
    }

    private func removeFriend(_ id: String) {
        engine.perform {
            try await engine.rest("/api/v1/friends/\(id)", method: "DELETE")
            engine.revision += 1
        }
    }
}
