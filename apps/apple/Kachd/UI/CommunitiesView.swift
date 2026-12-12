import SwiftUI

enum CommunityAction: String, CaseIterable, Identifiable {
    case discover = "Explore Communities", create = "Create Community", invite = "Join by Invite"
    var id: Self { self }
    var shortTitle: String {
        switch self {
        case .discover: "Explore"
        case .create: "Create Community"
        case .invite: "Join by Invite"
        }
    }
    var icon: String {
        switch self {
        case .discover: "safari"
        case .create: "plus"
        case .invite: "ticket"
        }
    }
}

struct CommunityActions: View {
    @Binding var action: CommunityAction?
    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { buttons }
            VStack(alignment: .leading, spacing: 8) {
                Button { action = .create } label: {
                    Label(CommunityAction.create.shortTitle, systemImage: CommunityAction.create.icon).frame(maxWidth: .infinity)
                }.buttonStyle(KachdButtonStyle(.primary))
                HStack(spacing: 8) {
                    Button { action = .discover } label: {
                        Label(CommunityAction.discover.shortTitle, systemImage: CommunityAction.discover.icon)
                            .lineLimit(1).minimumScaleFactor(0.85).frame(maxWidth: .infinity)
                    }
                    Button { action = .invite } label: {
                        Label(CommunityAction.invite.shortTitle, systemImage: CommunityAction.invite.icon)
                            .lineLimit(1).minimumScaleFactor(0.85).frame(maxWidth: .infinity)
                    }
                }.buttonStyle(KachdButtonStyle(.secondary))
            }
        }
    }

    private var buttons: some View {
        ForEach(CommunityAction.allCases) { item in
            Button { action = item } label: {
                Label(item.shortTitle, systemImage: item.icon).fixedSize(horizontal: true, vertical: false)
            }.buttonStyle(KachdButtonStyle(item == .create ? .primary : .secondary))
        }
    }

}

extension ChannelInfo {
    var isVoiceChannel: Bool { kind == "voice" || kind == "stage" }
}

struct CommunitiesView: View {
    @EnvironmentObject private var engine: KachdEngine
    @State private var query = ""
    @State private var action: CommunityAction?
    var body: some View {
        Page(title: "Communities", spacing: 0, inset: 0) {
            VStack(alignment: .leading, spacing: 10) {
                SearchField(prompt: "Search communities", text: $query)
                CommunityActions(action: $action)
            }.padding(.horizontal, 16).padding(.vertical, 12)
            Hairline()
            Loaded(fetch: { try await engine.call(.listCommunities).rows("communities") as [CommunitySummary] }) { rows in
                let joined = rows.filter { query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) }
                if joined.isEmpty {
                    Empty(title: query.isEmpty ? "No joined communities" : "No matches",
                          icon: "person.3", action: query.isEmpty ? "Explore Communities" : "Clear search") {
                        if query.isEmpty { action = .discover } else { query = "" }
                    }
                }
                ForEach(joined) { row in
                    CommunityLink(community: row) { CommunityRow(community: row) }
                }
            }
        }.sheet(item: $action) { CommunityActionSheet(action: $0) }
    }
}

private func memberLabel(_ count: Int64, compact: Bool = true) -> String {
    let number = compact ? compactCount(count) : count.formatted()
    return count == 1 ? "\(number) member" : "\(number) members"
}

private struct CommunityRow: View {
    let community: CommunitySummary

    var body: some View {
        HStack(spacing: 12) {
            PresenceAvatar(name: community.name, size: 40, square: true)
            VStack(alignment: .leading, spacing: 4) {
                Text(community.name).font(KachdTheme.author).lineLimit(1)
                if let description = community.description ?? community.topic, !description.isEmpty {
                    Text(description).font(KachdTheme.small).lineLimit(1).foregroundStyle(KachdTheme.inkSecondary)
                }
            }
            Spacer(minLength: 0)
            Text(compactCount(community.memberCount)).font(KachdTheme.monoSmall)
                .foregroundStyle(KachdTheme.inkMuted).accessibilityLabel(memberLabel(community.memberCount, compact: false))
            UnreadBadge(count: community.unreadCount)
        }.insetRow(leading: 68)
    }
}

struct CommunityActionSheet: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let action: CommunityAction
    @State private var input = ""
    @State private var topic = ""
    @State private var description = ""
    @State private var preview: InviteInfo?
    @State private var joined = 0
    var body: some View {
        SheetPage(title: action.rawValue) {
            switch action {
            case .discover:
                SearchField(prompt: "Find communities", text: $input)
                ScrollView(.horizontal) {
                    HStack {
                        ForEach(["", "Gaming", "Music", "Technology", "Art"], id: \.self) { value in
                            Button { topic = value } label: {
                                Text(value.isEmpty ? "All" : value).padding(.horizontal, 10).frame(minHeight: KachdTheme.iconTarget)
                                    .background(topic == value ? KachdTheme.surface3 : KachdTheme.canvas, in: .capsule)
                                    .overlay(Capsule().strokeBorder(topic == value ? KachdTheme.hairlineTop : KachdTheme.hairline))
                            }.buttonStyle(PressRowStyle()).accessibilityAddTraits(topic == value ? .isSelected : [])
                        }
                    }
                }.scrollIndicators(.hidden)
                Loaded(key: input + "|" + topic, fetch: {
                    try await engine.call(.discoverCommunities(query: input.isEmpty ? nil : input, topic: topic.isEmpty ? nil : topic)).rows("communities") as [CommunitySummary]
                }) { rows in
                    if rows.isEmpty { Empty(title: "No matches", icon: "magnifyingglass") }
                    ForEach(rows) { row in
                        HStack {
                            CommunityRow(community: row)
                            Button(row.joined ? "Joined" : "Join Community") { engine.perform { try await engine.mutate(.joinCommunity(communityId: row.id)) } }
                                .disabled(row.joined).buttonStyle(KachdButtonStyle(.secondary))
                        }
                    }
                }
            case .invite:
                TextField("Invite code", text: $input)
                    #if os(iOS)
                    .textContentType(.oneTimeCode).textInputAutocapitalization(.never).autocorrectionDisabled()
                    #endif
                    .field().submitLabel(.go).onSubmit(previewInvite)
                    .onChange(of: input) { preview = nil }
                Button("Preview Invite", action: previewInvite).buttonStyle(KachdButtonStyle(.secondary)).disabled(input.isEmpty)
                if let preview {
                    InfoRow(icon: "person.3", title: preview.communityName, detail: memberLabel(preview.memberCount))
                    Button("Join Community") { engine.perform { try await engine.mutate(.redeemInvite(code: preview.code)); joined += 1 } }
                        .buttonStyle(KachdButtonStyle(.inverse))
                }
            case .create:
                TextField("Community name", text: $input).field()
                TextField("Description", text: $description).field()
                TextField("Topic", text: $topic).field()
                Button("Create Community") { engine.perform {
                    try await engine.mutate(.createCommunity(request: .init(name: input, description: description, topic: topic)))
                    dismiss()
                } }.buttonStyle(KachdButtonStyle(.primary)).disabled(input.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .kachdFeedback(.success, trigger: joined)
        .onChange(of: joined) { dismiss() }
    }

    private func inviteCode(_ input: String) -> String {
        let input = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parts = URLComponents(string: input), ["http", "https"].contains(parts.scheme?.lowercased() ?? ""),
              parts.host != nil else { return input }
        return parts.queryItems?.first { $0.name == "code" }?.value ??
            parts.path.split(separator: "/").last.map(String.init) ?? ""
    }

    private func previewInvite() {
        let code = inviteCode(input)
        guard !code.isEmpty else { return }
        engine.perform {
            let info: InviteInfo = try await engine.call(.previewInvite(code: code)).decode()
            if inviteCode(input) == code { preview = info }
        }
    }
}

enum CommunityPermission: Int, CaseIterable {
    case manageCommunity, manageChannels, manageRoles, kickMembers, banMembers, deleteFiles, uploadFiles,
         downloadFiles, createInvites, deleteMessages, sellContent, manageSales, viewAnalytics, useMusic,
         manageMusic, createClips
    case viewChannel = 16, sendMessages = 17

    var mask: UInt64 { 1 << rawValue }
    var title: String {
        switch self {
        case .manageCommunity: "Manage community"
        case .manageChannels: "Manage channels"
        case .manageRoles: "Manage roles"
        case .kickMembers: "Remove and time out members"
        case .banMembers: "Ban members"
        case .deleteFiles: "Delete files"
        case .uploadFiles: "Upload files"
        case .downloadFiles: "Download files"
        case .createInvites: "Create invites"
        case .deleteMessages: "Delete messages"
        case .sellContent: "Sell content"
        case .manageSales: "Manage sales"
        case .viewAnalytics: "View analytics"
        case .useMusic: "Use music"
        case .manageMusic: "Manage music"
        case .createClips: "Create clips"
        case .viewChannel: "View channel"
        case .sendMessages: "Send messages"
        }
    }
}

extension CommunitySummary {
    func allows(_ permission: CommunityPermission) -> Bool {
        myRole == "owner" || myPermissions & permission.mask != 0
    }

    var canReviewReports: Bool {
        ["owner", "admin"].contains(myRole ?? "") || allows(.deleteMessages) || allows(.kickMembers)
    }

    var canViewAudit: Bool {
        ["owner", "admin"].contains(myRole ?? "") || allows(.viewAnalytics)
    }
}

struct ChannelsView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    @State var community: CommunitySummary
    var showsChannels = true
    var departed: (() -> Void)? = nil
    @State private var create = false
    @State private var editingCommunity = false
    @State private var editingChannel: ChannelInfo?
    @State private var members = false
    @State private var inviting = false
    @State private var joiningVoice = false
    @State private var pending: DestructiveAction?

    var body: some View {
        Page(title: community.name, spacing: 0, inset: 0) {
            VStack(alignment: .leading, spacing: 8) {
                if let description = community.description, !description.isEmpty {
                    Text(description).font(KachdTheme.small).foregroundStyle(KachdTheme.inkSecondary)
                }
                Text(memberLabel(community.memberCount)).font(KachdTheme.monoSmall)
                    .foregroundStyle(KachdTheme.inkSecondary)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { actions }
                    VStack(alignment: .leading, spacing: 8) { actions }
                }
            }.padding(.horizontal, 16).padding(.vertical, 12)
            Hairline()
            if showsChannels {
                Loaded(fetch: { try await engine.call(.listChannels(communityId: community.id)).rows("channels") as [ChannelInfo] }) { channels in
                    let text = channels.filter { !$0.isVoiceChannel }.sorted { $0.position < $1.position }
                    let voice = channels.filter(\.isVoiceChannel).sorted { $0.position < $1.position }
                    if channels.isEmpty {
                        Empty(title: "No channels yet", icon: "number",
                              action: community.allows(.manageChannels) ? "Create Channel" : nil) { create = true }
                    }
                    if !text.isEmpty {
                        sectionLabel("Text channels")
                        ForEach(text) { row in
                            ThreadLink(route: .channel(row.id, community.id, row.name, community.name)) {
                                InfoRow(icon: "number", title: row.name, detail: row.topic ?? "", count: row.unreadCount)
                            }.contextMenu { channelActions(row) }
                        }
                    }
                    if !voice.isEmpty {
                        sectionLabel("Voice channels")
                        ForEach(voice) { row in
                            let joined = engine.voiceChannel?.id == row.id
                            Button {
                                joiningVoice = true
                                engine.perform {
                                    defer { joiningVoice = false }
                                    try await engine.toggleVoiceChannel(row)
                                }
                            } label: {
                                InfoRow(icon: "speaker.wave.2", title: row.name, detail: joined ? "Leave Voice" : "Join Voice")
                            }.buttonStyle(PressRowStyle())
                                .disabled(joiningVoice || engine.bootstrap?.capabilities.voiceChannels != true || engine.bootstrap?.capabilities.livekitConfigured != true)
                                .contextMenu { channelActions(row) }
                        }
                    }
                }
            }
        }
        .sheet(isPresented: $members) { MembersView(communityId: community.id) }
        .sheet(isPresented: $inviting) { InvitePeopleView(community: community) }
        .sheet(isPresented: $create) { ChannelEditor(communityId: community.id) { _ in } }
        .sheet(item: $editingChannel) { channel in ChannelEditor(communityId: community.id, channel: channel) { _ in } }
        .sheet(isPresented: $editingCommunity) { CommunityEditor(community: community) { community = $0 } }
        .confirmDestructive($pending)
    }

    @ViewBuilder private var actions: some View {
        if engine.bootstrap?.capabilities.communityInvites == true, community.allows(.createInvites) {
            Button("Invite People", systemImage: "ticket") { inviting = true }.buttonStyle(KachdButtonStyle(.primary))
        }
        Button("Members", systemImage: "person.2") { members = true }.buttonStyle(KachdButtonStyle(.secondary))
        if community.allows(.manageChannels) {
            Button("Create Channel", systemImage: "plus") { create = true }.buttonStyle(KachdButtonStyle(.secondary))
        }
        Menu {
            Button("Admin", systemImage: "shield") { members = true }
            if community.allows(.manageCommunity) {
                Button("Edit Community", systemImage: "pencil") { editingCommunity = true }
            }
            if community.myRole == "owner" {
                Button("Delete Community", systemImage: "trash", role: .destructive) {
                    changeMembership("Delete Community", method: "DELETE", suffix: "")
                }
            } else if community.joined {
                Button("Leave Community", systemImage: "rectangle.portrait.and.arrow.right", role: .destructive) {
                    changeMembership("Leave Community", method: "POST", suffix: "/leave")
                }
            }
        } label: {
            Label("Community Actions", systemImage: "ellipsis").labelStyle(.iconOnly)
                .frame(width: KachdTheme.iconTarget, height: KachdTheme.iconTarget)
                .background(KachdTheme.surface3, in: .rect(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(KachdTheme.hairlineStrong))
                .foregroundStyle(KachdTheme.ink)
        }
    }

    @ViewBuilder private func channelActions(_ row: ChannelInfo) -> some View {
        if community.allows(.manageChannels) {
            Button("Edit Channel", systemImage: "pencil") { editingChannel = row }
            Button("Delete Channel", systemImage: "trash", role: .destructive) {
                pending = DestructiveAction(label: "Delete Channel", detail: row.name) {
                    engine.perform {
                        try await engine.rest("/api/v1/channels/\(row.id)", method: "DELETE")
                        if engine.voiceChannel?.id == row.id { engine.voiceChannel = nil }
                        engine.revision += 1
                    }
                }
            }
        }
    }

    private func changeMembership(_ label: String, method: String, suffix: String) {
        pending = DestructiveAction(label: label, detail: community.name) {
            engine.perform {
                try await engine.rest("/api/v1/communities/\(community.id)\(suffix)", method: method)
                if engine.voiceChannel?.communityId == community.id { engine.voiceChannel = nil }
                engine.revision += 1
                if let departed { departed() } else { dismiss() }
            }
        }
    }

    private func sectionLabel(_ label: String) -> some View {
        Text(label).textCase(.uppercase).font(KachdTheme.eyebrow)
            .tracking(0.88).foregroundStyle(KachdTheme.inkMuted).accessibilityAddTraits(.isHeader)
            .padding(.horizontal, 16).padding(.vertical, 10)
    }
}

struct ChannelEditor: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let communityId: String
    let channel: ChannelInfo?
    let saved: (ChannelInfo) -> Void
    @State private var name: String
    @State private var category: String
    @State private var topic: String
    @State private var kind = "text"
    @State private var position: Int
    @State private var slowmode: Int
    @State private var nsfw: Bool
    @State private var permissionsChannel: ChannelInfo?
    @State private var submitting = false

    init(communityId: String, channel: ChannelInfo? = nil, saved: @escaping (ChannelInfo) -> Void) {
        self.communityId = communityId
        self.channel = channel
        self.saved = saved
        _name = State(initialValue: channel?.name ?? "")
        _category = State(initialValue: channel?.categoryName ?? "")
        _topic = State(initialValue: channel?.topic ?? "")
        _position = State(initialValue: channel?.position ?? 0)
        _slowmode = State(initialValue: channel?.slowmodeSeconds ?? 0)
        _nsfw = State(initialValue: channel?.nsfw ?? false)
    }

    var body: some View {
        SheetPage(title: channel == nil ? "Create Channel" : "Edit Channel",
                  destination: SheetDestination(item: $permissionsChannel) { ChannelPermissionsView(channel: $0) }) {
            TextField("Channel name", text: $name).field()
            TextField("Category", text: $category).field()
            TextField("Topic", text: $topic).field()
            if channel == nil {
                KachdSegmentedControl(label: "Kind", options: [("text", "Text"), ("announcement", "Announcement"), ("voice", "Voice")], selection: $kind)
            }
            Toggle("Age-restricted channel", isOn: $nsfw)
            TextField("Slowmode (seconds)", value: $slowmode, format: .number.grouping(.never))
                #if os(iOS)
                .keyboardType(.numberPad)
                #endif
                .field()
            if let channel {
                TextField("Position", value: $position, format: .number.grouping(.never))
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
                    .field()
                Button("Channel Permissions") { permissionsChannel = channel }.buttonStyle(KachdButtonStyle(.secondary))
            }
            Button(channel == nil ? "Create Channel" : "Save Changes", action: save)
                .buttonStyle(KachdButtonStyle(.primary))
                .disabled(submitting || !(0...21_600).contains(slowmode) || !(0...Int(Int32.max)).contains(position) || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    private func save() {
        submitting = true
        engine.perform {
            defer { submitting = false }
            let result: ChannelInfo
            if let channel {
                let patch: [String: JSONValue] = [
                    "name": .string(name), "categoryName": .string(category), "topic": .string(topic),
                    "position": .signed(Int64(position)), "slowmodeSeconds": .signed(Int64(slowmode)), "nsfw": .bool(nsfw)
                ]
                result = try await engine.rest("/api/v1/channels/\(channel.id)", method: "PATCH", body: JSONEncoder().encode(patch)).decode()
            } else {
                result = try await engine.call(.createChannel(communityId: communityId,
                    request: .init(name: name, kind: kind, categoryName: category, topic: topic, nsfw: nsfw, slowmodeSeconds: slowmode))).decode()
            }
            engine.revision += 1
            saved(result)
            dismiss()
        }
    }
}

private struct CommunityEditor: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let community: CommunitySummary
    let saved: (CommunitySummary) -> Void
    @State private var name = ""
    @State private var description = ""
    @State private var topic = ""
    @State private var visibility = "private"
    @State private var submitting = false

    var body: some View {
        SheetPage(title: "Edit Community") {
            TextField("Community name", text: $name).field()
            TextField("Description", text: $description, axis: .vertical).field()
            TextField("Topic", text: $topic).field()
            KachdSegmentedControl(label: "Visibility", options: [("public", "Public"), ("invite_only", "Invite Only"), ("private", "Private")], selection: $visibility)
            Button("Save Changes") {
                submitting = true
                let patch = ["name": name, "description": description, "topic": topic, "visibility": visibility]
                engine.perform {
                    defer { submitting = false }
                    let result: CommunitySummary = try await engine.rest("/api/v1/communities/\(community.id)", method: "PATCH",
                        body: JSONEncoder().encode(patch)).decode()
                    engine.revision += 1
                    saved(result)
                    dismiss()
                }
            }.buttonStyle(KachdButtonStyle(.primary)).disabled(submitting || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }.onAppear {
            name = community.name
            description = community.description ?? ""
            topic = community.topic ?? ""
            visibility = community.visibility
        }
    }
}

private struct InvitePeopleView: View {
    @EnvironmentObject private var engine: KachdEngine
    let community: CommunitySummary
    @State private var maxUses = ""
    @State private var expiry = ""
    @State private var invite: InviteInfo?
    @State private var busy = false
    @State private var copied = false
    @State private var feedback = 0
    @State private var pending: DestructiveAction?

    private var uses: Int? { Int(maxUses) }
    private var hours: Int64? { Int64(expiry) }
    private var valid: Bool {
        (maxUses.isEmpty || uses.map { (1...100_000).contains($0) } == true) &&
        (expiry.isEmpty || hours.map { (1...720).contains($0) } == true)
    }

    var body: some View {
        SheetPage(title: "Invite People") {
            if let invite {
                Text(invite.code).font(KachdTheme.mono).textSelection(.enabled).card()
                Button(copied ? "Copied" : "Copy Invite Code") { copyAndReset(invite.code, copied: $copied, feedback: $feedback) }
                    .buttonStyle(KachdButtonStyle(.primary))
                Button("Create Another Invite") { self.invite = nil; copied = false }
                    .buttonStyle(KachdButtonStyle(.secondary))
            } else {
                TextField("Max uses (optional)", text: $maxUses)
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
                    .field()
                TextField("Expiry in hours (optional)", text: $expiry)
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
                    .field()
                Button("Create Invite") {
                    busy = true
                    engine.perform {
                        defer { busy = false }
                        invite = try await engine.call(.createInvite(communityId: community.id,
                            request: .init(maxUses: uses, expiresInSeconds: hours.map { $0 * 3600 }))).decode()
                        engine.refresh()
                    }
                }.buttonStyle(KachdButtonStyle(.primary)).disabled(!valid || busy)
            }
            if invite == nil {
                Loaded(fetch: {
                    try await engine.rest("/api/v1/communities/\(community.id)/invites").rows("invites") as [InviteInfo]
                }) { invites in
                    if !invites.isEmpty { Text("Existing invites").font(KachdTheme.section) }
                    ForEach(invites, id: \.code) { row in
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(row.code).font(KachdTheme.mono).textSelection(.enabled)
                                Text(row.maxUses.map { "\(row.uses) / \($0) uses" } ?? "\(row.uses) uses")
                                    .font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary)
                            }
                            Spacer()
                            Button("Revoke Invite", role: .destructive) {
                                pending = DestructiveAction(label: "Revoke Invite", detail: row.code) {
                                    engine.perform {
                                        try await engine.rest("/api/v1/invites/\(row.code)", method: "DELETE")
                                        engine.refresh()
                                    }
                                }
                            }.buttonStyle(KachdButtonStyle(.danger))
                        }.insetRow()
                    }
                }
            }
        }.confirmDestructive($pending).kachdFeedback(.success, trigger: feedback)
    }
}

struct MembersView: View {
    @EnvironmentObject private var engine: KachdEngine
    let communityId: String
    var embedded = false
    var close: (() -> Void)? = nil
    @State private var tab: AdminTab = .members
    @State private var detail: AdminDetail?
    @State private var pending: DestructiveAction?
    @State private var auditCursor: String?
    @State private var auditPages: [CommunityAuditEntry] = []
    @State private var loadingAudit = false

    private enum AdminTab: String {
        case members = "Members", bans = "Bans", roles = "Roles", audit = "Audit Log", tools = "Moderation Tools"
    }

    private enum AdminDetail {
        case member(CommunitySummary, CommunityMember)
        case role(CommunitySummary, CommunityRole?)
        case tool(CommunitySummary, ModerationTool)
    }

    private var path: String { "/api/v1/communities/\(communityId)" }

    var body: some View {
        SheetPage(title: "Admin", destination: SheetDestination(item: $detail) { selection in
            switch selection {
            case let .member(community, member): MemberAdminView(community: community, member: member)
            case let .role(community, role): RoleAdminView(community: community, role: role)
            case let .tool(community, tool): ModerationToolView(community: community, tool: tool)
            }
        }, embedded: embedded, close: close) {
            Loaded(fetch: { try await engine.rest(path).decode(CommunitySummary.self) }) { community in
                let tabs = availableTabs(community)
                if tabs.count > 1 {
                    if embedded {
                        Picker("Admin section", selection: $tab) {
                            ForEach(tabs, id: \.self) { Text($0.rawValue).tag($0) }
                        }.pickerStyle(.menu)
                    } else {
                        ScrollView(.horizontal) {
                            KachdSegmentedControl(label: "Admin section", options: tabs.map { ($0, $0.rawValue) }, selection: $tab)
                                .fixedSize(horizontal: true, vertical: false)
                        }.scrollIndicators(.hidden)
                    }
                }
                switch tabs.contains(tab) ? tab : .members {
                case .members: memberList(community)
                case .bans: banList
                case .roles: roleList(community)
                case .audit: auditLog
                case .tools:
                    ForEach(ModerationTool.allCases.filter { $0.available(in: community) }, id: \.self) { tool in
                        Button { detail = .tool(community, tool) } label: {
                            InfoRow(icon: tool.icon, title: tool.rawValue)
                        }.buttonStyle(PressRowStyle())
                    }
                }
            }
        }.confirmDestructive($pending)
    }

    private func availableTabs(_ community: CommunitySummary) -> [AdminTab] {
        var tabs: [AdminTab] = [.members]
        if community.allows(.banMembers) { tabs.append(.bans) }
        if community.allows(.manageRoles) { tabs.append(.roles) }
        if community.canViewAudit { tabs.append(.audit) }
        if ModerationTool.allCases.contains(where: { $0.available(in: community) }) { tabs.append(.tools) }
        return tabs
    }

    private func memberList(_ community: CommunitySummary) -> some View {
        Loaded(fetch: { try await engine.call(.listMembers(communityId: communityId)).rows("members") as [CommunityMember] }) { rows in
            if rows.isEmpty { Empty(title: "No members", icon: "person.2") }
            ForEach(rows) { member in
                Button { detail = .member(community, member) } label: {
                    HStack(spacing: 8) {
                        PresenceAvatar(name: member.displayName, size: 36, online: member.status == "online")
                        VStack(alignment: .leading, spacing: 3) {
                            Text(member.displayName).font(KachdTheme.author)
                            Text("@\(member.username)").font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary)
                        }
                        Spacer(minLength: 0)
                        StatusPill(text: member.role.capitalized)
                        Image(systemName: "chevron.right").font(KachdTheme.caption).foregroundStyle(KachdTheme.inkMuted)
                    }.insetRow(leading: 60)
                }.buttonStyle(PressRowStyle())
            }
        }
    }

    private var banList: some View {
        Loaded(fetch: { try await engine.rest(path + "/bans").rows("bans") as [CommunityBan] }) { rows in
            if rows.isEmpty { Empty(title: "No bans", icon: "person.crop.circle.badge.xmark") }
            ForEach(rows) { row in
                HStack {
                    InfoRow(icon: "person.crop.circle.badge.xmark", title: row.displayName,
                            detail: ["@\(row.username)", row.reason].compactMap { $0 }.joined(separator: " · "))
                    Button("Unban") {
                        engine.perform {
                            try await engine.rest(path + "/members/\(row.id)/unban", method: "POST")
                            engine.revision += 1
                        }
                    }.buttonStyle(KachdButtonStyle(.secondary))
                }
            }
        }
    }

    @ViewBuilder private func roleList(_ community: CommunitySummary) -> some View {
        Button("Create Role", systemImage: "plus") { detail = .role(community, nil) }.buttonStyle(KachdButtonStyle(.primary))
        Loaded(fetch: { try await engine.rest(path + "/roles").rows("roles") as [CommunityRole] }) { rows in
            ForEach(rows) { role in
                let allowed = community.myRole == "owner" || role.permissions & ~community.myPermissions == 0
                HStack {
                    Button { detail = .role(community, role) } label: {
                        InfoRow(icon: "person.badge.key", title: role.name)
                    }.buttonStyle(PressRowStyle()).disabled(!allowed)
                    if allowed && !role.isDefault {
                        Button(role: .destructive) {
                            pending = DestructiveAction(label: "Delete Role", detail: role.name) {
                                engine.perform {
                                    try await engine.rest(path + "/roles/\(role.id)", method: "DELETE")
                                    engine.revision += 1
                                }
                            }
                        } label: { Label("Delete Role", systemImage: "trash").labelStyle(.iconOnly) }
                            .buttonStyle(KachdButtonStyle(.danger, iconOnly: true))
                    }
                }
            }
        }
    }

    private var auditLog: some View {
        Loaded(fetch: {
            let data = try await engine.rest(path + "/audit-log")
            if auditPages.isEmpty { auditCursor = try? data["next_cursor"]?.decode(String.self) }
            return try data.rows("items") as [CommunityAuditEntry]
        }) { latest in
            let latestIds = Set(latest.map(\.id))
            let rows = latest + auditPages.filter { !latestIds.contains($0.id) }
            if rows.isEmpty { Empty(title: "No audit entries", icon: "list.bullet.rectangle") }
            ForEach(rows) { row in
                VStack(alignment: .leading, spacing: 4) {
                    InfoRow(icon: "list.bullet.rectangle", title: row.action.replacingOccurrences(of: ".", with: " ").replacingOccurrences(of: "_", with: " ").capitalized,
                            detail: "@\(row.actorUsername) · \(formatRelative(row.createdAt))")
                    if let reason = row.reason { Text(reason).font(KachdTheme.small).foregroundStyle(KachdTheme.inkSecondary) }
                }
            }
            if let auditCursor {
                Button(loadingAudit ? "Loading…" : "Load Older Entries") {
                    loadingAudit = true
                    engine.perform {
                        defer { loadingAudit = false }
                        let page = try await engine.rest(path + "/audit-log?cursor=\(auditCursor)")
                        let entries: [CommunityAuditEntry] = try page.rows("items")
                        auditPages.append(contentsOf: entries)
                        self.auditCursor = try? page["next_cursor"]?.decode(String.self)
                    }
                }.buttonStyle(KachdButtonStyle(.secondary)).disabled(loadingAudit)
            }
        }
    }
}

private struct CommunityBan: Decodable, Identifiable {
    let userId: String
    let username: String
    let displayName: String
    let reason: String?
    var id: String { userId }
}

private struct CommunityAuditEntry: Decodable, Identifiable {
    let id: String
    let actorUsername: String
    let action: String
    let reason: String?
    let createdAt: String
}

private struct MemberAdminView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let community: CommunitySummary
    let member: CommunityMember
    @State private var reason = ""
    @State private var timeout: Int64 = 600
    @State private var pending: DestructiveAction?
    @State private var submitting = false

    private var path: String { "/api/v1/communities/\(community.id)/members/\(member.id)" }
    private var outranks: Bool {
        let ranking = ["viewer", "member", "moderator", "admin", "owner"]
        return member.userId != engine.bootstrap?.user.id &&
            (ranking.firstIndex(of: community.myRole ?? "") ?? 0) > (ranking.firstIndex(of: member.role) ?? 0)
    }

    var body: some View {
        Page(title: member.displayName) {
            Text("@\(member.username)").foregroundStyle(KachdTheme.inkSecondary)
            StatusPill(text: member.role.capitalized)
            if member.userId != engine.bootstrap?.user.id {
                DisclosureGroup("Report User") {
                    ContentReportForm(title: "Report User", communityId: community.id, targetType: "user", targetId: member.userId, inline: true)
                }
            }
            if outranks && community.allows(.manageRoles) {
                MemberRolesEditor(community: community, member: member)
            }
            if outranks && (community.allows(.kickMembers) || community.allows(.banMembers)) {
                TextField("Moderation reason", text: $reason).field()
                if community.allows(.kickMembers) {
                    KachdSegmentedControl(label: "Timeout duration",
                        options: [(300, "5m"), (600, "10m"), (3600, "1h"), (86400, "24h"), (0, "Clear")], selection: $timeout)
                    Button(timeout == 0 ? "Clear Timeout" : "Set Timeout") { moderate("timeout", seconds: timeout) }
                        .buttonStyle(KachdButtonStyle(.secondary)).disabled(submitting)
                    Button("Remove from Community", role: .destructive) {
                        pending = DestructiveAction(label: "Remove from Community", detail: member.displayName) { moderate("kick") }
                    }.buttonStyle(KachdButtonStyle(.danger)).disabled(submitting)
                }
                if community.allows(.banMembers) {
                    Button("Ban", role: .destructive) {
                        pending = DestructiveAction(label: "Ban", detail: member.displayName) { moderate("ban") }
                    }.buttonStyle(KachdButtonStyle(.danger)).disabled(submitting)
                }
            }
        }.confirmDestructive($pending)
    }

    private func moderate(_ action: String, seconds: Int64? = nil) {
        submitting = true
        let request = ModerationActionRequest(reason: reason, durationSeconds: seconds)
        engine.perform {
            defer { submitting = false }
            try await engine.rest(path + "/\(action)", method: "POST", body: JSONEncoder().encode(request))
            engine.revision += 1
            dismiss()
        }
    }
}

private struct MemberRolesEditor: View {
    @EnvironmentObject private var engine: KachdEngine
    let community: CommunitySummary
    let member: CommunityMember
    @State private var changes: [String: Bool] = [:]
    @State private var assignedRoles: Set<String>?
    @State private var saving = false

    private var path: String { "/api/v1/communities/\(community.id)" }

    var body: some View {
        Loaded(fetch: { try await engine.rest(path + "/roles").rows("roles") as [CommunityRole] }) { roles in
            let custom = roles.filter { !$0.isDefault }
            ForEach(custom) { role in
                Toggle(role.name, isOn: Binding(
                    get: { changes[role.id] ?? (assignedRoles?.contains(role.id) ?? member.roleIds.contains(role.id)) },
                    set: { changes[role.id] = $0 }
                )).disabled(saving || (community.myRole != "owner" && role.permissions & ~community.myPermissions != 0))
            }
            if !custom.isEmpty {
                Button("Save Roles") {
                    saving = true
                    let updates = changes
                    engine.perform {
                        defer { saving = false }
                        let current: [CommunityMember] = try await engine.rest(path + "/members?q=\(member.username)").rows("members")
                        guard let latest = current.first(where: { $0.id == member.id }) else {
                            throw ClientFailure("This member is unavailable.")
                        }
                        var selected = Set(latest.roleIds)
                        for (id, enabled) in updates where custom.contains(where: { $0.id == id }) {
                            if enabled { selected.insert(id) } else { selected.remove(id) }
                        }
                        let body = UpdateMemberRoleRequest(roleIds: selected.sorted())
                        try await engine.rest(path + "/members/\(member.id)/role", method: "PATCH", body: JSONEncoder().encode(body))
                        assignedRoles = selected
                        changes.removeAll()
                        engine.revision += 1
                    }
                }.buttonStyle(KachdButtonStyle(.primary)).disabled(changes.isEmpty || saving)
            }
        }
    }
}

private struct RoleAdminView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let community: CommunitySummary
    let role: CommunityRole?
    @State private var name: String
    @State private var color: String
    @State private var mask: UInt64
    @State private var saving = false

    init(community: CommunitySummary, role: CommunityRole?) {
        self.community = community
        self.role = role
        _name = State(initialValue: role?.name ?? "")
        _color = State(initialValue: role?.color ?? "")
        _mask = State(initialValue: role?.permissions ?? 0)
    }

    var body: some View {
        Page(title: role == nil ? "Create Role" : "Edit Role") {
            TextField("Role name", text: $name).field().disabled(role?.isDefault == true)
            TextField("Color (#RRGGBB)", text: $color).field()
            ForEach(CommunityPermission.allCases, id: \.self) { permission in
                Toggle(permission.title, isOn: Binding(get: { mask & permission.mask != 0 }, set: { enabled in
                    if enabled { mask |= permission.mask } else { mask &= ~permission.mask }
                })).disabled(!community.allows(permission))
            }
            Button(role == nil ? "Create Role" : "Save Role") {
                saving = true
                engine.perform {
                    defer { saving = false }
                    let path = "/api/v1/communities/\(community.id)/roles"
                    var fields: [String: JSONValue] = ["permissions": .unsigned(mask)]
                    if role?.isDefault != true { fields["name"] = .string(name) }
                    if role != nil || !color.isEmpty { fields["color"] = .string(color) }
                    try await engine.rest(path + (role.map { "/\($0.id)" } ?? ""), method: role == nil ? "POST" : "PATCH",
                                          body: JSONEncoder().encode(fields))
                    engine.revision += 1
                    dismiss()
                }
            }.buttonStyle(KachdButtonStyle(.primary)).disabled(saving || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }
}

private enum ModerationTool: String, CaseIterable {
    case reports = "Reports", automod = "Automod", webhooks = "Webhooks", emojis = "Custom Emojis"

    var route: String {
        switch self {
        case .reports: "reports"
        case .automod: "automod"
        case .webhooks: "webhooks"
        case .emojis: "emojis"
        }
    }

    var icon: String {
        switch self {
        case .reports: "flag"
        case .automod: "shield"
        case .webhooks: "link"
        case .emojis: "face.smiling"
        }
    }

    func available(in community: CommunitySummary) -> Bool {
        switch self {
        case .reports: community.canReviewReports
        case .automod, .emojis: community.allows(.manageCommunity)
        case .webhooks: community.allows(.manageChannels)
        }
    }
}

private struct ModerationToolView: View {
    @EnvironmentObject private var engine: KachdEngine
    let community: CommunitySummary
    let tool: ModerationTool
    @State private var name = ""
    @State private var input = ""
    @State private var action = "block"
    @State private var channel = ""
    @State private var status = "open"
    @State private var webhookURL: String?
    @State private var pending: DestructiveAction?
    @State private var creating = false
    @State private var copied = false
    @State private var feedback = 0

    private var path: String { "/api/v1/communities/\(community.id)/\(tool.route)" }

    var body: some View {
        Page(title: tool.rawValue) {
            switch tool {
            case .reports: reports
            case .automod: rules
            case .webhooks: webhooks
            case .emojis: emojis
            }
        }
        .confirmDestructive($pending)
        .kachdFeedback(.success, trigger: feedback)
    }

    @ViewBuilder private var reports: some View {
        KachdSegmentedControl(label: "Report status",
            options: [("open", "Open"), ("resolved", "Resolved"), ("dismissed", "Dismissed")], selection: $status)
        Loaded(key: status, fetch: { try await engine.rest(path + "?status=\(status)").rows("reports") as [ModerationReport] }) { rows in
            if rows.isEmpty { Empty(title: "No reports", icon: tool.icon) }
            ForEach(rows) { row in
                VStack(alignment: .leading, spacing: 8) {
                    Text(row.reason).font(KachdTheme.author)
                    Text("\(row.targetType.capitalized) · \(formatRelative(row.createdAt))")
                        .font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary)
                    Text(row.targetId).font(KachdTheme.monoSmall).textSelection(.enabled)
                    if let details = row.details { Text(details) }
                    HStack {
                        if row.status == "open" {
                            Button("Resolve") { updateReport(row.id, status: "resolved") }.buttonStyle(KachdButtonStyle(.primary))
                            Button("Dismiss") { updateReport(row.id, status: "dismissed") }.buttonStyle(KachdButtonStyle(.secondary))
                        } else {
                            Button("Reopen") { updateReport(row.id, status: "open") }.buttonStyle(KachdButtonStyle(.secondary))
                        }
                    }
                }.card()
            }
        }
    }

    @ViewBuilder private var rules: some View {
        TextField("Rule name", text: $name).field()
        TextField("Keywords", text: $input).field()
        KachdSegmentedControl(label: "Action", options: [("block", "Block"), ("flag", "Flag"), ("timeout", "Time Out")], selection: $action)
        Button("Create Rule") { create(["name": .string(name), "pattern": .string(input), "action": .string(action), "enabled": .bool(true)]) }
            .buttonStyle(KachdButtonStyle(.primary)).disabled(creating || name.isEmpty || input.isEmpty)
        Loaded(fetch: { try await engine.rest(path).rows("rules") as [AutomodRule] }) { rows in
            ForEach(rows) { row in
                VStack(alignment: .leading, spacing: 6) {
                    InfoRow(icon: tool.icon, title: row.name, detail: "\(row.action.capitalized) · \(row.pattern)")
                    HStack {
                        Button(row.enabled ? "Disable" : "Enable") {
                            engine.perform {
                                try await engine.rest(path + "/\(row.id)", method: "PATCH", body: JSONEncoder().encode(["enabled": !row.enabled]))
                                engine.revision += 1
                            }
                        }.buttonStyle(KachdButtonStyle(.secondary))
                        deleteButton("Delete Rule", id: row.id, name: row.name)
                    }
                }.card()
            }
        }
    }

    @ViewBuilder private var webhooks: some View {
        if let webhookURL {
            Text("Webhook URL").font(KachdTheme.section)
            Text(webhookURL).font(KachdTheme.monoSmall).textSelection(.enabled).privacySensitive()
            Button(copied ? "Copied" : "Copy Webhook URL") { copyAndReset(webhookURL, copied: $copied, feedback: $feedback) }
                .buttonStyle(KachdButtonStyle(.secondary))
        }
        TextField("Webhook name", text: $name).field()
        Loaded(fetch: { try await engine.call(.listChannels(communityId: community.id)).rows("channels") as [ChannelInfo] }) { channels in
            Picker("Channel", selection: $channel) {
                Text("Choose Channel").tag("")
                ForEach(channels.filter { !$0.isVoiceChannel }) { Text($0.name).tag($0.id) }
            }.pickerStyle(.menu)
        }
        Button("Create Webhook") { create(["name": .string(name), "channelId": .string(channel)]) }
            .buttonStyle(KachdButtonStyle(.primary)).disabled(creating || name.isEmpty || channel.isEmpty)
        Loaded(fetch: { try await engine.rest(path).rows("webhooks") as [CommunityWebhook] }) { rows in
            ForEach(rows) { row in
                HStack {
                    InfoRow(icon: tool.icon, title: row.name, detail: row.tokenPreview)
                    deleteButton("Delete Webhook", id: row.id, name: row.name)
                }
            }
        }
    }

    @ViewBuilder private var emojis: some View {
        TextField("Emoji name", text: $name).field()
        TextField("Image URL", text: $input)
            #if os(iOS)
            .keyboardType(.URL).textContentType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            #endif
            .field()
        Button("Create Emoji") { create(["name": .string(name), "imageUrl": .string(input)]) }
            .buttonStyle(KachdButtonStyle(.primary)).disabled(creating || name.isEmpty || input.isEmpty)
        Loaded(fetch: { try await engine.rest(path).rows("emojis") as [CustomEmoji] }) { rows in
            ForEach(rows) { row in
                HStack {
                    AsyncImage(url: URL(string: row.imageUrl)) { image in image.resizable().scaledToFit() }
                        placeholder: { Image(systemName: tool.icon) }
                        .frame(width: 30, height: 30)
                    Text(row.name)
                    Spacer()
                    deleteButton("Delete Emoji", id: row.id, name: row.name)
                }.insetRow()
            }
        }
    }

    private func create(_ fields: [String: JSONValue]) {
        creating = true
        engine.perform {
            defer { creating = false }
            let result = try await engine.rest(path, method: "POST", body: JSONEncoder().encode(fields))
            if tool == .webhooks {
                webhookURL = try result["url"]?.decode(String.self)
                copied = false
            }
            name = ""
            input = ""
            engine.revision += 1
        }
    }

    private func updateReport(_ id: String, status: String) {
        engine.perform {
            try await engine.rest(path + "/\(id)", method: "PATCH", body: JSONEncoder().encode(["status": status]))
            engine.revision += 1
        }
    }

    private func deleteButton(_ label: String, id: String, name: String) -> some View {
        Button(role: .destructive) {
            pending = DestructiveAction(label: label, detail: name) {
                engine.perform {
                    try await engine.rest(path + "/\(id)", method: "DELETE")
                    engine.revision += 1
                }
            }
        } label: { Label(label, systemImage: "trash").labelStyle(.iconOnly) }
            .buttonStyle(KachdButtonStyle(.danger, iconOnly: true))
    }
}

private struct ModerationReport: Decodable, Identifiable {
    let id: String
    let targetType: String
    let targetId: String
    let reason: String
    let details: String?
    let status: String
    let createdAt: String
}

private struct AutomodRule: Decodable, Identifiable {
    let id: String
    let name: String
    let pattern: String
    let action: String
    let enabled: Bool
}

private struct CommunityWebhook: Decodable, Identifiable {
    let id: String
    let name: String
    let tokenPreview: String
}

struct ChannelOverride: Decodable {
    let roleId: String
    let allow: UInt64
    let deny: UInt64
}

struct ChannelPermissionsView: View {
    @EnvironmentObject private var engine: KachdEngine
    let channel: ChannelInfo
    var inSheet = false
    @State private var roleId = ""
    @State private var changes: [CommunityPermission: Rule] = [:]
    @State private var busy = false

    private enum Rule: String, CaseIterable {
        case inherited = "Inherit", allow = "Allow", deny = "Deny"
    }

    private var path: String { "/api/v1/channels/\(channel.id)/overrides" }

    var body: some View {
        if inSheet {
            content
        } else {
            Page(title: "Channel Permissions") { content }
        }
    }

    private var content: some View {
        Loaded(fetch: { try await engine.rest(path).rows("overrides") as [ChannelOverride] }) { overrides in
            Loaded(fetch: { try await engine.call(.listRoles(communityId: channel.communityId)).rows("roles") as [CommunityRole] }) { roles in
                Picker("Role", selection: $roleId) {
                    Text("Choose Role").tag("")
                    ForEach(roles) { Text($0.name).tag($0.id) }
                }.pickerStyle(.menu).disabled(busy)
                    .onChange(of: roleId) { changes.removeAll() }
                if !roleId.isEmpty {
                    editor(overrides.first { $0.roleId == roleId })
                }
            }
        }
    }

    @ViewBuilder private func editor(_ current: ChannelOverride?) -> some View {
        ForEach(CommunityPermission.allCases, id: \.self) { permission in
            Picker(permission.title, selection: Binding(get: {
                if let change = changes[permission] { return change }
                if (current?.allow ?? 0) & permission.mask != 0 { return .allow }
                if (current?.deny ?? 0) & permission.mask != 0 { return .deny }
                return .inherited
            }, set: { changes[permission] = $0 })) {
                ForEach(Rule.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }.pickerStyle(.menu).disabled(busy)
        }
        HStack {
            Button("Save Permissions") { save(current) }.buttonStyle(KachdButtonStyle(.primary))
                .disabled(changes.isEmpty || busy)
            if current != nil {
                Button("Reset Permissions") {
                    let selected = roleId
                    busy = true
                    engine.perform {
                        defer { busy = false }
                        try await engine.rest(path + "/\(selected)", method: "DELETE")
                        changes.removeAll()
                        engine.refresh()
                    }
                }.buttonStyle(KachdButtonStyle(.secondary)).disabled(busy)
            }
        }
    }

    private func save(_ current: ChannelOverride?) {
        let selected = roleId
        var allow = current?.allow ?? 0
        var deny = current?.deny ?? 0
        for (permission, rule) in changes {
            allow &= ~permission.mask
            deny &= ~permission.mask
            if rule == .allow { allow |= permission.mask }
            if rule == .deny { deny |= permission.mask }
        }
        let payload = ["allow": allow, "deny": deny]
        busy = true
        engine.perform {
            defer { busy = false }
            try await engine.rest(path + "/\(selected)", method: "PUT", body: JSONEncoder().encode(payload))
            changes.removeAll()
            engine.refresh()
        }
    }
}

struct ContentReportForm: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let title: String
    let communityId: String
    let targetType: String
    let targetId: String
    var inline = false
    @State private var reason = ""
    @State private var details = ""
    @State private var submitting = false
    @State private var submitted = false

    var body: some View {
        if inline {
            VStack(alignment: .leading, spacing: 8) { fields }
        } else {
            SheetPage(title: title) { fields }
        }
    }

    @ViewBuilder private var fields: some View {
        if submitted {
            Text("Report submitted").font(KachdTheme.section)
        } else {
            TextField("Reason", text: $reason).field()
            TextField("Details (optional)", text: $details, axis: .vertical).field()
            Button("Submit Report") {
                submitting = true
                let request = CreateReportRequest(communityId: communityId, targetType: targetType, targetId: targetId,
                                                  reason: reason, details: details)
                engine.perform {
                    defer { submitting = false }
                    try await engine.rest("/api/v1/reports", method: "POST", body: JSONEncoder().encode(request))
                    engine.refresh()
                    if inline { submitted = true } else { dismiss() }
                }
            }.buttonStyle(KachdButtonStyle(.primary))
                .disabled(submitting || !(1...200).contains(reason.trimmingCharacters(in: .whitespacesAndNewlines).count) ||
                          details.count > 4000)
        }
    }
}
