import SwiftUI

enum Destination: String, CaseIterable, Identifiable {
    case home = "Home", messages = "Messages", communities = "Communities", vault = "Vault", notifications = "Alerts"
    var id: Self { self }
    var symbol: String {
        switch self {
        case .home: "house"
        case .messages: "bubble.left.and.bubble.right"
        case .communities: "person.3"
        case .vault: "archivebox"
        case .notifications: "bell"
        }
    }
}

enum WorkspaceThread: Hashable {
    case channel(String, String, String, String)
    case dm(DmConversationSummary)

    @ViewBuilder var view: some View {
        switch self {
        case let .channel(id, community, name, communityName):
            ChannelThreadView(channelId: id, communityId: community, name: name, communityName: communityName).id(id)
        case let .dm(conversation):
            DmThreadView(conversation: conversation).id(conversation.id)
        }
    }
}

private struct OpenThreadKey: EnvironmentKey {
    static let defaultValue: ((WorkspaceThread) -> Void)? = nil
}

extension EnvironmentValues {
    var openThread: ((WorkspaceThread) -> Void)? {
        get { self[OpenThreadKey.self] }
        set { self[OpenThreadKey.self] = newValue }
    }
}

struct ThreadLink<Label: View>: View {
    @Environment(\.openThread) private var open
    let route: WorkspaceThread
    @ViewBuilder var label: Label
    var body: some View {
        if let open {
            Button { open(route) } label: { label }
                #if os(macOS)
                .buttonStyle(WorkspaceRowStyle(active: false))
                #else
                .buttonStyle(PressRowStyle())
                #endif
        } else {
            NavigationLink { route.view } label: { label }.buttonStyle(PressRowStyle())
        }
    }
}

private struct OpenCommunityKey: EnvironmentKey {
    static let defaultValue: ((CommunitySummary) -> Void)? = nil
}

private struct CloseThreadKey: EnvironmentKey {
    static let defaultValue: (() -> Void)? = nil
}

extension EnvironmentValues {
    var openCommunity: ((CommunitySummary) -> Void)? {
        get { self[OpenCommunityKey.self] }
        set { self[OpenCommunityKey.self] = newValue }
    }

    var closeThread: (() -> Void)? {
        get { self[CloseThreadKey.self] }
        set { self[CloseThreadKey.self] = newValue }
    }
}

struct CommunityLink<Content: View>: View {
    @Environment(\.openCommunity) private var open
    let community: CommunitySummary
    @ViewBuilder var label: Content

    var body: some View {
        if let open {
            Button { open(community) } label: { label }
                #if os(macOS)
                .buttonStyle(WorkspaceRowStyle(active: false))
                #else
                .buttonStyle(PressRowStyle())
                #endif
        } else {
            NavigationLink { ChannelsView(community: community) } label: { label }.buttonStyle(PressRowStyle())
        }
    }
}

struct MainShellView: View {
    @Environment(\.scenePhase) private var phase
    @ObservedObject private var push = NativePush.shared
    @EnvironmentObject private var engine: KachdEngine
    @State private var tab: Destination = .home
    @State private var call = false
    @State private var callerName: String?
    @State private var audioRetry = 0
    @State private var changingMicrophone = false
    @State private var changingDeafen = false
    @State private var callFeedback = 0

    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var splitThreads: [Destination: WorkspaceThread] = [:]
    @State private var splitCommunity: CommunitySummary?
    @State private var splitAutoSelected: Set<Destination> = []
    @State private var mobileSettings = false
    @State private var mobilePaths: [Destination: [MobileRoute]] = [:]
    #endif

    #if os(macOS)
    @State private var thread: WorkspaceThread?
    @State private var community: CommunitySummary?
    @State private var settings = false
    @State private var channelEditorCommunity: CommunitySummary?
    @State private var editingSidebarChannel: ChannelInfo?
    @State private var deletingSidebarChannel: DestructiveAction?
    @State private var communityOverview = false
    @State private var jump = false
    @State private var friends = false
    @State private var composing = false
    @State private var voiceChanging = false
    @State private var action: CommunityAction?
    @State private var homeFilter: HomeFilter = .all
    @State private var vaultFilter: VaultFilter = .files
    @State private var alertsFilter: AlertsFilter = .all
    #endif

    private func follow(_ event: NativePush.Tap) async {
        defer { if push.tap == event { push.tap = nil } }
        guard push.accepts(event, for: engine) else { return }
        let id = event.notification.uuidString.lowercased()
        var route: WorkspaceThread?
        if let item: NotificationItem = try? await engine.rest("/api/v1/notifications/\(id)").decode(),
           UUID(uuidString: item.id) == event.notification, push.accepts(event, for: engine) {
            route = try? await engine.alertRoute(item)
            if !item.read && push.accepts(event, for: engine) && !Task.isCancelled {
                try? await engine.mutate(.markNotificationRead(notificationId: item.id))
            }
        }
        guard !Task.isCancelled, push.tap == event, push.accepts(event, for: engine) else { return }
        #if os(iOS)
        mobileSettings = false
        if let route {
            switch route {
            case .dm: tab = .messages
            case .channel: tab = .communities
            }
            splitThreads[tab] = route
            splitAutoSelected.insert(tab)
            mobilePaths[tab] = [.thread(route)]
        } else {
            tab = .notifications
            mobilePaths[tab] = []
        }
        #else
        if let route { open(route) }
        else { settings = false; thread = nil; tab = .notifications; alertsFilter = .all }
        #endif
    }

    var body: some View {
        #if os(macOS)
        let shell = desktop
        #else
        let shell = mobile
        #endif
        shell
            .task(id: phase) { if phase == .active { await push.sync(engine) } }
            .task(id: push.tap) { if let event = push.tap { await follow(event) } }
            .tint(KachdTheme.primary)
            .kachdFeedback(.medium, trigger: callFeedback)
            .kachdFeedback(.medium, trigger: engine.voiceFeedback)
            .task(id: AudioConnection(target: engine.audioTarget, retry: audioRetry)) { await engine.connectAudio(engine.audioTarget) }
            .task(id: engine.activeCall?.conversationId) {
                callerName = nil
                if let id = engine.activeCall?.conversationId {
                    let rows: [DmConversationSummary]? = try? await engine.call(.listConversations).rows("conversations")
                    if !Task.isCancelled {
                        callerName = rows?.first { $0.id == id }?.title(me: engine.bootstrap?.user.id)
                    }
                }
            }
            .onChange(of: engine.activeCall?.id) { _, id in
                if id != nil && !incomingCall { call = true }
            }
            #if os(iOS)
            .onChange(of: phase) { _, next in
                if next == .background { Task { await engine.video.stopSharing() } }
            }
            #else
            .onDisappear {
                // A closed window must not continue recording in a menu-only process.
                if NSApp.windows.allSatisfy({ !$0.isVisible || !$0.canBecomeMain }) {
                    Task { await engine.connectAudio(nil) }
                }
            }
            #endif
            .onChange(of: engine.activeCall == nil && engine.voiceChannel == nil) { _, ended in
                if ended { call = false }
            }
            .sheet(isPresented: $call) { audioSheet }
    }

    private struct AudioConnection: Equatable {
        let target: KachdEngine.AudioTarget?
        let retry: Int
    }

    private var incomingCall: Bool {
        guard let current = engine.activeCall else { return false }
        return current.status == "ringing" && current.initiatedBy != engine.bootstrap?.user.id
    }

    private var audioSheet: some View {
        SheetPage(title: engine.activeCall != nil ? "Call" : "Voice") {
            if let current = engine.activeCall {
                Label { audioLabel } icon: { Image(systemName: current.video ? "video" : "phone") }.font(KachdTheme.section)
                if incomingCall {
                    Button("Accept") {
                        engine.perform {
                            let result = try await engine.call(.acceptDmCall(callId: current.id))
                            guard engine.activeCall?.id == current.id else { return }
                            engine.activeCall = try (result["activeCall"] ?? result).decode()
                            callFeedback += 1
                        }
                    }.buttonStyle(KachdButtonStyle(.primary))
                    Button("Decline", role: .destructive, action: disconnect).buttonStyle(KachdButtonStyle(.danger))
                } else {
                    callAudio
                    Button("End Call", role: .destructive, action: disconnect).buttonStyle(KachdButtonStyle(.danger))
                }
            } else if let voice = engine.voiceChannel {
                InfoRow(icon: "waveform", title: voice.name)
                callAudio
                Loaded(fetch: { try await engine.rest("/api/v1/voice/\(voice.id)/participants").rows("participants") as [VoiceParticipant] }) { members in
                    ForEach(members, id: \.userId) { member in
                        InfoRow(icon: member.muted ? "mic.slash" : "mic", title: member.displayName)
                    }
                }
                Button("Leave Voice", role: .destructive, action: disconnect).buttonStyle(KachdButtonStyle(.danger))
            }
        }
    }

    @ViewBuilder private var callAudio: some View {
        if engine.audioConnected {
            CallVideoView(video: engine.video)
            Button(engine.microphoneOn ? "Mute microphone" : "Enable microphone", action: toggleMic)
                .buttonStyle(KachdButtonStyle(.primary)).disabled(engine.deafened || changingMicrophone || changingDeafen)
            Button(engine.deafened ? "Undeafen" : "Deafen", action: toggleDeafen)
                .buttonStyle(KachdButtonStyle(.secondary)).disabled(changingMicrophone || changingDeafen)
        } else if let error = engine.audioError {
            InlineError(message: error)
            Button("Try Again") { audioRetry += 1 }.buttonStyle(KachdButtonStyle(.secondary))
        } else {
            SkeletonRow(avatar: false).accessibilityLabel("Connecting audio")
        }
    }

    private var audioTitle: String {
        if let current = engine.activeCall {
            let caller = callerName ?? "Call"
            if current.status == "ringing" {
                return incomingCall ? (current.video ? "Video call · \(caller)" : "Incoming call · \(caller)") : "Calling \(caller)…"
            }
            return caller
        }
        return engine.voiceChannel?.name ?? "Voice"
    }

    @ViewBuilder private var audioLabel: some View {
        CaptureBadge(video: engine.video)
        if let current = engine.activeCall, current.status == "active", let start = messageDate(current.startedAt) {
            HStack(spacing: 4) {
                Text(audioTitle).lineLimit(1)
                TimelineView(.periodic(from: .now, by: 1)) { timeline in
                    let seconds = max(0, Int(timeline.date.timeIntervalSince(start)))
                    Text("· " + String(format: "%02d:%02d", seconds / 60, seconds % 60))
                        .font(KachdTheme.monoSmall).fixedSize()
                }
            }
        } else {
            Text(audioTitle).lineLimit(1)
        }
    }

    private var disconnectLabel: String {
        if incomingCall { return "Decline" }
        return engine.activeCall != nil ? "End Call" : "Leave Voice"
    }

    private func toggleDeafen() {
        guard !changingDeafen, !changingMicrophone else { return }
        changingDeafen = true
        engine.perform {
            defer { changingDeafen = false }
            try await engine.setDeafened(!engine.deafened)
        }
    }

    private func toggleMic() {
        guard !engine.deafened, !changingMicrophone, !changingDeafen else { return }
        changingMicrophone = true
        engine.perform {
            defer { changingMicrophone = false }
            try await engine.setMicrophone(!engine.microphoneOn)
        }
    }

    private func disconnect() {
        engine.perform {
            if let current = engine.activeCall {
                if incomingCall {
                    try await engine.rest("/api/v1/dm-calls/\(current.id)/reject", method: "POST")
                } else {
                    await engine.connectAudio(nil)
                    if engine.activeCall?.id == current.id { engine.activeCall = nil }
                    try await engine.mutate(.endDmCall(callId: current.id))
                    callFeedback += 1
                }
                if engine.activeCall?.id == current.id { engine.activeCall = nil }
            } else if let voice = engine.voiceChannel {
                try await engine.toggleVoiceChannel(voice)
            }
            call = false
        }
    }

    #if os(iOS)
    private enum MobileRoute: Hashable {
        case community(CommunitySummary)
        case thread(WorkspaceThread)
        case settings
    }

    private var mobile: some View {
        let selection = Binding<Destination>(get: { tab }, set: { destination in
            if tab == destination {
                mobilePaths[destination] = []
                splitThreads[destination] = nil
                if destination == .communities { splitCommunity = nil }
            }
            else { tab = destination }
        })
        return TabView(selection: selection) {
            ForEach(Destination.allCases) { destination in
                Group {
                    if sizeClass == .regular && (destination == .messages || destination == .communities) {
                        splitTab(destination)
                    } else {
                        compactTab(destination)
                    }
                }
                .toolbarBackground(KachdTheme.canvasDeep, for: .tabBar)
                .toolbarBackground(.visible, for: .tabBar)
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    if engine.activeCall != nil || engine.voiceChannel != nil {
                        Button { call = true } label: {
                            HStack(spacing: 8) {
                                if engine.audioConnected && !incomingCall { LiveDot() }
                                Image(systemName: engine.activeCall != nil ? "phone.fill" : "waveform")
                                audioLabel
                                Image(systemName: "chevron.up").font(.caption2)
                            }
                            .font(KachdTheme.small.weight(.semibold))
                            .padding(.horizontal, 16).frame(minHeight: 44)
                            .background(KachdTheme.surface3, in: Capsule())
                            .overlay(Capsule().strokeBorder(KachdTheme.hairlineStrong))
                        }
                        .buttonStyle(KachdButtonStyle(.ghost))
                        .padding(8)
                        .accessibilityHint("Return to call controls")
                    }
                }
                .tabItem { Label(destination.rawValue, systemImage: destination.symbol) }
                .tag(destination)
            }
        }
    }

    private func compactTab(_ destination: Destination) -> some View {
        NavigationStack(path: Binding(
            get: { mobilePaths[destination, default: []] },
            set: { mobilePaths[destination] = $0 }
        )) {
            mobileScreen(destination)
                .navigationDestination(for: MobileRoute.self) { route in
                    switch route {
                    case let .community(row): ChannelsView(community: row)
                    case let .thread(row): row.view
                    case .settings: SettingsView()
                    }
                }
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        NavigationLink(value: MobileRoute.settings) { Label("Settings", systemImage: "gearshape") }
                    }
                }
        }
        .environment(\.openThread, { mobilePaths[destination, default: []].append(.thread($0)) })
        .environment(\.openCommunity, { mobilePaths[destination, default: []].append(.community($0)) })
    }

    private func splitTab(_ destination: Destination) -> some View {
        NavigationSplitView {
            mobileScreen(destination)
                .navigationSplitViewColumnWidth(min: 280, ideal: 320, max: 360)
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button { mobileSettings = true } label: { Label("Settings", systemImage: "gearshape") }
                    }
                }
        } detail: {
            if let thread = splitThreads[destination] {
                thread.view.id(thread)
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            Button {
                                splitThreads[destination] = nil
                            } label: {
                                Label(destination == .communities ? "Channels" : "Messages", systemImage: "chevron.left")
                            }
                        }
                    }
            } else if destination == .communities, let splitCommunity {
                ChannelsView(community: splitCommunity, departed: { self.splitCommunity = nil }).id(splitCommunity.id)
            } else {
                Empty(title: destination == .messages ? "Select a conversation" : "Select a community",
                      icon: destination.symbol)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(KachdTheme.surface1)
            }
        }
        .navigationSplitViewStyle(.balanced)
        .environment(\.openThread, { splitThreads[destination] = $0 })
        .environment(\.openCommunity, {
            splitCommunity = $0
            splitThreads[destination] = nil
        })
        .environment(\.closeThread, { splitThreads[destination] = nil })
        .task(id: "\(destination.rawValue)-\(engine.revision)") {
            guard !splitAutoSelected.contains(destination) else { return }
            if destination == .messages, splitThreads[.messages] == nil,
               let rows: [DmConversationSummary] = try? await engine.call(.listConversations).rows("conversations"),
               let first = rows.first {
                splitAutoSelected.insert(.messages)
                if splitThreads[.messages] == nil { splitThreads[.messages] = .dm(first) }
            } else if destination == .communities, splitCommunity == nil, splitThreads[.communities] == nil,
                      let rows: [CommunitySummary] = try? await engine.call(.listCommunities).rows("communities"),
                      let first = rows.first(where: \.joined) ?? rows.first {
                splitAutoSelected.insert(.communities)
                if splitCommunity == nil { splitCommunity = first }
            }
        }
        .sheet(isPresented: $mobileSettings) { SettingsView(asSheet: true) }
    }

    @ViewBuilder private func mobileScreen(_ destination: Destination) -> some View {
        switch destination {
        case .home: HomeView()
        case .messages: MessagesView()
        case .communities: CommunitiesView()
        case .vault: VaultView()
        case .notifications: NotificationsView()
        }
    }
    #else
    private var desktop: some View {
        HStack(spacing: 0) {
            rail
            Hairline(vertical: true)
            sidebar
            Hairline(vertical: true)
            workspace
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(KachdTheme.surface1)
                .environment(\.openThread, open)
                .environment(\.openCommunity, selectCommunity)
                .environment(\.closeThread, { thread = nil; communityOverview = true })
                .environment(\.workspaceDestination, tab)
        }
        .background(KachdTheme.canvas)
        .sheet(item: $channelEditorCommunity) { row in ChannelEditor(communityId: row.id) { _ in } }
        .sheet(item: $editingSidebarChannel) { row in
            ChannelEditor(communityId: row.communityId, channel: row) { edited in
                if selectedChannel == edited.id { open(.channel(edited.id, edited.communityId, edited.name, community?.name ?? "")) }
            }
        }
        .confirmDestructive($deletingSidebarChannel)
        .sheet(isPresented: $jump) { QuickJumpView(openCommunity: selectCommunity, openThread: open, joinVoice: joinVoice) }
        .sheet(isPresented: $friends) { FriendsView() }
        .sheet(isPresented: $composing) { ComposeDMView { open(.dm($0)) } }
        .sheet(item: $action) { CommunityActionSheet(action: $0) }
    }

    private var rail: some View {
        VStack(spacing: 8) {
            KachdMark(size: 32).frame(height: 52)
            ForEach(Destination.allCases) { destination in
                railButton(destination.rawValue, active: tab == destination) {
                    tab = destination
                    settings = false
                    communityOverview = false
                    thread = nil
                    if destination == .communities { community = nil }
                } label: {
                    Image(systemName: destination.symbol).font(.system(size: 16, weight: .medium))
                    if destination == .messages {
                        Loaded(compact: true, fetch: { try await engine.call(.listConversations).rows("conversations") as [DmConversationSummary] }) { rows in
                            if rows.contains(where: { $0.unreadCount > 0 }) {
                                Circle().fill(KachdTheme.primary).frame(width: 6, height: 6)
                                    .padding(4).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topTrailing)
                                    .accessibilityLabel("Unread messages")
                            }
                        }
                    }
                }
            }
            Hairline().padding(.horizontal, 12)
            ScrollView {
                VStack(spacing: 6) {
                    Loaded(compact: true, fetch: { try await engine.call(.listCommunities).rows("communities") as [CommunitySummary] }) { rows in
                        ForEach(rows.filter(\.joined)) { row in
                            railButton(row.name, active: tab == .communities && community?.id == row.id) {
                                selectCommunity(row)
                            } label: {
                                PresenceAvatar(name: row.name, size: 32, square: true)
                                if row.unreadCount > 0 {
                                    Circle().fill(KachdTheme.primary).frame(width: 6, height: 6)
                                        .padding(2).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topTrailing)
                                        .accessibilityLabel("Unread")
                                }
                            }
                        }
                    }
                    Menu {
                        ForEach(CommunityAction.allCases) { item in
                            Button { action = item } label: { Label(item.rawValue, systemImage: item.icon) }
                        }
                    } label: {
                        Image(systemName: "plus").frame(width: 36, height: 36).contentShape(Rectangle())
                    }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                    .accessibilityLabel("Add community").help("Add community")
                }
            }
            .scrollIndicators(.hidden)
            if let user = engine.bootstrap?.user {
                railButton("Settings", active: settings) {
                    settings.toggle()
                } label: {
                    PresenceAvatar(name: user.displayName, size: 32, online: user.status == "online", cutout: KachdTheme.canvasDeep)
                }
                .padding(.bottom, 10)
            }
        }
        .frame(width: 56)
        .background(KachdTheme.canvasDeep)
    }

    private func railButton<Icon: View>(_ title: String, active: Bool, action: @escaping () -> Void,
                                       @ViewBuilder label: () -> Icon) -> some View {
        Button(action: action) {
            ZStack { label() }
                .frame(width: 36, height: 36)
                .background(active ? KachdTheme.surface3 : .clear, in: .rect(cornerRadius: 8, style: .continuous))
                .frame(width: 56)
                .overlay(alignment: .leading) {
                    if active { Capsule().fill(KachdTheme.primary).frame(width: 3, height: 18) }
                }
                .contentShape(Rectangle())
        }
        .buttonStyle(WorkspaceRowStyle(active: active))
        .accessibilityLabel(title)
        .accessibilityAddTraits(active ? .isSelected : [])
        .help(title)
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(tab == .communities ? community?.name ?? tab.rawValue : tab.rawValue)
                    .font(KachdTheme.title).tracking(-0.25).lineLimit(1)
                Spacer(minLength: 0)
                sidebarAction
            }
            .padding(.horizontal, 12).frame(height: 52)
            Button { jump = true } label: {
                HStack(spacing: 7) {
                    Image(systemName: "magnifyingglass")
                    Text("Search or jump…").lineLimit(1)
                    Spacer(minLength: 0)
                    KachdKeycap(key: "\u{2318}K")
                }
                .font(KachdTheme.small)
                .padding(.horizontal, 8).frame(height: 34)
                .background(KachdTheme.surface2, in: .rect(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(KachdTheme.hairline))
            }
            .buttonStyle(WorkspaceRowStyle(active: false))
            .keyboardShortcut("k", modifiers: .command)
            .padding(.horizontal, 10)
            .padding(.bottom, 12)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 3) {
                    sidebarContent
                }
                .padding(.horizontal, 8)
                .padding(.bottom, 8)
            }
            userDock
        }
        .frame(width: 248)
        .background(KachdTheme.canvas)
    }

    @ViewBuilder private var sidebarAction: some View {
        switch tab {
        case .home, .messages:
            Button { composing = true } label: { Label("New DM", systemImage: "square.and.pencil").labelStyle(.iconOnly) }
                .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).help("New DM")
        case .communities:
            Menu {
                ForEach(CommunityAction.allCases) { item in
                    Button { action = item } label: { Label(item.rawValue, systemImage: item.icon) }
                }
            } label: { Image(systemName: "ellipsis").frame(width: 24, height: 28) }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .accessibilityLabel("Community actions")
        case .vault:
            Button { engine.revision += 1 } label: { Label("Refresh Vault", systemImage: "arrow.clockwise").labelStyle(.iconOnly) }
                .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).help("Refresh Vault")
        case .notifications:
            EmptyView()
        }
    }

    @ViewBuilder private var sidebarContent: some View {
        switch tab {
        case .communities:
            if let community {
                sidebarRow("All communities", icon: "chevron.left") {
                    self.community = nil
                    thread = nil
                }
                sidebarRow("Community Overview", icon: "info.circle", active: communityOverview && thread == nil) {
                    thread = nil
                    settings = false
                    communityOverview = true
                }
                channelList(community)
            } else {
                section("Joined communities")
                Loaded(fetch: { try await engine.call(.listCommunities).rows("communities") as [CommunitySummary] }) { rows in
                    ForEach(rows.filter(\.joined)) { row in
                        sidebarRow(row.name, icon: "person.3", count: row.unreadCount) { selectCommunity(row) }
                    }
                    if !rows.contains(where: \.joined) {
                        sidebarRow("Explore Communities", icon: "safari") { action = .discover }
                    }
                }
                quickLinks
            }
        case .messages:
            Loaded(fetch: { try await engine.call(.listFriends).rows("requests") as [FriendRequestItem] }) { rows in
                let count = rows.filter { $0.direction == "incoming" && $0.status == "pending" }.count
                sidebarRow("Friends", icon: "person.2", count: Int64(count)) { friends = true }
            }
            section("Conversations")
            Loaded(fetch: { try await engine.call(.listConversations).rows("conversations") as [DmConversationSummary] }) { rows in
                if rows.isEmpty { sidebarRow("New DM", icon: "square.and.pencil") { composing = true } }
                ForEach(rows) { row in
                    let active = selectedDM == row.id
                    Button { open(.dm(row)) } label: {
                        ConversationSidebarRow(conversation: row, me: engine.bootstrap?.user.id)
                            .sidebarSelection(active)
                    }.buttonStyle(WorkspaceRowStyle(active: active))
                        .accessibilityAddTraits(active ? .isSelected : [])
                }
            }
        case .home:
            section("Activity")
            ForEach(HomeFilter.allCases) { filter in
                sidebarRow(filter.rawValue, icon: filter == .all ? "clock" : "circle", active: homeFilter == filter) {
                    homeFilter = filter
                    thread = nil
                }
            }
            quickLinks
        case .vault:
            section("Library")
            ForEach(VaultFilter.allCases) { filter in
                sidebarRow(filter.rawValue, icon: filter.symbol, active: vaultFilter == filter) {
                    vaultFilter = filter
                    thread = nil
                }
            }
            quickLinks
        case .notifications:
            section("Inbox")
            ForEach(AlertsFilter.allCases) { filter in
                sidebarRow(filter.rawValue, icon: filter == .mentions ? "at" : filter == .unread ? "circle" : "bell",
                           active: alertsFilter == filter) {
                    alertsFilter = filter
                    thread = nil
                }
            }
            quickLinks
        }
    }

    private var selectedDM: String? {
        if case let .dm(row) = thread { return row.id }
        return nil
    }

    private var selectedChannel: String? {
        if case let .channel(id, _, _, _) = thread { return id }
        return nil
    }

    private func section(_ title: String) -> some View {
        Text(title.uppercased()).font(KachdTheme.eyebrow).tracking(0.88)
            .foregroundStyle(KachdTheme.inkMuted).padding(.horizontal, 10).padding(.top, 12).padding(.bottom, 3)
            .accessibilityAddTraits(.isHeader)
    }

    private func channelList(_ community: CommunitySummary) -> some View {
        Loaded(key: community.id, fetch: {
            try await engine.call(.listChannels(communityId: community.id)).rows("channels") as [ChannelInfo]
        }) { rows in
            let channels = rows.sorted { $0.position < $1.position }
            let text = channels.filter { !$0.isVoiceChannel }
            let voice = channels.filter(\.isVoiceChannel)
            if !text.isEmpty { section("Text channels") }
            ForEach(text) { row in
                sidebarRow(row.name, icon: "number", active: selectedChannel == row.id, count: row.unreadCount) {
                    open(.channel(row.id, community.id, row.name, community.name))
                }.contextMenu { channelActions(row, in: community) }
            }
            if !voice.isEmpty { section("Voice channels") }
            ForEach(voice) { row in
                sidebarRow(row.name, icon: "speaker.wave.2", active: engine.voiceChannel?.id == row.id) { joinVoice(row) }
                    .disabled(!voiceAvailable || voiceChanging)
                    .contextMenu { channelActions(row, in: community) }
            }
            if community.allows(.manageChannels) {
                sidebarRow("Create Channel", icon: "plus") { channelEditorCommunity = community }
            }
        }
    }

    @ViewBuilder private func channelActions(_ channel: ChannelInfo, in community: CommunitySummary) -> some View {
        if community.allows(.manageChannels) {
            Button("Edit Channel", systemImage: "pencil") { editingSidebarChannel = channel }
            Button("Delete Channel", systemImage: "trash", role: .destructive) {
                deletingSidebarChannel = DestructiveAction(label: "Delete Channel", detail: channel.name) {
                    engine.perform {
                        try await engine.rest("/api/v1/channels/\(channel.id)", method: "DELETE")
                        if engine.voiceChannel?.id == channel.id { engine.voiceChannel = nil }
                        if selectedChannel == channel.id { thread = nil }
                        engine.refresh()
                    }
                }
            }
        }
    }

    private var quickLinks: some View {
        Group {
            section("Recent channels")
            Loaded(fetch: { try await engine.call(.homeActivity).rows("homeActivity") as [HomeActivityItem] }) { rows in
                let channels = recentChannels(rows)
                ForEach(channels) { row in
                    sidebarRow(row.channelName, icon: "number") {
                        open(.channel(row.channelId, row.communityId, row.channelName, row.communityName))
                    }
                }
                if channels.isEmpty {
                    sidebarRow("Explore Communities", icon: "safari") { action = .discover }
                }
            }
            section("People")
            sidebarRow("Friends", icon: "person.2") { friends = true }
            Loaded(fetch: { try await engine.call(.listFriends).rows("friends") as [FriendUser] }) { rows in
                ForEach(Array(rows.filter { $0.status == "online" }.prefix(5)), id: \.userId) { friend in
                    Button { startDM(friend) } label: {
                        HStack(spacing: 8) {
                            PresenceAvatar(name: friend.displayName, size: 22, online: true, cutout: KachdTheme.canvas)
                            Text(friend.displayName).lineLimit(1)
                        }.sidebarSelection(false)
                    }.buttonStyle(WorkspaceRowStyle(active: false))
                }
            }
        }
    }

    private func recentChannels(_ rows: [HomeActivityItem]) -> [HomeActivityItem] {
        var seen = Set<String>()
        return Array(rows.filter { seen.insert($0.channelId).inserted }.prefix(5))
    }

    private func sidebarRow(_ title: String, icon: String, active: Bool = false, count: Int64 = 0,
                            action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                if icon == "number" {
                    Text("#").font(KachdTheme.mono).foregroundStyle(KachdTheme.inkMuted).frame(width: 16)
                } else {
                    Image(systemName: icon).frame(width: 16)
                }
                Text(title).lineLimit(1)
                Spacer(minLength: 0)
                UnreadBadge(count: count)
            }.sidebarSelection(active)
        }
        .buttonStyle(WorkspaceRowStyle(active: active))
        .accessibilityAddTraits(active ? .isSelected : [])
    }

    private var userDock: some View {
        VStack(spacing: 0) {
            Hairline()
            if engine.activeCall != nil || engine.voiceChannel != nil {
                HStack(spacing: 4) {
                    Button { call = true } label: {
                        HStack(spacing: 6) {
                            if engine.audioConnected && !incomingCall { LiveDot() }
                            else { Image(systemName: incomingCall ? "phone" : "waveform").foregroundStyle(KachdTheme.inkMuted) }
                            audioLabel.font(KachdTheme.small.weight(.semibold))
                        }.frame(maxWidth: .infinity, minHeight: 30, alignment: .leading)
                    }.buttonStyle(WorkspaceRowStyle(active: false)).help("Call controls")
                    if engine.audioConnected && !incomingCall {
                        let mic = engine.microphoneOn ? "Mute microphone" : "Enable microphone"
                        Button(action: toggleMic) {
                            Label(mic, systemImage: engine.microphoneOn ? "mic" : "mic.slash").labelStyle(.iconOnly)
                        }.buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).disabled(engine.deafened || changingMicrophone || changingDeafen).help(mic)
                    }
                    if incomingCall {
                        Button { call = true } label: { Label("Accept", systemImage: "phone.arrow.down.left").labelStyle(.iconOnly) }
                            .buttonStyle(KachdButtonStyle(.primary, iconOnly: true)).help("Accept")
                    } else if engine.audioError != nil {
                        Button { audioRetry += 1 } label: { Label("Try Again", systemImage: "arrow.clockwise").labelStyle(.iconOnly) }
                            .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).help("Try Again")
                    }
                    Button(role: .destructive, action: disconnect) {
                        Label(disconnectLabel, systemImage: "phone.down").labelStyle(.iconOnly)
                    }.buttonStyle(KachdButtonStyle(.danger, iconOnly: true)).help(disconnectLabel)
                }
                .padding(.horizontal, 10).padding(.vertical, 6)
                Hairline()
            }
            if let user = engine.bootstrap?.user {
                HStack(spacing: 8) {
                    PresenceAvatar(name: user.displayName, size: 32, online: user.status == "online", cutout: KachdTheme.surface2)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("@\(user.username)").font(KachdTheme.small.weight(.semibold)).lineLimit(1)
                        Text(URL(string: engine.origin)?.host ?? engine.origin).font(KachdTheme.monoSmall)
                            .foregroundStyle(KachdTheme.inkSecondary).lineLimit(1).help(engine.origin)
                    }
                    Spacer(minLength: 0)
                    Button { settings.toggle() } label: { Label("Settings", systemImage: "gearshape").labelStyle(.iconOnly) }
                        .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true)).help("Settings")
                }.padding(.horizontal, 10).frame(height: 56)
            }
        }.background(KachdTheme.surface2)
    }

    @ViewBuilder private var workspace: some View {
        if settings {
            SettingsView()
        } else if let thread {
            thread.view.id(thread)
        } else {
            switch tab {
            case .home: HomeView(filter: homeFilter)
            case .messages: defaultConversation
            case .communities:
                if let community {
                    if communityOverview {
                        ChannelsView(community: community, showsChannels: false, departed: clearCommunity).id(community.id)
                    } else {
                        defaultChannel(community)
                    }
                } else {
                    Empty(title: "Select a community", icon: "person.3", action: "Explore Communities") { action = .discover }
                }
            case .vault: VaultView(selection: $vaultFilter)
            case .notifications:
                VStack(spacing: 0) {
                    WorkspaceHeader {
                        Text(alertsFilter.rawValue).font(KachdTheme.title)
                    } actions: {
                        Button("Mark All Read", systemImage: "checkmark") {
                            engine.perform { try await engine.mutate(.markAllNotificationsRead) }
                        }.buttonStyle(KachdButtonStyle(.ghost))
                    }
                    NotificationsView(selection: $alertsFilter)
                }
            }
        }
    }

    private var defaultConversation: some View {
        Loaded(fetch: { try await engine.call(.listConversations).rows("conversations") as [DmConversationSummary] }) { rows in
            if let first = rows.first {
                Color.clear.task { if thread == nil && tab == .messages && !settings { open(.dm(first)) } }
            } else {
                Empty(title: "No messages yet", icon: "bubble.left", action: "New DM") { composing = true }
            }
        }
    }

    private func defaultChannel(_ community: CommunitySummary) -> some View {
        Loaded(key: community.id, fetch: { try await engine.call(.listChannels(communityId: community.id)).rows("channels") as [ChannelInfo] }) { rows in
            if let channel = rows.filter({ !$0.isVoiceChannel }).min(by: { $0.position < $1.position }) {
                Color.clear.task {
                    if self.community?.id == community.id && thread == nil && !settings && !communityOverview {
                        open(.channel(channel.id, community.id, channel.name, community.name))
                    }
                }
            } else {
                ChannelsView(community: community, showsChannels: false, departed: clearCommunity).id(community.id)
            }
        }
    }

    private func clearCommunity() {
        thread = nil
        community = nil
        communityOverview = false
    }

    private func selectCommunity(_ row: CommunitySummary) {
        tab = .communities
        settings = false
        communityOverview = false
        community = row
        thread = nil
    }

    private func open(_ route: WorkspaceThread) {
        settings = false
        communityOverview = false
        thread = route
        switch route {
        case .dm:
            tab = .messages
        case let .channel(_, communityId, _, _):
            tab = .communities
            if community?.id != communityId {
                community = nil
                engine.perform {
                    let rows: [CommunitySummary] = try await engine.call(.listCommunities).rows("communities")
                    if case let .channel(_, selected, _, _) = thread, selected == communityId {
                        community = rows.first { $0.id == communityId }
                    }
                }
            }
        }
    }

    private var voiceAvailable: Bool {
        engine.bootstrap?.capabilities.voiceChannels == true && engine.bootstrap?.capabilities.livekitConfigured == true
    }

    private func joinVoice(_ row: ChannelInfo) {
        guard voiceAvailable, !voiceChanging else { return }
        voiceChanging = true
        engine.perform {
            defer { voiceChanging = false }
            try await engine.toggleVoiceChannel(row)
        }
    }

    private func startDM(_ friend: FriendUser) {
        engine.perform {
            let route = try await directConversation(with: friend, using: engine)
            open(.dm(route))
        }
    }
    #endif
}

#if os(macOS)
private struct QuickJumpView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let openCommunity: (CommunitySummary) -> Void
    let openThread: (WorkspaceThread) -> Void
    let joinVoice: (ChannelInfo) -> Void
    @State private var query = ""
    @State private var index = 0
    @State private var items: [Target]?
    @State private var error: String?
    @State private var retry = 0

    private enum Target: Identifiable {
        case community(CommunitySummary)
        case channel(ChannelInfo, CommunitySummary)
        case dm(DmConversationSummary)

        var id: String {
            switch self {
            case let .community(row): "community-\(row.id)"
            case let .channel(row, _): "channel-\(row.id)"
            case let .dm(row): "dm-\(row.id)"
            }
        }

        var symbol: String {
            switch self {
            case .community: "person.3"
            case let .channel(row, _): row.isVoiceChannel ? "speaker.wave.2" : "number"
            case .dm: "bubble.left"
            }
        }

        func title(_ me: String?) -> String {
            switch self {
            case let .community(row): row.name
            case let .channel(row, _): row.name
            case let .dm(row): row.title(me: me)
            }
        }

        var context: String {
            switch self {
            case .community: "Community"
            case let .channel(_, community): community.name
            case let .dm(row): row.kind == "group" ? "Group DM" : "Direct Message"
            }
        }
    }

    var body: some View {
        let results = matchingTargets
        return VStack(spacing: 0) {
            SearchField(prompt: "Search or jump…", text: $query, autofocus: true) {
                if results.indices.contains(index) { choose(results[index]) }
            }
            .padding(12)
            Hairline()
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        if let error {
                            InlineError(message: error)
                            Button("Try Again") { retry += 1 }.buttonStyle(KachdButtonStyle(.secondary))
                        } else if items == nil {
                            ForEach(0..<4, id: \.self) { _ in SkeletonRow(avatar: false) }
                        } else if results.isEmpty {
                            Empty(title: "No results", icon: "magnifyingglass")
                        }
                        ForEach(Array(results.enumerated()), id: \.element.id) { offset, target in
                            targetRow(target, selected: index == offset)
                                .id(target.id)
                        }
                    }.padding(8)
                }
                .onChange(of: index) {
                    if results.indices.contains(index) { proxy.scrollTo(results[index].id) }
                }
            }
            Hairline()
            HStack(spacing: 8) {
                KachdKeycap(key: "\u{2191}\u{2193}")
                Text("Navigate")
                KachdKeycap(key: "Return")
                Text("Open")
                Spacer()
                Button { dismiss() } label: { KachdKeycap(key: "Esc") }
                    .buttonStyle(KachdButtonStyle(.ghost)).keyboardShortcut(.cancelAction)
                    .accessibilityLabel("Close search")
            }
            .font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary)
            .padding(10)
        }
        .onKeyPress(.upArrow) {
            index = max(0, index - 1)
            return .handled
        }
        .onKeyPress(.downArrow) {
            index = min(max(0, results.count - 1), index + 1)
            return .handled
        }
        .onChange(of: query) { index = 0 }
        .task(id: retry) {
            error = nil
            do {
                let loaded = try await targets()
                try Task.checkCancellation()
                items = loaded
            } catch is CancellationError {
                return
            } catch {
                self.error = error.localizedDescription
            }
        }
        .frame(width: 520, height: 400)
        .background(KachdTheme.surface2)
    }

    private var matchingTargets: [Target] {
        let me = engine.bootstrap?.user.id
        let words = query.split(whereSeparator: \.isWhitespace)
        return (items ?? []).filter { target in
            let prefix = target.symbol == "number" ? "#" : ""
            let search = "\(prefix)\(target.title(me)) \(target.context)"
            return words.allSatisfy { search.localizedCaseInsensitiveContains(String($0)) }
        }
    }

    private func targetRow(_ target: Target, selected: Bool) -> some View {
        Button { choose(target) } label: {
            HStack(spacing: 10) {
                if target.symbol == "number" {
                    Text("#").font(KachdTheme.mono).foregroundStyle(KachdTheme.inkMuted).frame(width: 18)
                } else {
                    Image(systemName: target.symbol).frame(width: 18)
                }
                Text(target.title(engine.bootstrap?.user.id)).lineLimit(1)
                Spacer(minLength: 4)
                Text(target.context).font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkMuted).lineLimit(1)
            }.sidebarSelection(selected)
        }
        .buttonStyle(WorkspaceRowStyle(active: selected))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func targets() async throws -> [Target] {
        let conversations: [DmConversationSummary] = try await engine.call(.listConversations).rows("conversations")
        let communities: [CommunitySummary] = try await engine.call(.listCommunities).rows("communities")
        var targets = conversations.map(Target.dm)
        for community in communities where community.joined {
            targets.append(.community(community))
            let channels: [ChannelInfo] = try await engine.call(.listChannels(communityId: community.id)).rows("channels")
            targets += channels.filter { channel in
                !channel.isVoiceChannel || (engine.bootstrap?.capabilities.voiceChannels == true && engine.bootstrap?.capabilities.livekitConfigured == true)
            }.map { .channel($0, community) }
        }
        return targets
    }

    private func choose(_ target: Target) {
        dismiss()
        switch target {
        case let .community(row): openCommunity(row)
        case let .channel(row, community):
            if row.isVoiceChannel { joinVoice(row) }
            else { openThread(.channel(row.id, community.id, row.name, community.name)) }
        case let .dm(row): openThread(.dm(row))
        }
    }
}
#endif
