import SwiftUI

enum HomeFilter: String, CaseIterable, Identifiable {
    case all = "All activity"
    case unread = "Unread channels"
    var id: Self { self }
}

struct HomeView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.openThread) private var openThread
    @State private var action: CommunityAction?
    @State private var compose = false
    @State private var friends = false
    @State private var opened: WorkspaceThread?
    var filter: HomeFilter = .all

    var body: some View {
        GeometryReader { geometry in
            let wide = geometry.size.width >= 720
            let width = min(1120, geometry.size.width - (wide ? 48 : 0))
            ScrollView {
                VStack(alignment: .leading, spacing: wide ? 24 : 16) {
                    header(wide: wide)
                    if wide {
                        HStack(alignment: .top, spacing: 24) {
                            activity(wide: true)
                                .frame(width: (width - 24) * 8 / 13, alignment: .leading)
                            dashboard
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else {
                        activity(wide: false)
                        dashboard.padding(.horizontal, 16)
                    }
                }
                .frame(width: width, alignment: .leading)
                .padding(.vertical, wide ? 24 : 16)
                .frame(maxWidth: .infinity)
            }
            .refreshable { await engine.refresh() }
        }
        .background(KachdTheme.surface1)
        #if os(iOS)
        .navigationTitle("Home").navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(KachdTheme.surface1, for: .navigationBar)
        #endif
        .navigationDestination(item: $opened) { $0.view }
        .sheet(item: $action) { CommunityActionSheet(action: $0) }
        .sheet(isPresented: $compose) { ComposeDMView { show(.dm($0)) } }
        .sheet(isPresented: $friends) { FriendsView() }
    }

    @ViewBuilder private func header(wide: Bool) -> some View {
        if wide {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .bottom, spacing: 16) {
                    greeting.fixedSize(horizontal: true, vertical: false)
                    Spacer(minLength: 0)
                    actions.fixedSize(horizontal: true, vertical: false)
                }
                VStack(alignment: .leading, spacing: 16) {
                    greeting
                    actions
                }
            }
        } else {
            VStack(alignment: .leading, spacing: 12) {
                greeting.padding(.horizontal, 16)
                ViewThatFits(in: .horizontal) {
                    actions.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .leading, spacing: 8) {
                        Button { compose = true } label: {
                            Label("New DM", systemImage: "square.and.pencil").frame(maxWidth: .infinity)
                        }.buttonStyle(KachdButtonStyle(.primary))
                        HStack(spacing: 8) {
                            Button { action = .create } label: {
                                Label("Create Community", systemImage: "plus").lineLimit(1).minimumScaleFactor(0.85).frame(maxWidth: .infinity)
                            }
                            Button { action = .invite } label: {
                                Label("Join by Invite", systemImage: "ticket").lineLimit(1).minimumScaleFactor(0.85).frame(maxWidth: .infinity)
                            }
                        }.buttonStyle(KachdButtonStyle(.secondary))
                    }
                }
                .padding(.horizontal, 16)
            }
        }
    }

    private var greeting: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let user = engine.bootstrap?.user {
                Text("Welcome back, @\(user.username)").font(KachdTheme.heading).tracking(-0.96)
                    .lineLimit(2).minimumScaleFactor(0.75).accessibilityAddTraits(.isHeader)
            }
            HStack(spacing: 6) {
                LiveDot(color: engine.realtimeConnected ? KachdTheme.statusOnline : KachdTheme.inkMuted, online: engine.realtimeConnected)
                if !engine.realtimeConnected { Text("Connecting…").font(KachdTheme.caption) }
                Text(URL(string: engine.origin)?.host ?? engine.origin).font(KachdTheme.monoSmall)
                    .lineLimit(1).textSelection(.enabled)
            }
            .foregroundStyle(KachdTheme.inkSecondary)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(KachdTheme.surface3, in: .rect(cornerRadius: 4, style: .continuous))
        }
    }

    private var actions: some View {
        HStack(spacing: 8) {
            Button { compose = true } label: { Label("New DM", systemImage: "square.and.pencil") }
                .buttonStyle(KachdButtonStyle(.primary))
            Button { action = .create } label: { Label("Create Community", systemImage: "plus") }
            Button { action = .invite } label: { Label("Join by Invite", systemImage: "ticket") }
        }.buttonStyle(KachdButtonStyle(.secondary))
    }

    @ViewBuilder private func activity(wide: Bool) -> some View {
        let feed = VStack(alignment: .leading, spacing: 0) {
            heading(filter == .all ? "Recent activity" : filter.rawValue)
            Hairline()
            Loaded(key: filter.rawValue, skeletons: 4, fetch: loadActivity) { items in
                if items.isEmpty {
                    if filter == .unread {
                        Empty(title: "You're caught up", icon: "checkmark.circle")
                    } else {
                        Empty(title: "No activity yet",
                              icon: "bubble.left", action: "Explore Communities") { action = .discover }
                    }
                }
                ForEach(items) { item in
                    ThreadLink(route: .channel(item.channelId, item.communityId, item.channelName, item.communityName)) {
                        HStack(alignment: .top, spacing: 10) {
                            PresenceAvatar(name: item.authorName, size: 36, cutout: wide ? KachdTheme.surface2 : KachdTheme.surface1)
                            VStack(alignment: .leading, spacing: 5) {
                                Text("\(item.communityName) / #\(item.channelName)").font(KachdTheme.monoSmall)
                                    .foregroundStyle(KachdTheme.inkSecondary).lineLimit(1)
                                Text(item.authorName).font(KachdTheme.author).lineLimit(1)
                                Text(item.excerpt).foregroundStyle(KachdTheme.inkSecondary).lineLimit(2)
                            }
                            Spacer(minLength: 4)
                            Text(formatRelative(item.createdAt)).font(KachdTheme.monoSmall)
                                .foregroundStyle(KachdTheme.inkMuted).fixedSize()
                        }
                        .insetRow(leading: 62, height: 72)
                    }
                }
            }
        }
        if wide { feed.modifier(MonolithCard()) }
        else { feed }
    }

    private var dashboard: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 0) {
                heading("Your communities")
                Hairline()
                Loaded(fetch: { try await engine.call(.listCommunities).rows("communities") as [CommunitySummary] }) { rows in
                    let joined = rows.filter(\.joined)
                    if joined.isEmpty {
                        Empty(title: "No joined communities", icon: "person.3", action: "Explore Communities") { action = .discover }
                    }
                    ForEach(joined) { community in
                        CommunityLink(community: community) {
                            HStack(spacing: 10) {
                                PresenceAvatar(name: community.name, size: 30, square: true)
                                Text(community.name).font(KachdTheme.author).lineLimit(1)
                                Spacer(minLength: 4)
                                UnreadBadge(count: community.unreadCount)
                                Image(systemName: "chevron.right").font(.caption2).foregroundStyle(KachdTheme.inkMuted)
                            }.insetRow(leading: 56, height: 48)
                        }
                    }
                }
            }.modifier(MonolithCard())
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    heading("Online friends")
                    Spacer()
                    Button("Friends") { friends = true }.buttonStyle(KachdButtonStyle(.ghost)).padding(.trailing, 6)
                }
                Hairline()
                Loaded(fetch: { try await engine.call(.listFriends).rows("friends") as [FriendUser] }) { rows in
                    let online = rows.filter { $0.status == "online" }
                    if online.isEmpty { Empty(title: "No friends online", icon: "person.2") }
                    ForEach(online, id: \.userId) { friend in
                        Button { engine.perform { show(.dm(try await directConversation(with: friend, using: engine))) } } label: {
                            HStack(spacing: 10) {
                                PresenceAvatar(name: friend.displayName, size: 28, online: true, cutout: KachdTheme.surface2)
                                Text(friend.displayName).font(KachdTheme.author).lineLimit(1)
                                Spacer()
                                Image(systemName: "bubble.left").foregroundStyle(KachdTheme.inkMuted)
                            }.insetRow(leading: 54, height: 48)
                        }
                        .buttonStyle(AdaptiveRowStyle()).accessibilityHint("Open direct message")
                    }
                }
            }.modifier(MonolithCard())
            telemetry
        }
    }

    private var telemetry: some View {
        VStack(alignment: .leading, spacing: 0) {
            heading("Security & server")
            Hairline()
            InfoRow(icon: "server.rack", title: engine.bootstrap?.instanceName ?? "Server origin", detail: engine.origin)
            if engine.bootstrap?.capabilities.mlsDms == true {
                Loaded(fetch: { try await engine.call(.mlsStatus).decode(MlsStatusSummary.self) }) { status in
                    InfoRow(icon: "lock.shield", title: status.enrolled ? "Ready" : "Not set up",
                            detail: status.enrolled ? "\(status.keyPackagesRemaining) key packages" : "")
                }
            } else {
                InfoRow(icon: "lock.shield", title: "Unavailable")
            }
        }.modifier(MonolithCard())
    }

    private func loadActivity() async throws -> [HomeActivityItem] {
        let items: [HomeActivityItem] = try await engine.call(.homeActivity).rows("homeActivity")
        guard filter == .unread else { return items }
        var unread = Set<String>()
        for communityId in Set(items.map(\.communityId)) {
            let channels: [ChannelInfo] = try await engine.call(.listChannels(communityId: communityId)).rows("channels")
            unread.formUnion(channels.filter { $0.unreadCount > 0 }.map(\.id))
        }
        return items.filter { unread.contains($0.channelId) }
    }

    private func heading(_ title: String) -> some View {
        Text(title).font(KachdTheme.section).padding(.vertical, 12).padding(.horizontal, 16)
            .accessibilityAddTraits(.isHeader)
    }

    private func show(_ route: WorkspaceThread) {
        if let openThread { openThread(route) }
        else { opened = route }
    }
}
