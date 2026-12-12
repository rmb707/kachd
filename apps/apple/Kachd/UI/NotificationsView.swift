import SwiftUI
#if os(iOS)
import UIKit
#endif

enum AlertsFilter: String, CaseIterable, Identifiable {
    case all = "All"
    case mentions = "Mentions"
    case unread = "Unread"
    var id: Self { self }
}

struct NotificationsView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.openThread) private var openThread
    @AppStorage("notificationPromptDismissed") private var dismissed = false
    @ObservedObject private var push = NativePush.shared
    var selection: Binding<AlertsFilter>? = nil
    @State private var localFilter: AlertsFilter = .all
    @State private var selected: WorkspaceThread?
    @State private var friends = false

    var body: some View {
        let filter = selection ?? $localFilter
        return Page(title: "Alerts", spacing: 0, inset: 0) {
            #if DEBUG && os(iOS) && targetEnvironment(simulator) && KACHD_LOCAL_ALERT_QA
            if push.allowsLocalTest(engine) {
                Button("Schedule local test alert") { engine.perform { try await push.scheduleLocalTest(engine) } }
                    .buttonStyle(KachdButtonStyle(.secondary)).disabled(push.busy)
            }
            #endif
            if push.available && !push.enabled && !dismissed {
                VStack(alignment: .leading, spacing: 8) {
                    Label("Turn On Notifications", systemImage: "bell").font(KachdTheme.title)
                    Text(push.detail).foregroundStyle(KachdTheme.inkSecondary)
                    HStack {
                        Button("Turn On") { Task { await push.sync(engine, choice: true) } }
                            .buttonStyle(KachdButtonStyle(.primary)).disabled(push.busy)
                        Button("Not Now") { dismissed = true }.buttonStyle(KachdButtonStyle(.secondary))
                    }
                }.card().padding(16)
            }
            #if os(iOS)
            HStack(spacing: 8) {
                KachdSegmentedControl(label: "Alert filter", options: AlertsFilter.allCases.map { ($0, $0.rawValue) }, selection: filter)
                    .frame(maxWidth: 320)
                Spacer(minLength: 0)
                Button { engine.perform { try await engine.mutate(.markAllNotificationsRead) } } label: {
                    Label("Mark All Read", systemImage: "checkmark")
                        #if os(iOS)
                        .labelStyle(.iconOnly)
                        #endif
                }.buttonStyle(KachdButtonStyle(.ghost)).help("Mark All Read")
            }.padding(.horizontal, 16).padding(.vertical, 12)
            #endif
            Hairline()
            AlertsFeed(filter: filter, open: open).id(filter.wrappedValue)

        }
        .navigationDestination(item: $selected) { $0.view }
        .sheet(isPresented: $friends) { FriendsView(initialTab: "Requests") }
    }

    private func open(_ item: NotificationItem) {
        engine.perform {
            if !item.read { try await engine.mutate(.markNotificationRead(notificationId: item.id)) }
            if let route = try await engine.alertRoute(item) { show(route) }
            else if item.kind == "friend_request" { friends = true }
        }
    }

    private func show(_ route: WorkspaceThread) {
        if let openThread { openThread(route) }
        else { selected = route }
    }
}

private struct AlertsFeed: View {
    @EnvironmentObject private var engine: KachdEngine
    @Binding var filter: AlertsFilter
    let open: (NotificationItem) -> Void
    @State private var pages = 1
    @State private var loadingOlder = false

    var body: some View {
        Loaded(skeletons: 4, fetch: load) { feed in
            if feed.items.isEmpty {
                Empty(title: "You're caught up", icon: "bell", action: filter == .all ? nil : "View All Alerts") {
                    filter = .all
                }
            }
            ForEach(feed.items) { item in
                Button { open(item) } label: { notification(item) }
                    .buttonStyle(AdaptiveRowStyle()).accessibilityHint(item.read ? "Read" : "Unread")
            }
            if feed.nextCursor != nil {
                Button(loadingOlder ? "Loading…" : "Load Older Alerts") {
                    loadingOlder = true
                    pages += 1
                    engine.refresh()
                }.buttonStyle(KachdButtonStyle(.secondary)).disabled(loadingOlder)
                    .padding(.horizontal, 16).padding(.vertical, 8)
            }
        }
    }

    private func load() async throws -> AlertPage {
        defer { loadingOlder = false }
        let selected = filter
        let pageCount = pages
        let query = selected == .unread ? "unread=true" : (selected == .mentions ? "filter=mentions" : "filter=all")
        var items: [NotificationItem] = []
        var cursor: String?
        for _ in 0..<pageCount {
            let suffix = cursor.map { "&cursor=\($0)" } ?? ""
            let data = try await engine.rest("/api/v1/notifications?\(query)\(suffix)")
            let page: [NotificationItem] = try data.rows("items")
            items.append(contentsOf: page)
            cursor = try? data["next_cursor"]?.decode(String.self)
            if cursor == nil { break }
        }
        var ids = Set<String>()
        return AlertPage(items: items.filter { ids.insert($0.id).inserted }, nextCursor: cursor)
    }

    private func notification(_ item: NotificationItem) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Circle().fill(item.read ? Color.clear : KachdTheme.primary).frame(width: 7, height: 7).padding(.top, 7)
            VStack(alignment: .leading, spacing: 4) {
                Text(item.title).font(KachdTheme.author).fontWeight(item.read ? .medium : .semibold)
                Text(item.body).foregroundStyle(KachdTheme.inkSecondary).lineLimit(2)
            }.frame(maxWidth: .infinity, alignment: .leading)
            Text(formatRelative(item.createdAt)).font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkMuted)
        }.insetRow(leading: 33)
    }

}

private struct AlertPage {
    let items: [NotificationItem]
    let nextCursor: String?
}


extension KachdEngine {
    func alertRoute(_ item: NotificationItem) async throws -> WorkspaceThread? {
        if let id = item.conversationId {
            let rows: [DmConversationSummary] = try await call(.listConversations).rows("conversations")
            return rows.first(where: { $0.id == id }).map(WorkspaceThread.dm)
        }
        if let community = item.communityId, let channel = item.channelId {
            let channels: [ChannelInfo] = try await call(.listChannels(communityId: community)).rows("channels")
            let communities: [CommunitySummary] = try await call(.listCommunities).rows("communities")
            guard let row = channels.first(where: { $0.id == channel }),
                  let group = communities.first(where: { $0.id == community }) else { return nil }
            return .channel(channel, community, row.name, group.name)
        }
        return nil
    }
}

struct PushPreferences: View {
    @EnvironmentObject private var engine: KachdEngine
    @ObservedObject private var push = NativePush.shared
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle("Push notifications", isOn: Binding(get: { push.enabled }, set: { enable in
                Task { await push.sync(engine, choice: enable) }
            })).disabled(push.busy || (!push.available && !push.enabled))
            Text(push.detail).foregroundStyle(KachdTheme.inkSecondary).fixedSize(horizontal: false, vertical: true)
            if push.retry {
                Button("Try Again") { Task { await push.sync(engine) } }.disabled(push.busy)
            }
            #if os(iOS)
            if push.blocked, let url = URL(string: UIApplication.openNotificationSettingsURLString) {
                Link("Open Notification Settings", destination: url)
            }
            #endif
        }
    }
}
