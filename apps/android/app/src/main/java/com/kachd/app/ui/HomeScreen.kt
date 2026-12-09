package com.kachd.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.kachd.app.rust.*
import java.net.URI

/** Home dashboard: activity + Your communities + Online friends + Security & server (1.6fr / 1fr on ≥720dp). */
@OptIn(ExperimentalLayoutApi::class)
@Composable fun HomeScreen(open: (Route) -> Unit) {
    val engine = LocalEngine.current
    val state = LocalState.current
    val account = state.account
    val me = account?.user?.id
    val host = remember(state.origin) { runCatching { URI(state.origin).host }.getOrNull() ?: state.origin }
    var sheet by remember { mutableStateOf("") }
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val wide = maxWidth >= 720.dp
        Page(padding = 16.dp, spacing = 16.dp, refresh = true, maxWidth = 1120.dp) {
            if (account != null) Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Welcome back, @${account.user.username}", style = KachdType.Headline, maxLines = 2,
                    overflow = TextOverflow.Ellipsis)
                ServerStatusPill(host, live = state.realtimeConnected)
            }
            if (wide) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    KachdPrimaryButton("New DM", { sheet = "Compose" }, icon = Icons.Rounded.Edit, compact = true)
                    KachdSecondaryButton(SheetCreateCommunity, { sheet = SheetCreateCommunity }, icon = Icons.Rounded.Add, compact = true)
                    KachdSecondaryButton(SheetJoinInvite, { sheet = SheetJoinInvite }, icon = Icons.Rounded.ConfirmationNumber, compact = true)
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    KachdPrimaryButton("New DM", { sheet = "Compose" }, Modifier.fillMaxWidth(), icon = Icons.Rounded.Edit, compact = true)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        KachdSecondaryButton(SheetCreateCommunity, { sheet = SheetCreateCommunity }, Modifier.weight(1f), icon = Icons.Rounded.Add, compact = true)
                        KachdSecondaryButton(SheetJoinInvite, { sheet = SheetJoinInvite }, Modifier.weight(1f), icon = Icons.Rounded.ConfirmationNumber, compact = true)
                    }
                }
            }
            if (wide) Row(horizontalArrangement = Arrangement.spacedBy(24.dp), verticalAlignment = Alignment.Top) {
                Column(Modifier.weight(1.6f)) { ActivityCard(open) { sheet = SheetExplore } }
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    CommunitiesCard(open) { sheet = SheetExplore }
                    FriendsCard(open)
                    SecurityCard(host) { sheet = "Enroll" }
                }
            } else {
                ActivityCard(open) { sheet = SheetExplore }
                CommunitiesCard(open) { sheet = SheetExplore }
                FriendsCard(open)
                SecurityCard(host) { sheet = "Enroll" }
            }
        }
    }
    when (sheet) {
        "" -> Unit
        "Compose" -> ComposeDmSheet({ sheet = "" }) { row -> open(Route.Dm(row, row.title(me))) }
        "Enroll" -> MlsEnrollmentSheet { sheet = "" }
        else -> CommunityActionSheet(sheet) { sheet = "" }
    }
}

/** Sentence-case dashboard heading + surface-2 container with hairline-separated rows. */
@Composable private fun DashboardCard(title: String, trailing: (@Composable () -> Unit)? = null, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(title, Modifier.weight(1f).semantics { heading() }, style = KachdType.SectionTitle, color = Ink)
            trailing?.invoke()
        }
        MonolithCard(contentPadding = PaddingValues(0.dp), spacing = 0.dp, content = content)
    }
}

@Composable private fun ActivityCard(open: (Route) -> Unit, explore: () -> Unit) {
    val engine = LocalEngine.current
    DashboardCard("Recent activity") {
        Loaded(fetch = { engine.call(Command.HomeActivity).rows<HomeActivityItem>("homeActivity") },
            skeleton = { SkeletonList(4) }) { items ->
            if (items.isEmpty()) EmptyStatePanel(Icons.Rounded.Explore, "No activity yet", "Explore Communities", explore)
            items.take(25).forEachIndexed { index, item ->
                ActivityRow(item, divider = index < minOf(items.size, 25) - 1) {
                    open(Route.Channel(item.channelId, item.communityId, item.channelName, item.communityName))
                }
            }
        }
    }
}

@Composable private fun CommunitiesCard(open: (Route) -> Unit, explore: () -> Unit) {
    val engine = LocalEngine.current
    DashboardCard("Your communities") {
        Loaded(fetch = { engine.call(Command.ListCommunities).rows<CommunitySummary>("communities") }, skeleton = { SkeletonList(3) }) { rows ->
            if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Groups, "No communities yet", "Explore Communities", explore)
            val shown = rows.sortedByDescending { it.unreadCount }.take(6)
            shown.forEachIndexed { index, row ->
                ListRow(row.name, subtitle = countLabel(row.memberCount, "member"), emphasized = row.unreadCount > 0,
                    minHeight = 56.dp, divider = index < shown.lastIndex, dividerInset = 60.dp,
                    onClick = { open(Route.Community(row)) },
                    leading = { PresenceAvatar(row.name, 32.dp, shape = ShapeMd, ring = Surface2) },
                    trailing = { UnreadBadge(row.unreadCount) })
            }
        }
    }
}

@Composable private fun FriendsCard(open: (Route) -> Unit) {
    val engine = LocalEngine.current
    val me = LocalState.current.account?.user?.id
    DashboardCard("Online friends") {
        Loaded(fetch = { engine.call(Command.ListFriends).rows<FriendUser>("friends").filter { it.status == "online" } },
            skeleton = { SkeletonList(2) }) { rows ->
            if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Group, "No one online")
            val shown = rows.take(8)
            shown.forEachIndexed { index, friend ->
                ListRow(friend.displayName, subtitle = friend.customStatus?.takeIf { it.isNotBlank() } ?: "@${friend.username}",
                    minHeight = 56.dp, divider = index < shown.lastIndex, dividerInset = 60.dp,
                    onClick = {
                        engine.action {
                            val row = engine.call(Command.CreateDm(CreateDmRequest(friend.userId))).decode<DmConversationSummary>()
                            open(Route.Dm(row, row.title(me)))
                        }
                    },
                    leading = { PresenceAvatar(friend.displayName, 32.dp, true, ring = Surface2) },
                    trailing = { Icon(Icons.Rounded.ChatBubbleOutline, "Message ${friend.displayName}", Modifier.size(18.dp), tint = InkMuted) })
            }
        }
    }
}

/** Truthful private messaging state: Ready / Not set up / Unavailable. */
fun privateMessagingState(status: MlsStatusSummary?, capabilities: ServerCapabilities?): String = when {
    capabilities?.mlsDms != true -> "Unavailable"
    status?.enrolled == true -> "Ready"
    else -> "Not set up"
}

@Composable private fun SecurityCard(host: String, enroll: () -> Unit) {
    val engine = LocalEngine.current
    val state = LocalState.current
    val capabilities = state.account?.capabilities
    DashboardCard("Security & server") {
        GroupRow(host, Icons.Rounded.Dns, if (state.realtimeConnected) "Connected" else "Connecting…", mono = true) {
            LiveDot(if (state.realtimeConnected) StatusOnline else InkMuted, 6.dp)
        }
        GroupDivider()
        Loaded(capabilities?.mlsDms, {
            if (capabilities?.mlsDms == true) engine.call(Command.MlsStatus).decode<MlsStatusSummary>()
            else MlsStatusSummary(false, recoveryPhraseSaved = false, activeGroupCount = 0, keyPackagesRemaining = 0)
        }, skeleton = { SkeletonRow(avatar = false) }) { status ->
            val label = privateMessagingState(status, capabilities)
            GroupRow("Private messaging", Icons.Rounded.Lock, label, tint = Ink) {
                when (label) {
                    "Ready" -> StatusPill("Ready", Icons.Rounded.Lock, StatusEncrypted)
                    "Not set up" -> KachdButton("Set Up This Device", enroll, style = KachdButtonStyle.Ghost, compact = true)
                    else -> StatusPill("Unavailable")
                }
            }
        }
    }
}

/** Scannable activity row: author, excerpt, community + mono #channel tag, tabular relative time. */
@Composable private fun ActivityRow(item: HomeActivityItem, divider: Boolean, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            PresenceAvatar(item.authorName, 36.dp, ring = Surface2)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(item.authorName, Modifier.weight(1f), style = KachdType.BodyStrong, maxLines = 1,
                        overflow = TextOverflow.Ellipsis)
                    Text(formatRelative(item.createdAt), style = KachdType.Mono, color = InkMuted, maxLines = 1)
                }
                Text(item.excerpt, style = KachdType.BodySm, color = InkSecondary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(item.communityName, Modifier.weight(1f, fill = false), style = KachdType.Caption, color = InkMuted,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text("#${item.channelName}", style = KachdType.MonoXs, color = InkSecondary, maxLines = 1,
                        overflow = TextOverflow.Ellipsis, modifier = Modifier.clip(ShapeXs).background(Surface3)
                            .padding(horizontal = 5.dp, vertical = 2.dp))
                }
            }
        }
        if (divider) HairlineDivider(start = 64.dp)
    }
}
