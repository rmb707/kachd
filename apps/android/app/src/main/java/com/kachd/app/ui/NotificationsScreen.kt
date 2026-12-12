package com.kachd.app.ui

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import com.kachd.app.Push
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Reply
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.kachd.app.rust.*

private fun kindIcon(kind: String): ImageVector = when {
    "mention" in kind -> Icons.Rounded.AlternateEmail
    "friend" in kind -> Icons.Rounded.PersonAdd
    "invite" in kind -> Icons.Rounded.ConfirmationNumber
    "call" in kind -> Icons.Rounded.Call
    "reply" in kind -> Icons.AutoMirrored.Rounded.Reply
    "dm" in kind || "message" in kind -> Icons.Rounded.ChatBubbleOutline
    "poll" in kind -> Icons.Rounded.BarChart
    else -> Icons.Rounded.Notifications
}

internal suspend fun KachdEngine.alertRoute(item: NotificationItem, me: String?): Route? {
    item.conversationId?.let { id ->
        return call(Command.ListConversations).rows<DmConversationSummary>("conversations")
            .firstOrNull { it.id == id }?.let { Route.Dm(it, it.title(me)) }
    }
    val community = item.communityId ?: return null
    val channel = item.channelId ?: return null
    val row = call(Command.ListChannels(community)).rows<ChannelInfo>("channels").firstOrNull { it.id == channel } ?: return null
    val name = call(Command.ListCommunities).rows<CommunitySummary>("communities")
        .firstOrNull { it.id == community }?.name.orEmpty()
    return Route.Channel(channel, community, row.name, name, row.topic)
}

@Composable fun NotificationsScreen(open: (Route) -> Unit) {
    val engine = LocalEngine.current
    val me = LocalState.current.account?.user?.id
    var filter by remember { mutableStateOf("All") }
    var friends by remember { mutableStateOf(false) }
    val rows = rememberLoad(filter) {
        when (filter) {
            "Unread" -> engine.rest("/api/v1/notifications?unread=true").rows<NotificationItem>("notifications")
            else -> engine.call(Command.ListNotifications("mentions".takeIf { filter == "Mentions" })).rows<NotificationItem>("notifications")
        }
    }
    LazyListPage {
        item("header") {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                val current = LocalState.current
                if (current.account?.capabilities?.nativePush == false && Push.allowsTest(current.origin, false)) {
                    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
                        if (it) engine.testLocalAlert()
                    }
                    KachdButton("Schedule local test alert", {
                        if (Build.VERSION.SDK_INT >= 33 && !Push.permitted()) permission.launch(Manifest.permission.POST_NOTIFICATIONS)
                        else engine.testLocalAlert()
                    }, style = KachdButtonStyle.Secondary)
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    KachdSegmentedControl(listOf("All", "Mentions", "Unread"), filter, { filter = it }, Modifier.weight(1f))
                    IconAction("Mark all read", Icons.Rounded.DoneAll) {
                        engine.action { engine.mutate(Command.MarkAllNotificationsRead) }
                    }
                }
            }
            HairlineDivider()
        }
        loadedItems(rows, key = { it.id }, empty = { EmptyStatePanel(Icons.Rounded.DoneAll, "You’re caught up") }) { item ->
            ListRow(
                title = item.title, subtitle = item.body, emphasized = !item.read, titleColor = if (item.read) InkSecondary else Ink,
                dividerInset = 64.dp,
                onClick = {
                    engine.action {
                        if (!item.read) engine.mutate(Command.MarkNotificationRead(item.id))
                        val route = engine.alertRoute(item, me)
                        if (route != null) open(route) else if (item.kind == "friend_request") friends = true
                    }
                },
                leading = { IconTile(kindIcon(item.kind), if (item.read) InkMuted else InkSecondary) },
                trailing = {
                    Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(formatRelative(item.createdAt), style = KachdType.Mono, color = InkMuted)
                        if (!item.read) Box(Modifier.size(7.dp).background(Primary, CircleShape).semantics { contentDescription = "Unread" })
                    }
                },
            )
        }
    }
    if (friends) FriendsSheet("Requests") { friends = false }
}
