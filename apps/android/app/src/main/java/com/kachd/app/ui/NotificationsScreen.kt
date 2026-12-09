package com.kachd.app.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.ui.platform.LocalContext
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

@Composable fun NotificationsScreen(open: (Route) -> Unit) {
    val engine = LocalEngine.current
    val me = LocalState.current.account?.user?.id
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("notification-prompt", 0) }
    var show by remember { mutableStateOf(Build.VERSION.SDK_INT >= 33 && !prefs.getBoolean("dismissed", false) &&
        context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) }
    fun dismiss() { prefs.edit().putBoolean("dismissed", true).apply(); show = false }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { dismiss() }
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
                if (show && Build.VERSION.SDK_INT >= 33) MonolithCard(contentPadding = PaddingValues(16.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        IconTile(Icons.Rounded.NotificationsActive)
                        Text("Turn On Notifications", Modifier.weight(1f), style = KachdType.SectionTitle)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        KachdPrimaryButton("Turn On", { permission.launch(Manifest.permission.POST_NOTIFICATIONS) }, Modifier.weight(1f), compact = true)
                        KachdSecondaryButton("Not Now", { dismiss() }, Modifier.weight(1f), compact = true)
                    }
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
                        val id = item.conversationId
                        val community = item.communityId
                        val channel = item.channelId
                        if (id != null) {
                            engine.call(Command.ListConversations).rows<DmConversationSummary>("conversations")
                                .firstOrNull { it.id == id }?.let { open(Route.Dm(it, it.title(me))) }
                        } else if (community != null && channel != null) {
                            val row = engine.call(Command.ListChannels(community)).rows<ChannelInfo>("channels").firstOrNull { it.id == channel }
                            val name = engine.call(Command.ListCommunities).rows<CommunitySummary>("communities")
                                .firstOrNull { it.id == community }?.name.orEmpty()
                            if (row != null) open(Route.Channel(channel, community, row.name, name, row.topic))
                        } else if (item.kind == "friend_request") friends = true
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
