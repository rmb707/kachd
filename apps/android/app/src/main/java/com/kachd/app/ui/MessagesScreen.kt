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
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.kachd.app.rust.*

fun DmConversationSummary.title(me: String?) = (name ?: participants.filter { it.userId != me }.joinToString(", ") { it.displayName }).ifBlank { "Conversation" }
val DmConversationSummary.isPrivate get() = encryptionMode == "openmls-v1" && !mlsGroupId.isNullOrBlank()

@Composable fun MessagesScreen(open: (Route) -> Unit) {
    val engine = LocalEngine.current
    val account = LocalState.current.account
    val me = account?.user?.id
    var search by remember { mutableStateOf("") }
    var sheet by remember { mutableStateOf("") }
    val conversations = rememberLoad { engine.call(Command.ListConversations).rows<DmConversationSummary>("conversations") }
    val filtered = LoadState(conversations.value?.filter { it.title(me).contains(search, true) }, conversations.error, conversations.retry)
    LazyListPage {
        item("header") {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SearchField("Search conversations", search, { search = it })
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    KachdPrimaryButton("New DM", { sheet = "Compose" }, Modifier.weight(1f), icon = Icons.Rounded.Edit, compact = true)
                    val friends: @Composable (Long) -> Unit = { count ->
                        Box(Modifier.weight(1f)) {
                            KachdSecondaryButton("Friends", { sheet = "Friends" }, Modifier.fillMaxWidth(), icon = Icons.Rounded.Group, compact = true)
                            UnreadBadge(count, Modifier.align(Alignment.TopEnd).offset(x = 4.dp, y = (-4).dp))
                        }
                    }
                    Loaded(fetch = {
                        engine.call(Command.ListFriends).rows<FriendRequestItem>("requests").count { it.direction == "incoming" && it.status == "pending" }
                    }, skeleton = { friends(0) }) { count -> friends(count.toLong()) }
                }
                if (account?.capabilities?.mlsDms == true) {
                    Loaded(fetch = { engine.call(Command.MlsStatus).decode<MlsStatusSummary>() }, skeleton = {}) { status ->
                        if (!status.enrolled) EnrollmentCard(compact = true) { sheet = "Enroll" }
                    }
                }
            }
            HairlineDivider()
        }
        loadedItems(filtered, key = { it.id }, empty = {
            if (search.isBlank()) EmptyStatePanel(Icons.Rounded.ChatBubbleOutline, "No conversations yet", "New DM") { sheet = "Compose" }
            else EmptyStatePanel(Icons.Rounded.Search, "No matches")
        }) { row ->
            val title = row.title(me)
            val online = row.participants.firstOrNull { it.userId != me && row.kind != "group" }?.let { it.status == "online" }
            ListRow(
                title = title, subtitle = row.lastMessagePreview ?: "No messages yet", emphasized = row.unreadCount > 0,
                onClick = { open(Route.Dm(row, title)) }, dividerInset = 68.dp,
                leading = { PresenceAvatar(title, 40.dp, online) },
                titleAccessory = {
                    if (row.isPrivate) Icon(Icons.Rounded.Lock, "Private conversation", Modifier.size(12.dp), tint = StatusEncrypted)
                },
                trailing = {
                    Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        row.lastMessageAt?.let { Text(formatRelative(it), style = KachdType.Mono, color = if (row.unreadCount > 0) Ink else InkMuted) }
                        UnreadBadge(row.unreadCount)
                    }
                },
            )
        }
    }
    when (sheet) {
        "Compose" -> ComposeDmSheet({ sheet = "" }) { row -> open(Route.Dm(row, row.title(me))) }
        "Friends" -> FriendsSheet { sheet = "" }
        "Enroll" -> MlsEnrollmentSheet { sheet = "" }
    }
}

/** One-tap OpenMLS enrollment monolith used in Messages and locked DM threads. */
@Composable fun EnrollmentCard(compact: Boolean = false, enroll: () -> Unit) {
    MonolithCard(contentPadding = PaddingValues(16.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
            IconTile(Icons.Rounded.Lock, StatusEncrypted, StatusEncryptedTint)
            Text("Set up private messaging", Modifier.weight(1f), style = KachdType.SectionTitle)
        }
        KachdPrimaryButton("Set Up This Device", enroll, Modifier.fillMaxWidth(), compact = compact)
    }
}

@Composable fun ComposeDmSheet(close: () -> Unit, open: (DmConversationSummary) -> Unit) {
    val engine = LocalEngine.current
    var kind by remember { mutableStateOf("Direct Message") }
    var name by remember { mutableStateOf("") }
    var selected by remember(kind) { mutableStateOf(emptySet<String>()) }
    val group = kind == "Group DM"
    Sheet("New DM", close) {
        KachdSegmentedControl(listOf("Direct Message", "Group DM"), kind, { kind = it })
        if (group) Field("Group name", name, { name = it }, placeholder = "Optional")
        Loaded(fetch = { engine.call(Command.ListFriends).rows<FriendUser>("friends") }) { rows ->
            if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.PersonAdd, "No friends yet")
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                rows.forEach { friend ->
                    SelectRow(friend.displayName, friend.userId in selected, group, {
                        selected = when {
                            !group -> setOf(friend.userId)
                            friend.userId in selected -> selected - friend.userId
                            else -> selected + friend.userId
                        }
                    }) { PresenceAvatar(friend.displayName, 28.dp, friend.status == "online", ring = Surface2) }
                }
            }
        }
        Action("Start Conversation", selected.isNotEmpty(), modifier = Modifier.fillMaxWidth(), haptic = HapticFeedbackType.Confirm) {
            val command = if (group) Command.CreateGroupDm(CreateGroupDmRequest(name.trim().ifEmpty { null }, selected.toList()))
                else Command.CreateDm(CreateDmRequest(selected.first()))
            val row = engine.call(command).decode<DmConversationSummary>()
            engine.refresh()
            close()
            open(row)
        }
    }
}

private sealed interface PeopleConfirm {
    data class Remove(val user: FriendUser) : PeopleConfirm
    data class Block(val user: FriendUser) : PeopleConfirm
}

@Composable fun FriendsSheet(initialTab: String = "Friends", close: () -> Unit) {
    val engine = LocalEngine.current
    var tab by remember { mutableStateOf(if (initialTab == "Blocks") "Blocked" else initialTab) }
    var username by remember { mutableStateOf("") }
    var person by remember { mutableStateOf<FriendUser?>(null) }
    var confirm by remember { mutableStateOf<PeopleConfirm?>(null) }
    Sheet("Friends", close) {
        KachdSegmentedControl(listOf("Friends", "Requests", "Blocked"), tab, { tab = it })
        if (tab == "Requests") {
            Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(Modifier.weight(1f)) { Field("Add by username", username, { username = it }, mono = true, placeholder = "username") }
                Action("Send Request", username.isNotBlank(), icon = Icons.Rounded.PersonAdd, haptic = HapticFeedbackType.Confirm) {
                    engine.mutate(Command.SendFriendRequest(username.trim())); username = ""
                }
            }
            Loaded(fetch = { engine.call(Command.ListFriends).rows<FriendRequestItem>("requests").filter { it.status == "pending" } }) { rows ->
                if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.PersonAdd, "No pending requests")
                PeopleList(rows, { it.peerDisplayName }, { "@${it.peerUsername} · ${formatRelative(it.createdAt)}" }) { row ->
                    // The peer is whichever side of the request is not me; DELETE /friends/{peer} declines or cancels it.
                    val peer = if (row.direction == "incoming") row.fromUserId else row.toUserId
                    if (row.direction == "incoming") {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Action("Decline", style = KachdButtonStyle.Ghost, compact = true) {
                                engine.rest("/api/v1/friends/$peer", "DELETE"); engine.refresh()
                            }
                            Action("Accept", compact = true, haptic = HapticFeedbackType.Confirm) {
                                engine.mutate(Command.AcceptFriendRequest(row.id))
                            }
                        }
                    } else Action("Cancel", style = KachdButtonStyle.Ghost, compact = true) {
                        engine.rest("/api/v1/friends/$peer", "DELETE"); engine.refresh()
                    }
                }
            }
        } else {
            Loaded(tab, {
                if (tab == "Friends") engine.call(Command.ListFriends).rows<FriendUser>("friends")
                else engine.rest("/api/v1/blocks").rows<FriendUser>("blocks")
            }) { rows ->
                if (rows.isEmpty()) EmptyStatePanel(if (tab == "Friends") Icons.Rounded.Group else Icons.Rounded.Block,
                    if (tab == "Friends") "No friends yet" else "No blocked users")
                if (tab == "Friends") PeopleList(rows, { it.displayName }, { it.customStatus?.takeIf { s -> s.isNotBlank() } ?: "@${it.username}" },
                    { it.status == "online" }, onClick = { person = it }) {
                    IconAction("More for ${it.displayName}", Icons.Rounded.MoreHoriz) { person = it }
                } else PeopleList(rows, { it.displayName }, { "@${it.username}" }) { row ->
                    Action("Unblock", compact = true, style = KachdButtonStyle.Secondary) { engine.mutate(Command.UnblockUser(row.userId)) }
                }
            }
        }
    }
    person?.let { friend ->
        Sheet(friend.displayName, { person = null }, detents = true) {
            SheetActionRow("Remove Friend", Icons.Rounded.PersonRemove, StatusDanger) { confirm = PeopleConfirm.Remove(friend); person = null }
            SheetActionRow("Block", Icons.Rounded.Block, StatusDanger) { confirm = PeopleConfirm.Block(friend); person = null }
        }
    }
    when (val pending = confirm) {
        is PeopleConfirm.Remove -> KachdDialog("Remove ${pending.user.displayName}?", null, onDismiss = { confirm = null },
            confirmLabel = "Remove Friend", danger = true, onConfirm = {
                confirm = null
                engine.action { engine.rest("/api/v1/friends/${pending.user.userId}", "DELETE"); engine.refresh() }
            })
        is PeopleConfirm.Block -> KachdDialog("Block ${pending.user.displayName}?", "They won’t be able to message you.",
            onDismiss = { confirm = null }, confirmLabel = "Block", danger = true, onConfirm = {
                confirm = null
                engine.action { engine.mutate(Command.BlockUser(pending.user.userId)) }
            })
        null -> Unit
    }
}

@Composable private fun <T> PeopleList(
    rows: List<T>, name: (T) -> String, detail: (T) -> String, online: (T) -> Boolean = { false },
    onClick: ((T) -> Unit)? = null, action: @Composable (T) -> Unit,
) {
    Column {
        rows.forEachIndexed { index, row ->
            val click = if (onClick != null) Modifier.clickable { onClick(row) } else Modifier
            Row(Modifier.fillMaxWidth().then(click).heightIn(min = 56.dp).padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                PresenceAvatar(name(row), 36.dp, online(row), ring = Surface2)
                Column(Modifier.weight(1f)) {
                    Text(name(row), style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(detail(row), style = KachdType.Mono, color = InkMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                action(row)
            }
            if (index < rows.lastIndex) Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Hairline))
        }
    }
}
