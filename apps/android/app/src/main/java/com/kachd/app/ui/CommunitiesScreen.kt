package com.kachd.app.ui

import android.content.ClipData
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.draw.clip
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kachd.app.rust.*
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import java.util.Locale

const val SheetExplore = "Explore Communities"
const val SheetCreateCommunity = "Create Community"
const val SheetJoinInvite = "Join by Invite"

private fun members(count: Long) = countLabel(count, "member")
private fun String.capitalized() = replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString() }

/** Destructive confirmation (C-3/C-4): KachdDialog(danger = true) that runs [run] through the engine. */
class DangerConfirm(val title: String, val text: String?, val label: String, val run: suspend () -> Unit)

@Composable fun DangerConfirmHost(confirm: DangerConfirm?, clear: () -> Unit) {
    val engine = LocalEngine.current
    val haptics = LocalHapticFeedback.current
    confirm ?: return
    KachdDialog(confirm.title, confirm.text, onDismiss = clear, confirmLabel = confirm.label, danger = true, onConfirm = {
        clear()
        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
        engine.action { confirm.run() }
    })
}

@OptIn(ExperimentalLayoutApi::class)
@Composable fun CommunitiesScreen(open: (Route) -> Unit) {
    val engine = LocalEngine.current
    var query by remember { mutableStateOf("") }
    var sheet by remember { mutableStateOf("") }
    val load = rememberLoad { engine.call(Command.ListCommunities).rows<CommunitySummary>("communities") }
    val matches = LoadState(load.value?.filter { it.name.contains(query, true) }, load.error, load.retry)
    LazyListPage {
        item("header") {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SearchField("Search communities", query, { query = it })
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    KachdPrimaryButton(SheetCreateCommunity, { sheet = SheetCreateCommunity }, Modifier.fillMaxWidth(), icon = Icons.Rounded.Add, compact = true)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        KachdSecondaryButton("Explore", { sheet = SheetExplore }, Modifier.weight(1f), icon = Icons.Rounded.Explore, compact = true)
                        KachdSecondaryButton(SheetJoinInvite, { sheet = SheetJoinInvite }, Modifier.weight(1f), icon = Icons.Rounded.ConfirmationNumber, compact = true)
                    }
                }
            }
            HairlineDivider()
        }
        loadedItems(matches, key = { it.id }, skeleton = { SkeletonList(4) }, empty = {
            if (query.isBlank()) EmptyStatePanel(Icons.Rounded.Groups, "No communities yet", SheetExplore) { sheet = SheetExplore }
            else EmptyStatePanel(Icons.Rounded.Search, "No matches")
        }) { row ->
            ListRow(
                title = row.name, subtitle = row.description?.takeIf { it.isNotBlank() } ?: row.topic ?: members(row.memberCount),
                emphasized = row.unreadCount > 0, onClick = { open(Route.Community(row)) }, dividerInset = 68.dp,
                leading = { PresenceAvatar(row.name, 40.dp, shape = ShapeMd) },
                trailing = {
                    if (row.unreadCount > 0) UnreadBadge(row.unreadCount)
                    else Text(compactCount(row.memberCount), style = KachdType.Mono, color = InkMuted)
                },
            )
        }
    }
    if (sheet.isNotEmpty()) CommunityActionSheet(sheet) { sheet = "" }
}

/** Explore / Create / Join-by-invite sheets shared by Home and Communities. */
@Composable fun CommunityActionSheet(title: String, close: () -> Unit) {
    val engine = LocalEngine.current
    var input by remember { mutableStateOf("") }
    var topic by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var preview by remember(input) { mutableStateOf<InviteInfo?>(null) }
    Sheet(title, close, detents = title == SheetJoinInvite) {
        when (title) {
            SheetExplore -> {
                SearchField("Find communities", input, { input = it })
                Chips(listOf("All", "Gaming", "Music", "Technology", "Art"), topic.ifEmpty { "All" }) {
                    topic = it.takeUnless { it == "All" }.orEmpty()
                }
                Loaded(input to topic, {
                    engine.call(Command.DiscoverCommunities(input.ifBlank { null }, topic.ifBlank { null })).rows<CommunitySummary>("communities")
                }) { rows ->
                    if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Search, "No matches")
                    Column {
                        rows.forEachIndexed { index, row ->
                            Row(Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                PresenceAvatar(row.name, 40.dp, shape = ShapeMd, ring = Surface2)
                                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(row.name, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    row.description?.takeIf { it.isNotBlank() }?.let {
                                        Text(it, style = KachdType.BodySm, color = InkSecondary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                    }
                                    Text(members(row.memberCount), style = KachdType.Mono, color = InkMuted)
                                }
                                if (row.joined) StatusPill("Joined", Icons.Rounded.Check)
                                else Action("Join", compact = true, haptic = HapticFeedbackType.Confirm) { engine.mutate(Command.JoinCommunity(row.id)) }
                            }
                            if (index < rows.lastIndex) HairlineDivider(start = 52.dp)
                        }
                    }
                }
            }
            SheetJoinInvite -> {
                Field("Invite code", input, { input = it }, mono = true, placeholder = "kachd-xxxx",
                    keyboard = KeyboardOptions(autoCorrectEnabled = false, capitalization = KeyboardCapitalization.None))
                Action("Preview Invite", input.isNotBlank(), KachdButtonStyle.Secondary, Modifier.fillMaxWidth()) {
                    val code = input.trim()
                    val info = engine.call(Command.PreviewInvite(code)).decode<InviteInfo>()
                    if (input.trim() == code) preview = info
                }
                preview?.let { info ->
                    MonolithCard(contentPadding = PaddingValues(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            PresenceAvatar(info.communityName, 44.dp, shape = ShapeMd, ring = Surface2)
                            Column(Modifier.weight(1f)) {
                                Text(info.communityName, style = KachdType.Title, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(members(info.memberCount), style = KachdType.Mono, color = InkMuted)
                            }
                        }
                        info.communityDescription?.takeIf { it.isNotBlank() }?.let {
                            Text(it, style = KachdType.BodySm, color = InkSecondary, maxLines = 3, overflow = TextOverflow.Ellipsis)
                        }
                        Action("Join Community", style = KachdButtonStyle.Inverse, modifier = Modifier.fillMaxWidth(),
                            haptic = HapticFeedbackType.Confirm) {
                            engine.mutate(Command.RedeemInvite(info.code)); close()
                        }
                    }
                }
            }
            else -> {
                Field("Community name", input, { input = it }, keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Words))
                Field("Description", description, { description = it },
                    keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
                Field("Topic", topic, { topic = it }, placeholder = "Gaming, Music, Technology…")
                Action(SheetCreateCommunity, input.isNotBlank(), modifier = Modifier.fillMaxWidth(), haptic = HapticFeedbackType.Confirm) {
                    engine.mutate(Command.CreateCommunity(CreateCommunityRequest(input.trim(), description = description.trim().ifEmpty { null },
                        topic = topic.trim().ifEmpty { null }))); close()
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable fun ChannelsScreen(community: CommunitySummary, open: (Route) -> Unit, back: () -> Unit) {
    val engine = LocalEngine.current
    val state = LocalState.current
    val haptics = LocalHapticFeedback.current
    var sheet by remember { mutableStateOf("") }
    var channel by remember { mutableStateOf<ChannelInfo?>(null) }
    var confirm by remember { mutableStateOf<DangerConfirm?>(null) }
    val current = rememberLoad(community.id) {
        engine.call(Command.ListCommunities).rows<CommunitySummary>("communities").filter { it.id == community.id }
    }.value?.firstOrNull() ?: community
    val voiceEnabled = state.account?.capabilities?.let { it.voiceChannels && it.livekitConfigured } == true
    val manageChannels = current.can(Permission.MANAGE_CHANNELS)
    ListPage {
        Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            current.description?.takeIf { it.isNotBlank() }?.let {
                Text(it, style = KachdType.BodySm, color = InkSecondary, maxLines = 3, overflow = TextOverflow.Ellipsis)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                FlowRow(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.account?.capabilities?.communityInvites == true && current.can(Permission.CREATE_INVITES)) {
                        KachdSecondaryButton("Invite People", { sheet = "invite" }, icon = Icons.Rounded.PersonAdd, compact = true)
                    }
                    if (manageChannels) KachdSecondaryButton("Create Channel", { sheet = "create" }, icon = Icons.Rounded.Add, compact = true)
                    KachdSecondaryButton("Members", { sheet = "admin" }, icon = Icons.Rounded.Group, compact = true)
                }
                IconAction("Community options", Icons.Rounded.MoreHoriz) { sheet = "options" }
            }
        }
        Loaded(fetch = { engine.call(Command.ListChannels(community.id)).rows<ChannelInfo>("channels") },
            skeleton = { Column { Eyebrow("Text channels"); SkeletonList(4, avatar = false) } }) { channels ->
            val (voice, text) = channels.sortedBy { it.position }.partition { it.kind in listOf("voice", "stage") }
            if (channels.isEmpty()) EmptyStatePanel(Icons.Rounded.Tag, "No channels yet",
                if (manageChannels) "Create Channel" else null, if (manageChannels) ({ sheet = "create" }) else null)
            if (text.isNotEmpty()) {
                Eyebrow("Text channels")
                text.forEach { row ->
                    ChannelRow(row.name, row.topic, row.unreadCount, leading = {
                        Text("#", Modifier.width(20.dp), style = KachdType.Mono.copy(fontSize = 16.sp), color = InkMuted,
                            textAlign = TextAlign.Center)
                    }, onLongClick = if (manageChannels) ({ channel = row }) else null) {
                        open(Route.Channel(row.id, community.id, row.name, current.name, row.topic))
                    }
                }
            }
            if (voice.isNotEmpty()) {
                Eyebrow("Voice channels")
                voice.forEach { row ->
                    val joined = state.voice?.id == row.id
                    ChannelRow(
                        row.name, if (joined) "Connected" else null, 0,
                        live = joined,
                        leading = {
                            Icon(Icons.AutoMirrored.Rounded.VolumeUp, null, Modifier.size(20.dp),
                                tint = if (joined) StatusOnline else InkMuted)
                        },
                        trailing = {
                            if (voiceEnabled) Text(if (joined) "Leave Voice" else "Join Voice", style = KachdType.Button,
                                color = if (joined) StatusDanger else PrimaryHover)
                        },
                        onLongClick = if (manageChannels) ({ channel = row }) else null,
                        onClick = if (voiceEnabled) ({
                            haptics.performHapticFeedback(if (joined) HapticFeedbackType.LongPress else HapticFeedbackType.Confirm)
                            engine.action { engine.toggleVoiceChannel(row) }
                        }) else null,
                    )
                }
            }
        }
    }
    when (sheet) {
        "invite" -> InviteSheet(current) { sheet = "" }
        "admin" -> AdminSheet(current) { sheet = "" }
        "create" -> ChannelEditorSheet(current, null, close = { sheet = "" }, delete = {})
        "edit" -> CommunityEditorSheet(current) { sheet = "" }
        "options" -> Sheet(current.name, { sheet = "" }, detents = true) {
            if (current.can(Permission.MANAGE_COMMUNITY)) SheetActionRow("Edit Community", Icons.Rounded.Edit) { sheet = "edit" }
            if (!current.isOwner) SheetActionRow("Leave Community", Icons.AutoMirrored.Rounded.Logout, StatusDanger) {
                sheet = ""
                confirm = DangerConfirm("Leave ${current.name}?", null, "Leave Community") {
                    engine.mutate(Command.LeaveCommunity(current.id)); back()
                }
            }
            if (current.isOwner) SheetActionRow("Delete Community", Icons.Rounded.DeleteForever, StatusDanger) {
                sheet = ""
                confirm = DangerConfirm("Delete ${current.name}?", "All channels, messages and roles are permanently removed.",
                    "Delete Community") {
                    engine.rest("/api/v1/communities/${current.id}", "DELETE"); engine.refresh(); back()
                }
            }
        }
    }
    channel?.let { row ->
        ChannelEditorSheet(current, row, close = { channel = null }) {
            channel = null
            confirm = DangerConfirm("Delete #${row.name}?", "Its messages are permanently removed.", "Delete Channel") {
                engine.rest("/api/v1/channels/${row.id}", "DELETE"); engine.refresh()
            }
        }
    }
    DangerConfirmHost(confirm) { confirm = null }
}

private val InviteUses = listOf("No limit" to null, "1 use" to 1, "5 uses" to 5, "10 uses" to 10, "25 uses" to 25, "100 uses" to 100)
private val InviteExpiry = listOf("Never" to null, "1 hour" to 1L, "24 hours" to 24L, "7 days" to 168L)

/** Invite People: max uses + expiry hours, then a selectable, copyable code. */
@Composable private fun InviteSheet(community: CommunitySummary, close: () -> Unit) {
    val engine = LocalEngine.current
    val clipboard = LocalClipboard.current
    val haptics = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    var uses by remember { mutableStateOf(InviteUses.first().first) }
    var expiry by remember { mutableStateOf(InviteExpiry[2].first) }
    var invite by remember { mutableStateOf<InviteInfo?>(null) }
    var copied by remember { mutableStateOf(false) }
    Sheet("Invite People", close, detents = true) {
        val info = invite
        if (info == null) {
            Eyebrow("Max uses", inset = 0.dp)
            Chips(InviteUses.map { it.first }, uses) { uses = it }
            Eyebrow("Expires after", inset = 0.dp)
            Chips(InviteExpiry.map { it.first }, expiry) { expiry = it }
            Action("Create Invite", modifier = Modifier.fillMaxWidth(), haptic = HapticFeedbackType.Confirm) {
                val request = CreateInviteRequest(
                    maxUses = InviteUses.first { it.first == uses }.second,
                    expiresInSeconds = InviteExpiry.first { it.first == expiry }.second?.let { it * 3600 },
                )
                invite = engine.call(Command.CreateInvite(community.id, request)).decode<InviteInfo>()
            }
        } else {
            SunkenWell {
                Text("INVITE CODE", style = KachdType.Eyebrow, color = InkMuted)
                SelectionContainer {
                    Text(info.code, style = KachdType.Mono.copy(fontSize = 18.sp, lineHeight = 24.sp, fontWeight = FontWeight.Medium),
                        color = Ink)
                }
            }
            Text(listOfNotNull(info.maxUses?.let { "${info.uses}/$it uses" }, info.expiresAt?.let { "Expires ${formatDayHeader(it)}" })
                .ifEmpty { listOf("No usage limit") }.joinToString(" · "), style = KachdType.Mono, color = InkMuted)
            KachdPrimaryButton(if (copied) "Copied" else "Copy Invite Code", {
                scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("Invite code", info.code))) }
                haptics.performHapticFeedback(HapticFeedbackType.Confirm)
                copied = true
            }, Modifier.fillMaxWidth(), icon = if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy)
        }
    }
}

@Composable private fun CommunityEditorSheet(community: CommunitySummary, close: () -> Unit) {
    val engine = LocalEngine.current
    var name by remember { mutableStateOf(community.name) }
    var description by remember { mutableStateOf(community.description.orEmpty()) }
    var topic by remember { mutableStateOf(community.topic.orEmpty()) }
    Sheet("Edit Community", close) {
        Field("Community name", name, { name = it }, keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Words))
        Field("Description", description, { description = it }, singleLine = false,
            keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
        Field("Topic", topic, { topic = it })
        Action("Save Changes", name.isNotBlank(), modifier = Modifier.fillMaxWidth(), haptic = HapticFeedbackType.Confirm) {
            engine.rest("/api/v1/communities/${community.id}", "PATCH", wire.encodeToString(
                UpdateCommunityRequest(name = name.trim(), description = description.trim(), topic = topic.trim())))
            engine.refresh(); close()
        }
    }
}

/** Create Channel (row == null) or edit an existing channel with a guarded Delete Channel. */
@Composable private fun ChannelEditorSheet(community: CommunitySummary, row: ChannelInfo?, close: () -> Unit, delete: () -> Unit) {
    val engine = LocalEngine.current
    var name by remember(row?.id) { mutableStateOf(row?.name.orEmpty()) }
    var topic by remember(row?.id) { mutableStateOf(row?.topic.orEmpty()) }
    var category by remember(row?.id) { mutableStateOf(row?.categoryName.orEmpty()) }
    var kind by remember { mutableStateOf("Text") }
    Sheet(if (row == null) "Create Channel" else "Edit #${row.name}", close) {
        if (row == null) KachdSegmentedControl(listOf("Text", "Announcement", "Voice"), kind, { kind = it })
        Field("Channel name", name, { name = it }, placeholder = "general",
            keyboard = KeyboardOptions(autoCorrectEnabled = false, capitalization = KeyboardCapitalization.None))
        Field("Topic", topic, { topic = it }, placeholder = "Optional",
            keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
        Field("Category", category, { category = it }, placeholder = "Optional")
        if (row == null) Action("Create Channel", name.isNotBlank(), modifier = Modifier.fillMaxWidth(), haptic = HapticFeedbackType.Confirm) {
            engine.mutate(Command.CreateChannel(community.id,
                CreateChannelRequest(name.trim(), kind.lowercase(), category.trim().ifEmpty { null }, topic.trim().ifEmpty { null })))
            close()
        } else {
            Action("Save Changes", name.isNotBlank(), modifier = Modifier.fillMaxWidth(), haptic = HapticFeedbackType.Confirm) {
                engine.rest("/api/v1/channels/${row.id}", "PATCH", wire.encodeToString(
                    UpdateChannelRequest(name = name.trim(), topic = topic.trim(), categoryName = category.trim())))
                engine.refresh(); close()
            }
            KachdButton("Delete Channel", delete, Modifier.fillMaxWidth(), KachdButtonStyle.Danger, icon = Icons.Rounded.Delete)
        }
    }
}

/** Compact 6dp-radius channel row (mono # prefix, unread weight + indigo pip). Long-press manages the channel. */
@OptIn(ExperimentalFoundationApi::class)
@Composable private fun ChannelRow(
    name: String, detail: String?, unread: Long, live: Boolean = false,
    leading: @Composable () -> Unit, trailing: (@Composable () -> Unit)? = null,
    onLongClick: (() -> Unit)? = null, onClick: (() -> Unit)?,
) {
    // combinedClickable performs the LongPress haptic itself.
    val click = when {
        onClick != null && onLongClick != null -> Modifier.combinedClickable(onLongClickLabel = "Manage channel",
            onLongClick = onLongClick, onClick = onClick)
        onClick != null -> Modifier.clickable(onClick = onClick)
        onLongClick != null -> Modifier.combinedClickable(onLongClickLabel = "Manage channel", onLongClick = onLongClick, onClick = {})
        else -> Modifier
    }
    Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp).clip(ShapeSm).then(click).heightIn(min = 48.dp)
        .padding(horizontal = 8.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        leading()
        Column(Modifier.weight(1f)) {
            Text(name, style = if (unread > 0) KachdType.BodyStrong.copy(fontWeight = FontWeight.SemiBold) else KachdType.Body,
                color = if (unread > 0 || live) Ink else InkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (!detail.isNullOrBlank()) Text(detail, style = KachdType.Caption, color = if (live) StatusOnline else InkMuted,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        UnreadBadge(unread)
        trailing?.invoke()
    }
}

// ---------------------------------------------------------------------------------------------
// Community admin: Members · Bans · Roles · Audit Log · Mod Tools
// ---------------------------------------------------------------------------------------------

private val Timeouts = listOf("5m" to 300L, "10m" to 600L, "1h" to 3600L, "24h" to 86400L)

@Composable private fun AdminSheet(community: CommunitySummary, close: () -> Unit) {
    val moderator = community.can(Permission.KICK_MEMBERS) || community.can(Permission.BAN_MEMBERS) ||
        community.can(Permission.DELETE_MESSAGES) || community.can(Permission.MANAGE_COMMUNITY)
    val tabs = buildList {
        add("Members")
        if (community.can(Permission.BAN_MEMBERS)) add("Bans")
        if (community.can(Permission.MANAGE_ROLES)) add("Roles")
        if (community.isAdmin || community.can(Permission.VIEW_ANALYTICS)) add("Audit Log")
        if (moderator) add("Mod Tools")
    }
    var tab by remember { mutableStateOf("Members") }
    var member by remember { mutableStateOf<CommunityMember?>(null) }
    var role by remember { mutableStateOf<CommunityRole?>(null) }
    var creatingRole by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf<DangerConfirm?>(null) }
    val detail = member != null || role != null || creatingRole
    Sheet(member?.displayName ?: role?.name ?: if (creatingRole) "Create Role" else "Members & Moderation", close) {
        // C-17: inside the sheet's window, system back returns from a detail page to its list instead of dismissing.
        BackHandler(enabled = detail) { member = null; role = null; creatingRole = false }
        when {
            member != null -> MemberDetail(community, member!!, { member = null }) { confirm = it }
            role != null || creatingRole -> RoleEditor(community, role, { role = null; creatingRole = false }) { confirm = it }
            else -> {
                if (tabs.size > 1) Chips(tabs, tab) { tab = it }
                when (tab) {
                    "Bans" -> BansTab(community)
                    "Roles" -> RolesTab(community, { role = it }) { creatingRole = true }
                    "Audit Log" -> AuditTab(community)
                    "Mod Tools" -> ModToolsTab(community) { confirm = it }
                    else -> MembersTab(community) { member = it }
                }
            }
        }
    }
    DangerConfirmHost(confirm) { confirm = null }
}

@Composable private fun MembersTab(community: CommunitySummary, select: (CommunityMember) -> Unit) {
    val engine = LocalEngine.current
    val me = LocalState.current.account?.user?.id
    val manage = community.can(Permission.KICK_MEMBERS) || community.can(Permission.BAN_MEMBERS) || community.can(Permission.MANAGE_ROLES)
    var query by remember { mutableStateOf("") }
    SearchField("Search members", query, { query = it })
    Loaded(fetch = { engine.call(Command.ListMembers(community.id)).rows<CommunityMember>("members") }) { rows ->
        val shown = rows.filter { it.displayName.contains(query, true) || it.username.contains(query, true) }
        if (shown.isEmpty()) EmptyStatePanel(Icons.Rounded.Group, "No members found")
        Column {
            shown.forEachIndexed { index, row ->
                val manageable = manage && row.userId != me && row.role != "owner"
                val click = if (manageable) Modifier.clickable { select(row) } else Modifier
                Row(Modifier.fillMaxWidth().clip(ShapeMd).then(click).heightIn(min = 56.dp).padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    PresenceAvatar(row.displayName, 36.dp, row.status == "online", ring = Surface2)
                    Column(Modifier.weight(1f)) {
                        Text(row.displayName, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("@${row.username}", style = KachdType.Mono, color = InkMuted, maxLines = 1)
                    }
                    if (row.timedOutUntil?.let(::messageDate)?.isAfter(java.time.Instant.now()) == true) StatusPill("Timed out", Icons.Rounded.Timer)
                    StatusPill(row.role.capitalized())
                    if (manageable) Icon(Icons.Rounded.ChevronRight, null, Modifier.size(18.dp), tint = InkMuted)
                }
                if (index < shown.lastIndex) HairlineDivider(start = 48.dp)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable private fun MemberDetail(
    community: CommunitySummary, member: CommunityMember, done: () -> Unit, confirm: (DangerConfirm) -> Unit,
) {
    val engine = LocalEngine.current
    var reason by remember(member.id) { mutableStateOf("") }
    var roles by remember(member.id) { mutableStateOf(member.roleIds.toSet()) }
    KachdButton("All Members", done, style = KachdButtonStyle.Ghost, compact = true, icon = Icons.Rounded.ChevronLeft)
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        PresenceAvatar(member.displayName, 44.dp, member.status == "online", ring = Surface2)
        Column {
            Text("@${member.username}", style = KachdType.Mono, color = InkSecondary)
            Text(member.role.capitalized(), style = KachdType.Caption, color = InkMuted)
        }
    }
    if (community.can(Permission.MANAGE_ROLES)) {
        Eyebrow("Roles", inset = 0.dp)
        Loaded(fetch = { engine.call(Command.ListRoles(community.id)).rows<CommunityRole>("roles") }) { rows ->
            val assignable = rows.filter { !it.isDefault }.sortedByDescending { it.position }
            if (assignable.isEmpty()) EmptyStatePanel(Icons.Rounded.Shield, "No custom roles")
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                assignable.forEach { role ->
                    SelectRow(role.name, role.id in roles, multiple = true, onClick = {
                        roles = if (role.id in roles) roles - role.id else roles + role.id
                    })
                }
            }
            // Multi-role preservation: the full selected set is sent, never a single replacement role.
            Action("Save Roles", roles != member.roleIds.toSet(), KachdButtonStyle.Secondary, Modifier.fillMaxWidth(),
                haptic = HapticFeedbackType.Confirm) {
                engine.rest("/api/v1/communities/${community.id}/members/${member.id}/role", "PATCH",
                    wire.encodeToString(UpdateMemberRoleRequest(roleIds = roles.toList())))
                engine.refresh(); done()
            }
        }
    }
    Field("Moderation reason", reason, { reason = it }, placeholder = "Optional",
        keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
    if (community.can(Permission.KICK_MEMBERS)) {
        Eyebrow("Time out", inset = 0.dp)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Timeouts.forEach { (label, seconds) ->
                Action(label, style = KachdButtonStyle.Secondary, compact = true, haptic = HapticFeedbackType.Confirm) {
                    engine.mutate(Command.TimeoutMember(community.id, member.id,
                        ModerationActionRequest(reason.ifBlank { null }, durationSeconds = seconds)))
                    done()
                }
            }
            if (member.timedOutUntil != null) Action("Clear", style = KachdButtonStyle.Ghost, compact = true) {
                engine.mutate(Command.TimeoutMember(community.id, member.id, ModerationActionRequest(durationSeconds = 0)))
                done()
            }
        }
    }
    Eyebrow("Moderation", inset = 0.dp)
    if (community.can(Permission.KICK_MEMBERS)) KachdButton("Remove from Community", {
        confirm(DangerConfirm("Remove ${member.displayName}?", "They can rejoin with a new invite.", "Remove from Community") {
            engine.mutate(Command.KickMember(community.id, member.id, ModerationActionRequest(reason.ifBlank { null }))); done()
        })
    }, Modifier.fillMaxWidth(), KachdButtonStyle.Danger, icon = Icons.Rounded.PersonRemove)
    if (community.can(Permission.BAN_MEMBERS)) KachdButton("Ban", {
        confirm(DangerConfirm("Ban ${member.displayName}?", "They’re removed and can’t rejoin until unbanned.", "Ban") {
            engine.mutate(Command.BanMember(community.id, member.id, ModerationActionRequest(reason.ifBlank { null }))); done()
        })
    }, Modifier.fillMaxWidth(), KachdButtonStyle.Danger, icon = Icons.Rounded.Block)
}

@Composable private fun BansTab(community: CommunitySummary) {
    val engine = LocalEngine.current
    Loaded(fetch = { engine.rest("/api/v1/communities/${community.id}/bans").rows<BannedMemberRecord>("bans") }) { rows ->
        if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Block, "No bans")
        Column {
            rows.forEachIndexed { index, ban ->
                Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    PresenceAvatar(ban.displayName, 36.dp, ring = Surface2)
                    Column(Modifier.weight(1f)) {
                        Text(ban.displayName, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(listOfNotNull("@${ban.username}", formatRelative(ban.bannedAt), ban.reason?.takeIf { it.isNotBlank() })
                            .joinToString(" · "), style = KachdType.Mono, color = InkMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Action("Unban", style = KachdButtonStyle.Secondary, compact = true) {
                        engine.rest("/api/v1/communities/${community.id}/members/${ban.userId}/unban", "POST"); engine.refresh()
                    }
                }
                if (index < rows.lastIndex) HairlineDivider(start = 48.dp)
            }
        }
    }
}

@Composable private fun RolesTab(community: CommunitySummary, edit: (CommunityRole) -> Unit, create: () -> Unit) {
    val engine = LocalEngine.current
    KachdSecondaryButton("Create Role", create, Modifier.fillMaxWidth(), icon = Icons.Rounded.Add, compact = true)
    Loaded(fetch = { engine.call(Command.ListRoles(community.id)).rows<CommunityRole>("roles") }) { rows ->
        Column {
            val sorted = rows.sortedByDescending { it.position }
            sorted.forEachIndexed { index, role ->
                val granted = Permission.editable.count { (bit, _) -> role.permissions and bit != 0uL }
                Row(Modifier.fillMaxWidth().clip(ShapeMd).clickable { edit(role) }.heightIn(min = 52.dp).padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    IconTile(Icons.Rounded.Shield)
                    Column(Modifier.weight(1f)) {
                        Text(role.name, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(countLabel(granted.toLong(), "permission"), style = KachdType.Mono, color = InkMuted)
                    }
                    if (role.isDefault) StatusPill("Default")
                    Icon(Icons.Rounded.ChevronRight, null, Modifier.size(18.dp), tint = InkMuted)
                }
                if (index < sorted.lastIndex) HairlineDivider(start = 48.dp)
            }
        }
    }
}

@Composable private fun RoleEditor(community: CommunitySummary, role: CommunityRole?, done: () -> Unit, confirm: (DangerConfirm) -> Unit) {
    val engine = LocalEngine.current
    var name by remember(role?.id) { mutableStateOf(role?.name.orEmpty()) }
    var permissions by remember(role?.id) { mutableStateOf(role?.permissions ?: (Permission.UPLOAD_FILES or Permission.DOWNLOAD_FILES)) }
    KachdButton("All Roles", done, style = KachdButtonStyle.Ghost, compact = true, icon = Icons.Rounded.ChevronLeft)
    Field("Role name", name, { name = it }, enabled = role?.isDefault != true,
        keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Words))
    Eyebrow("Permissions", inset = 0.dp)
    MonolithCard(contentPadding = PaddingValues(0.dp), spacing = 0.dp, color = Surface1) {
        Permission.editable.forEachIndexed { index, (bit, label) ->
            ToggleRow(label, permissions and bit != 0uL) { on -> permissions = if (on) permissions or bit else permissions and bit.inv() }
            if (index < Permission.editable.lastIndex) GroupDivider()
        }
    }
    Action(if (role == null) "Create Role" else "Save Role", name.isNotBlank(), modifier = Modifier.fillMaxWidth(),
        haptic = HapticFeedbackType.Confirm) {
        if (role == null) engine.rest("/api/v1/communities/${community.id}/roles", "POST",
            wire.encodeToString(CreateRoleRequest(name.trim(), permissions)))
        else engine.rest("/api/v1/communities/${community.id}/roles/${role.id}", "PATCH",
            wire.encodeToString(UpdateRoleRequest(name.trim().takeIf { !role.isDefault }, permissions)))
        engine.refresh(); done()
    }
    if (role != null && !role.isDefault) KachdButton("Delete Role", {
        confirm(DangerConfirm("Delete ${role.name}?", "Members lose the permissions this role grants.", "Delete Role") {
            engine.rest("/api/v1/communities/${community.id}/roles/${role.id}", "DELETE"); engine.refresh(); done()
        })
    }, Modifier.fillMaxWidth(), KachdButtonStyle.Danger, icon = Icons.Rounded.Delete)
}

private fun humanAction(action: String) = action.replace('.', ' ').replace('_', ' ').capitalized()

@Composable private fun AuditTab(community: CommunitySummary) {
    val engine = LocalEngine.current
    Loaded(fetch = { engine.rest("/api/v1/communities/${community.id}/audit-log?limit=100").rows<AuditLogEntry>("items") }) { rows ->
        if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.History, "No audit entries")
        Column {
            rows.forEachIndexed { index, entry ->
                Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    IconTile(Icons.Rounded.History)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(humanAction(entry.action), style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("@${entry.actorUsername} · ${formatRelative(entry.createdAt)}", style = KachdType.Mono, color = InkMuted)
                        entry.reason?.takeIf { it.isNotBlank() }?.let {
                            Text(it, style = KachdType.Caption, color = InkSecondary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
                if (index < rows.lastIndex) HairlineDivider(start = 48.dp)
            }
        }
    }
}

@Composable private fun ModToolsTab(community: CommunitySummary, confirm: (DangerConfirm) -> Unit) {
    val capabilities = LocalState.current.account?.capabilities
    val tools = buildList {
        add("Reports")
        if (capabilities?.automod != false && community.can(Permission.MANAGE_COMMUNITY)) add("AutoMod")
        if (capabilities?.webhooks != false && community.can(Permission.MANAGE_COMMUNITY)) add("Webhooks")
        if (capabilities?.customEmojis != false && community.can(Permission.MANAGE_COMMUNITY)) add("Emojis")
    }
    var tool by remember { mutableStateOf("Reports") }
    if (tools.size > 1) KachdSegmentedControl(tools, tool, { tool = it })
    when (tool) {
        "AutoMod" -> AutomodTool(community, confirm)
        "Webhooks" -> WebhooksTool(community, confirm)
        "Emojis" -> EmojisTool(community, confirm)
        else -> ReportsTool(community)
    }
}

@Composable private fun ReportsTool(community: CommunitySummary) {
    val engine = LocalEngine.current
    Loaded(fetch = { engine.rest("/api/v1/communities/${community.id}/reports?status=open").rows<ContentReport>("reports") }) { rows ->
        if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Flag, "No open reports")
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            rows.forEach { report ->
                MonolithCard(contentPadding = PaddingValues(12.dp), spacing = 6.dp, color = Surface1) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        StatusPill(report.targetType.capitalized(), Icons.Rounded.Flag)
                        Text(formatRelative(report.createdAt), style = KachdType.Mono, color = InkMuted)
                    }
                    Text(report.reason, style = KachdType.BodyStrong)
                    report.details?.takeIf { it.isNotBlank() }?.let { Text(it, style = KachdType.BodySm, color = InkSecondary) }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("Resolve" to "resolved", "Dismiss" to "dismissed").forEach { (label, status) ->
                            Action(label, style = if (status == "resolved") KachdButtonStyle.Secondary else KachdButtonStyle.Ghost,
                                compact = true, haptic = HapticFeedbackType.Confirm) {
                                engine.rest("/api/v1/communities/${community.id}/reports/${report.id}", "PATCH",
                                    wire.encodeToString(UpdateReportRequest(status)))
                                engine.refresh()
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun AutomodTool(community: CommunitySummary, confirm: (DangerConfirm) -> Unit) {
    val engine = LocalEngine.current
    val path = "/api/v1/communities/${community.id}/automod"
    var name by remember { mutableStateOf("") }
    var pattern by remember { mutableStateOf("") }
    var action by remember { mutableStateOf("Block") }
    Loaded(fetch = { engine.rest(path).rows<AutoModRule>("rules") }) { rows ->
        if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Gavel, "No AutoMod rules")
        MonolithCard(contentPadding = PaddingValues(0.dp), spacing = 0.dp, color = Surface1) {
            rows.forEachIndexed { index, rule ->
                Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(rule.name, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("${rule.action.capitalized()} · ${rule.pattern}", style = KachdType.Mono, color = InkMuted, maxLines = 1,
                            overflow = TextOverflow.Ellipsis)
                    }
                    KachdSwitch(rule.enabled) { on ->
                        engine.action { engine.rest("$path/${rule.id}", "PATCH", wire.encodeToString(AutomodRequest(enabled = on))); engine.refresh() }
                    }
                    IconAction("Delete ${rule.name}", Icons.Rounded.Delete, tint = InkMuted) {
                        confirm(DangerConfirm("Delete ${rule.name}?", null, "Delete Rule") {
                            engine.rest("$path/${rule.id}", "DELETE"); engine.refresh()
                        })
                    }
                }
                if (index < rows.lastIndex) GroupDivider()
            }
        }
    }
    Eyebrow("New rule", inset = 0.dp)
    Field("Rule name", name, { name = it })
    Field("Keywords", pattern, { pattern = it }, mono = true, placeholder = "spam, scam, free nitro")
    KachdSegmentedControl(listOf("Block", "Flag", "Timeout"), action, { action = it })
    Action("Create Rule", name.isNotBlank() && pattern.isNotBlank(), modifier = Modifier.fillMaxWidth(),
        haptic = HapticFeedbackType.Confirm) {
        engine.rest(path, "POST", wire.encodeToString(AutomodRequest(name.trim(), pattern.trim(), action.lowercase(), true)))
        name = ""; pattern = ""; engine.refresh()
    }
}

@Composable private fun WebhooksTool(community: CommunitySummary, confirm: (DangerConfirm) -> Unit) {
    val engine = LocalEngine.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    val path = "/api/v1/communities/${community.id}/webhooks"
    var name by remember { mutableStateOf("") }
    var channelName by remember { mutableStateOf("") }
    var created by remember { mutableStateOf<WebhookInfo?>(null) }
    Loaded(fetch = {
        engine.rest(path).rows<WebhookInfo>("webhooks") to engine.call(Command.ListChannels(community.id)).rows<ChannelInfo>("channels")
    }) { (rows, channels) ->
        val names = channels.associate { it.id to it.name }
        if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Webhook, "No webhooks")
        MonolithCard(contentPadding = PaddingValues(0.dp), spacing = 0.dp, color = Surface1) {
            rows.forEachIndexed { index, hook ->
                GroupRow(hook.name, Icons.Rounded.Webhook, "#${names[hook.channelId] ?: "channel"} · ${hook.tokenPreview}…", mono = true) {
                    IconAction("Delete ${hook.name}", Icons.Rounded.Delete, tint = InkMuted) {
                        confirm(DangerConfirm("Delete ${hook.name}?", "Integrations using this URL stop posting.", "Delete Webhook") {
                            engine.rest("$path/${hook.id}", "DELETE"); engine.refresh()
                        })
                    }
                }
                if (index < rows.lastIndex) GroupDivider()
            }
        }
        created?.let { hook ->
            SunkenWell {
                Text("WEBHOOK URL", style = KachdType.Eyebrow, color = InkMuted)
                SelectionContainer { Text(hook.url.orEmpty(), style = KachdType.Mono, color = Ink) }
            }
            KachdSecondaryButton("Copy URL", {
                scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("Webhook URL", hook.url.orEmpty()))) }
            }, Modifier.fillMaxWidth(), icon = Icons.Rounded.ContentCopy, compact = true)
        }
        Eyebrow("New webhook", inset = 0.dp)
        Field("Webhook name", name, { name = it })
        val text = channels.filter { it.kind !in listOf("voice", "stage") }
        Chips(text.map { it.name }, channelName) { channelName = it }
        Action("Create Webhook", name.isNotBlank() && channelName.isNotBlank(), modifier = Modifier.fillMaxWidth(),
            haptic = HapticFeedbackType.Confirm) {
            val channelId = text.first { it.name == channelName }.id
            created = engine.rest(path, "POST", wire.encodeToString(CreateWebhookRequest(name.trim(), channelId))).decode<WebhookInfo>()
            name = ""; engine.refresh()
        }
    }
}

@Composable private fun EmojisTool(community: CommunitySummary, confirm: (DangerConfirm) -> Unit) {
    val engine = LocalEngine.current
    val path = "/api/v1/communities/${community.id}/emojis"
    var name by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("") }
    Loaded(fetch = { engine.rest(path).rows<CustomEmoji>("emojis") }) { rows ->
        if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.EmojiEmotions, "No custom emojis")
        MonolithCard(contentPadding = PaddingValues(0.dp), spacing = 0.dp, color = Surface1) {
            rows.forEachIndexed { index, emoji ->
                GroupRow(":${emoji.name}:", Icons.Rounded.EmojiEmotions, emoji.imageUrl, mono = true) {
                    IconAction("Delete ${emoji.name}", Icons.Rounded.Delete, tint = InkMuted) {
                        confirm(DangerConfirm("Delete :${emoji.name}:?", null, "Delete Emoji") {
                            engine.rest("$path/${emoji.id}", "DELETE"); engine.refresh()
                        })
                    }
                }
                if (index < rows.lastIndex) GroupDivider()
            }
        }
    }
    Eyebrow("New emoji", inset = 0.dp)
    Field("Emoji name", name, { name = it }, mono = true, placeholder = "party_parrot",
        keyboard = KeyboardOptions(autoCorrectEnabled = false, capitalization = KeyboardCapitalization.None))
    Field("Image URL", url, { url = it }, mono = true, placeholder = "https://…",
        keyboard = KeyboardOptions(autoCorrectEnabled = false, keyboardType = androidx.compose.ui.text.input.KeyboardType.Uri))
    Action("Add Emoji", name.isNotBlank() && url.startsWith("https://"), modifier = Modifier.fillMaxWidth(),
        haptic = HapticFeedbackType.Confirm) {
        engine.rest(path, "POST", wire.encodeToString(CreateEmojiRequest(name.trim(), url.trim())))
        name = ""; url = ""; engine.refresh()
    }
}
