package com.kachd.app.ui

import android.content.ClipData
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.automirrored.rounded.Reply
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.*
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.kachd.app.rust.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

@Composable fun DmThreadScreen(conversation: DmConversationSummary, back: () -> Unit, openCall: () -> Unit = {}) {
    val engine = LocalEngine.current
    val me = LocalState.current.account?.user?.id
    Column(Modifier.fillMaxSize().background(Surface1).imePadding()) {
        Loaded(conversation.id, { engine.call(Command.ListConversations).rows<DmConversationSummary>("conversations") }, skeleton = {
            DmTopBar(conversation, me, back, openCall, null)
            MessageSkeleton()
        }) { rows ->
            val latest = rows.firstOrNull { it.id == conversation.id }
            if (latest == null) {
                DmTopBar(conversation, me, back, openCall, null)
                EmptyStatePanel(Icons.Rounded.ChatBubbleOutline, "Conversation unavailable", "Back to Messages", back)
            } else DmThreadContent(latest, me, back, openCall)
        }
    }
}

@Composable private fun DmTopBar(
    conversation: DmConversationSummary, me: String?, back: () -> Unit, openCall: () -> Unit, manage: (() -> Unit)?,
) {
    val engine = LocalEngine.current
    val haptics = LocalHapticFeedback.current
    val capabilities = LocalState.current.account?.capabilities
    val peer = conversation.participants.firstOrNull { it.userId != me }
    var overflow by remember { mutableStateOf(false) }
    var blocking by remember { mutableStateOf(false) }
    val subtitle = if (conversation.kind == "group") countLabel(conversation.participants.size.toLong(), "member")
        else peer?.let { "@${it.username}" + if (it.status == "online") " · online" else "" }
    ThreadTopBar(back, conversation.title(me), subtitle,
        badge = if (conversation.isPrivate) ({ EncryptionBadge("OpenMLS E2EE") }) else null) {
        if (capabilities?.dmCalls == true && capabilities.livekitConfigured) IconAction("Start call", Icons.Rounded.Call) {
            haptics.performHapticFeedback(HapticFeedbackType.Confirm)
            engine.action {
                val result = engine.call(Command.StartDmCall(conversation.id, false))
                engine.setCall(((result as? JsonObject)?.get("activeCall") ?: result).decode<DmCallInfo>())
                openCall()
            }
        }
        if (manage != null) IconAction("Manage group", Icons.Rounded.Group, onClick = manage)
        if (conversation.kind != "group" && peer != null && capabilities?.dmBlocks != false) Box {
            IconAction("More", Icons.Rounded.MoreVert) { overflow = true }
            DropdownMenu(overflow, { overflow = false }, shape = ShapeLg, containerColor = Surface3,
                border = BorderStroke(1.dp, Hairline), tonalElevation = 0.dp) {
                DropdownMenuItem(
                    text = { Text("Block User", style = KachdType.BodyStrong, color = StatusDanger) },
                    leadingIcon = { Icon(Icons.Rounded.Block, null, Modifier.size(20.dp), tint = StatusDanger) },
                    onClick = { overflow = false; blocking = true },
                )
            }
        }
    }
    if (blocking && peer != null) KachdDialog("Block ${peer.displayName}?", "They won’t be able to message you.",
        onDismiss = { blocking = false }, confirmLabel = "Block User", danger = true, onConfirm = {
            blocking = false
            engine.action { engine.mutate(Command.BlockUser(peer.userId)); back() }
        })
}

@Composable private fun ColumnScope.DmThreadContent(conversation: DmConversationSummary, me: String?, back: () -> Unit, openCall: () -> Unit) {
    val engine = LocalEngine.current
    var managing by remember { mutableStateOf(false) }
    var enrolling by remember { mutableStateOf(false) }
    var checkingSetup by remember { mutableStateOf(false) }
    val peer = conversation.participants.firstOrNull { it.userId != me }
    DmTopBar(conversation, me, back, openCall, if (conversation.kind == "group") ({ managing = true }) else null)
    if (conversation.encryptionMode == "openmls-v1" || conversation.encryptionMode == "pending-setup") {
        Loaded(fetch = { engine.call(Command.MlsStatus).decode<MlsStatusSummary>() }, skeleton = { MessageSkeleton() }) { status ->
            LaunchedEffect(conversation.id, conversation.encryptionMode, status.enrolled) {
                if (conversation.encryptionMode == "pending-setup" && status.enrolled && !checkingSetup) {
                    checkingSetup = true
                    try {
                        engine.call(Command.MlsSyncInbox)
                        engine.refresh()
                    } catch (e: CancellationException) { throw e } catch (_: Exception) {
                    } finally {
                        checkingSetup = false
                    }
                }
            }
            when {
                !status.enrolled -> Box(Modifier.weight(1f).fillMaxWidth().padding(16.dp),
                    contentAlignment = Alignment.Center) {
                    Box(Modifier.widthIn(max = 420.dp)) { EnrollmentCard { enrolling = true } }
                }
                conversation.isPrivate -> DmTimeline(conversation, me)
                conversation.encryptionMode == "pending-setup" -> EmptyStatePanel(
                    Icons.Rounded.LockClock,
                    if (conversation.kind == "group" || peer == null) "Waiting for members to set up E2EE"
                    else "Waiting for @${peer.username} to set up E2EE",
                    if (checkingSetup) "Checking…" else "Check Again",
                ) {
                    if (!checkingSetup) {
                        engine.action {
                            checkingSetup = true
                            try {
                                engine.call(Command.MlsSyncInbox)
                                engine.refresh()
                            } finally {
                                checkingSetup = false
                            }
                        }
                    }
                }
                else -> EmptyStatePanel(Icons.Rounded.Lock, "Private messaging unavailable", "Back to Messages", back)
            }
        }
    } else DmTimeline(conversation, me)
    if (managing) GroupSheet(conversation, { managing = false }) { managing = false; back() }
    if (enrolling) MlsEnrollmentSheet { enrolling = false }
}

@Composable private fun ColumnScope.DmTimeline(conversation: DmConversationSummary, me: String?) {
    val engine = LocalEngine.current
    val capabilities = LocalState.current.account?.capabilities
    val haptics = LocalHapticFeedback.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    val plaintext = !conversation.isPrivate && conversation.encryptionMode != "legacy-archive"
    val writable = conversation.isPrivate || (conversation.encryptionMode == "plaintext" && capabilities?.mlsDms == false)
    val canReact = capabilities?.dmReactions == true && conversation.kind != "group" && !conversation.isPrivate
    val canAttach = writable && plaintext && capabilities?.channelAttachments == true
    val title = conversation.title(me)
    var draft by rememberSaveable(conversation.id) { mutableStateOf("") }
    var reply by remember { mutableStateOf<DmMessageItem?>(null) }
    var editing by remember { mutableStateOf<DmMessageItem?>(null) }
    var menu by remember { mutableStateOf<DmMessageItem?>(null) }
    var picker by remember { mutableStateOf<DmMessageItem?>(null) }
    var deleting by remember { mutableStateOf<DmMessageItem?>(null) }
    var focus by remember { mutableIntStateOf(0) }
    var sending by remember { mutableStateOf(false) }
    val attachments = remember { mutableStateListOf<PendingAttachment>() }
    val messagesPath = "/api/v1/conversations/${conversation.id}/messages"

    /** Server-side edit/delete applies to readable (non-ciphertext) messages the user sent. */
    fun mutable(msg: DmMessageItem) = plaintext && msg.senderId == me && msg.ciphertextB64 == null && msg.deletedAt == null

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            try {
                val pending = PendingAttachment(engine.describe(uri))
                attachments.add(pending)
                try { pending.ref = engine.uploadAttachment(pending.file, null) { pending.progress = it } }
                catch (e: CancellationException) { throw e }
                catch (e: Exception) { pending.failed = e.localizedMessage ?: "Upload failed." }
            } catch (e: CancellationException) { throw e } catch (e: Exception) { engine.showError(e) }
        }
    }

    fun react(msg: DmMessageItem, emoji: String) {
        haptics.performHapticFeedback(HapticFeedbackType.SegmentTick)
        val selected = msg.reactions.any { it.emoji == emoji && it.reactedByMe }
        engine.action {
            engine.rest("$messagesPath/${msg.id}/reactions",
                if (selected) "DELETE" else "POST", wire.encodeToString(ToggleReactionRequest(emoji)))
            engine.refresh()
        }
    }
    Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
        Loaded(conversation.id to conversation.encryptionMode, { fetchDmMessages(engine, conversation).sortedBy { messageDate(it.createdAt) } },
            skeleton = { MessageSkeleton() }) { rows ->
            val byId = remember(rows) { rows.associateBy { it.id } }
            ChatTimeline(rows, { it.id }, { it.createdAt }, { it.senderId }) { msg, grouped ->
                ChatRow(msg.senderDisplayName, msg.createdAt, grouped, msg.editedAt != null,
                    Modifier.messageActions(msg.deletedAt == null) { menu = msg }) {
                    msg.replyToId?.let { key ->
                        val parent = byId[key]
                        ReplyQuote(parent?.let { "Reply to ${it.senderDisplayName}" } ?: "Reply", detail = parent?.let(::displayText))
                    }
                    if (msg.content.isNotEmpty() || msg.deletedAt != null || msg.ciphertextB64 != null) {
                        Text(displayText(msg), style = KachdType.Body, color = if (msg.deletedAt != null) InkMuted else Ink)
                    }
                    msg.attachments.forEach { Attachment(it) }
                    if (canReact && msg.ciphertextB64 == null) ReactionChips(msg.reactions) { react(msg, it.emoji) }
                }
            }
            LaunchedEffect(rows.lastOrNull()?.id) {
                if (rows.isNotEmpty()) engine.action { engine.call(Command.MarkConversationRead(conversation.id)) }
            }
        }
    }
    if (writable) ChatComposer(draft, { draft = it },
        if (conversation.encryptionMode == "openmls-v1") "Encrypted message to $title…" else "Message $title…", sending,
        context = if (editing != null) "Editing message" else reply?.let { "Reply to ${it.senderDisplayName}" },
        detail = (editing ?: reply)?.let(::displayText), focus = focus,
        menu = if (canAttach && editing == null) listOf(ComposerAction("Attach File", Icons.Rounded.AttachFile) {
            filePicker.launch(arrayOf("*/*"))
        }) else emptyList(),
        attachments = attachments, removeAttachment = { attachments.remove(it) },
        cancel = { if (editing != null) draft = ""; reply = null; editing = null }) {
        val ready = attachments.filter { it.ready }
        if (!sending && (draft.isNotBlank() || ready.isNotEmpty()) && attachments.none { !it.ready && it.failed == null }) {
            val text = draft.trim()
            val edit = editing
            val replyTo = reply?.id
            sending = true
            haptics.performHapticFeedback(HapticFeedbackType.Confirm)
            scope.launch {
                try {
                    when {
                        edit != null -> engine.rest("$messagesPath/${edit.id}", "PATCH", wire.encodeToString(EditMessageRequest(text)))
                        ready.isNotEmpty() -> engine.rest(messagesPath, "POST", wire.encodeToString(
                            SendPlainDmRequest(text.ifEmpty { null }, replyTo, ready.mapNotNull { it.ref?.id })))
                        else -> engine.call(Command.SendDmMessage(conversation.id, text, replyTo))
                    }
                    engine.refresh()
                    draft = ""; reply = null; editing = null; attachments.clear()
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) { engine.showError(e) }
                finally { sending = false }
            }
        }
    } else Box(Modifier.fillMaxWidth().background(Canvas).padding(horizontal = 16.dp, vertical = 14.dp), contentAlignment = Alignment.Center) {
        Text(
            if (conversation.encryptionMode == "legacy-archive") "This conversation is read-only." else "Private messaging setup is pending.",
            style = KachdType.Caption, color = InkMuted, textAlign = TextAlign.Center
        )
    }
    menu?.let { msg ->
        val text = displayText(msg)
        Sheet("Message Actions", { menu = null }, detents = true) {
            MessagePreview(msg.senderDisplayName, text)
            if (canReact && msg.ciphertextB64 == null) QuickReactionRow(
                picked = { react(msg, it); menu = null }, more = { picker = msg; menu = null })
            Column {
                if (writable) SheetActionRow("Reply", Icons.AutoMirrored.Rounded.Reply) {
                    editing = null; reply = msg; focus++; menu = null
                }
                if (msg.content.isNotBlank()) SheetActionRow("Copy Text", Icons.Rounded.ContentCopy) {
                    menu = null
                    scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("Message", msg.content))) }
                    haptics.performHapticFeedback(HapticFeedbackType.Confirm)
                }
                if (writable && mutable(msg)) {
                    SheetActionRow("Edit Message", Icons.Rounded.Edit) {
                        reply = null; editing = msg; draft = msg.content; focus++; menu = null
                    }
                    SheetActionRow("Delete Message", Icons.Rounded.Delete, StatusDanger) { deleting = msg; menu = null }
                }
            }
        }
    }
    picker?.let { msg -> EmojiPickerSheet({ picker = null }) { react(msg, it); picker = null } }
    deleting?.let { msg ->
        KachdDialog("Delete this message?", null, onDismiss = { deleting = null }, confirmLabel = "Delete Message", danger = true,
            onConfirm = {
                deleting = null
                engine.action { engine.rest("$messagesPath/${msg.id}", "DELETE"); engine.refresh() }
            })
    }
}

private fun displayText(message: DmMessageItem) = when {
    message.deletedAt != null -> "Message deleted"
    message.ciphertextB64 != null && message.content.isEmpty() -> "Encrypted message"
    else -> message.content
}

private suspend fun fetchDmMessages(engine: KachdEngine, conversation: DmConversationSummary): List<DmMessageItem> =
    engine.call(Command.ListDmMessages(conversation.id)).rows("dmMessages")

private sealed interface GroupConfirm {
    data class Remove(val member: FriendUser) : GroupConfirm
    data class Owner(val member: FriendUser) : GroupConfirm
    data object Leave : GroupConfirm
}

@Composable private fun GroupSheet(group: DmConversationSummary, close: () -> Unit, leave: () -> Unit) {
    val engine = LocalEngine.current
    val me = LocalState.current.account?.user?.id
    var name by remember { mutableStateOf(group.name.orEmpty()) }
    var adding by remember { mutableStateOf(false) }
    var member by remember { mutableStateOf<FriendUser?>(null) }
    var confirm by remember { mutableStateOf<GroupConfirm?>(null) }
    Sheet("Manage Group", close) {
        BackHandler(enabled = member != null || adding) { if (member != null) member = null else adding = false }
        Loaded(fetch = { engine.call(Command.ListConversations).rows<DmConversationSummary>("conversations") }) { rows ->
            rows.firstOrNull { it.id == group.id }?.let { current ->
                val owner = current.ownerId == me
                // Ownership transfer is an application role change; roster changes on private groups need an MLS commit.
                val rosterEditable = owner && !current.isPrivate
                if (owner) Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box(Modifier.weight(1f)) { Field("Group name", name, { name = it }) }
                    Action("Rename", name.isNotBlank() && name != current.name.orEmpty(), KachdButtonStyle.Secondary) {
                        engine.mutate(Command.RenameGroupDm(current.id, name.trim()))
                    }
                }
                Eyebrow("Members · ${current.participants.size}", inset = 0.dp)
                Column {
                    current.participants.forEachIndexed { index, person ->
                        Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            PresenceAvatar(person.displayName, 36.dp, person.status == "online", ring = Surface2)
                            Column(Modifier.weight(1f)) {
                                Text(person.displayName, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("@${person.username}", style = KachdType.Mono, color = InkMuted, maxLines = 1)
                            }
                            if (person.userId == current.ownerId) StatusPill("Owner")
                            else if (owner) IconAction("Manage ${person.displayName}", Icons.Rounded.MoreHoriz) { member = person }
                        }
                        if (index < current.participants.lastIndex) HairlineDivider(start = 48.dp)
                    }
                }
                if (rosterEditable) KachdButton(if (adding) "Done" else "Add Members", { adding = !adding },
                    style = KachdButtonStyle.Ghost, icon = Icons.Rounded.PersonAdd, compact = true)
                if (adding && rosterEditable) Loaded(fetch = { engine.call(Command.ListFriends).rows<FriendUser>("friends") }) { friends ->
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        friends.filter { friend -> current.participants.none { it.userId == friend.userId } }.forEach { friend ->
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                PresenceAvatar(friend.displayName, 28.dp, friend.status == "online", ring = Surface2)
                                Text(friend.displayName, Modifier.weight(1f), style = KachdType.Body, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Action("Add", style = KachdButtonStyle.Secondary, compact = true, haptic = HapticFeedbackType.Confirm) {
                                    engine.rest("/api/v1/groups/${current.id}/members", "POST", wire.encodeToString(GroupDmMembersRequest(listOf(friend.userId))))
                                    engine.refresh()
                                }
                            }
                        }
                    }
                }
                KachdButton("Leave Group", { confirm = GroupConfirm.Leave }, Modifier.fillMaxWidth(), KachdButtonStyle.Danger,
                    icon = Icons.AutoMirrored.Rounded.Logout)
                member?.let { person ->
                    Eyebrow(person.displayName, inset = 0.dp)
                    MonolithCard(contentPadding = PaddingValues(4.dp), spacing = 0.dp, color = Surface1) {
                        SheetActionRow("Make Owner", Icons.Rounded.Shield) { confirm = GroupConfirm.Owner(person) }
                        if (rosterEditable) SheetActionRow("Remove Member", Icons.Rounded.PersonRemove, StatusDanger) {
                            confirm = GroupConfirm.Remove(person)
                        }
                    }
                }
                when (val pending = confirm) {
                    is GroupConfirm.Remove -> KachdDialog("Remove ${pending.member.displayName}?", null, onDismiss = { confirm = null },
                        confirmLabel = "Remove Member", danger = true, onConfirm = {
                            confirm = null; member = null
                            engine.action { engine.rest("/api/v1/groups/${current.id}/members/${pending.member.userId}", "DELETE"); engine.refresh() }
                        })
                    is GroupConfirm.Owner -> KachdDialog("Make ${pending.member.displayName} the owner?", "You’ll lose owner controls for this group.",
                        onDismiss = { confirm = null }, confirmLabel = "Make Owner", danger = true, onConfirm = {
                            confirm = null; member = null
                            engine.action {
                                engine.rest("/api/v1/groups/${current.id}/transfer", "POST",
                                    wire.encodeToString(TransferGroupOwnerRequest(pending.member.userId)))
                                engine.refresh()
                            }
                        })
                    GroupConfirm.Leave -> KachdDialog("Leave ${current.title(me)}?", null, onDismiss = { confirm = null },
                        confirmLabel = "Leave Group", danger = true, onConfirm = {
                            confirm = null
                            engine.action { engine.mutate(Command.LeaveGroupDm(current.id)); leave() }
                        })
                    null -> Unit
                }
            }
        }
    }
}
