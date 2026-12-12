package com.kachd.app.ui

import android.content.ClipData
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Reply
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.*
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import com.kachd.app.rust.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import java.text.NumberFormat
import java.time.Duration
import java.time.Instant

private enum class ChannelPanel { Poll, Threads, Search, Pins }

/** Quick reactions shown first in every message action sheet; the picker holds the full set. */
val QuickReactions = listOf("👍", "❤️", "😂", "🎉", "😮", "🙏")

/** 56dp unified thread top bar: back, mono prefix, title + badge, one-line topic, ghost icon actions, live call chip. */
@Composable fun ThreadTopBar(
    back: () -> Unit,
    title: String,
    subtitle: String?,
    prefix: String? = null,
    badge: (@Composable () -> Unit)? = null,
    actions: @Composable RowScope.() -> Unit = {},
) {
    Column(Modifier.fillMaxWidth().background(CanvasDeep)) {
        Row(Modifier.fillMaxWidth().height(56.dp).padding(start = 4.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(back) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Back", tint = Ink) }
            Column(Modifier.weight(1f).padding(end = 4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (prefix != null) Text(prefix, style = KachdType.Mono.copy(fontSize = 17.sp, lineHeight = 21.sp), color = InkMuted)
                    Text(title, Modifier.weight(1f, fill = false).semantics { heading() }, style = KachdType.Title,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                    badge?.invoke()
                }
                if (!subtitle.isNullOrBlank()) Text(subtitle, style = KachdType.Caption, color = InkSecondary, maxLines = 1,
                    overflow = TextOverflow.Ellipsis)
            }
            actions()
            ActiveCallChip()
        }
        HairlineDivider()
    }
}

/** Long-press (never single tap) opens message actions, so scrolling can't pop a sheet. combinedClickable fires the LongPress haptic. */
@OptIn(ExperimentalFoundationApi::class)
fun Modifier.messageActions(enabled: Boolean, open: () -> Unit): Modifier {
    if (!enabled) return this
    return this.combinedClickable(
        interactionSource = null, indication = null, onClickLabel = null,
        onLongClickLabel = "Message actions", onLongClick = open, hapticFeedbackEnabled = true,
        onClick = {},
    )
}

/** Composer "+" menu entry (Attach File, Create Poll). */
class ComposerAction(val label: String, val icon: ImageVector, val onClick: () -> Unit)

@Composable fun ChannelThreadScreen(route: Route.Channel, back: () -> Unit, openCall: () -> Unit) {
    val engine = LocalEngine.current
    val state = LocalState.current
    val account = state.account
    val capabilities = account?.capabilities
    val haptics = LocalHapticFeedback.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    var draft by rememberSaveable(route.id) { mutableStateOf("") }
    var reply by remember { mutableStateOf<MessageItem?>(null) }
    var editing by remember { mutableStateOf<MessageItem?>(null) }
    var menu by remember { mutableStateOf<MessageItem?>(null) }
    var picker by remember { mutableStateOf<MessageItem?>(null) }
    var deleting by remember { mutableStateOf<MessageItem?>(null) }
    var poll by remember { mutableStateOf<PollInfo?>(null) }
    var panel by remember { mutableStateOf<ChannelPanel?>(null) }
    var threadRoot by remember { mutableStateOf<MessageItem?>(null) }
    var sending by remember { mutableStateOf(false) }
    var focus by remember { mutableIntStateOf(0) }
    val attachments = remember { mutableStateListOf<PendingAttachment>() }
    val community = rememberLoad(route.community) {
        engine.call(Command.ListCommunities).rows<CommunitySummary>("communities").filter { it.id == route.community }
    }.value?.firstOrNull()
    val canModerate = community?.can(Permission.DELETE_MESSAGES) == true

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            try {
                val pending = PendingAttachment(engine.describe(uri))
                attachments.add(pending)
                try { pending.ref = engine.uploadAttachment(pending.file, route.id) { pending.progress = it } }
                catch (e: CancellationException) { throw e }
                catch (e: Exception) { pending.failed = e.localizedMessage ?: "Upload failed." }
            } catch (e: CancellationException) { throw e } catch (e: Exception) { engine.showError(e) }
        }
    }

    fun startReply(msg: MessageItem) {
        if (editing != null) draft = ""
        editing = null; reply = msg; focus++
        menu = null; panel = null
    }
    fun react(msg: MessageItem, emoji: String) {
        haptics.performHapticFeedback(HapticFeedbackType.SegmentTick)
        engine.action { engine.mutate(Command.ToggleReaction(route.id, msg.id, emoji)) }
    }

    if (capabilities?.websocketRealtime == true) {
        LaunchedEffect(route.id) {
            try { engine.subscribe(route.id); engine.refresh() }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { /* The channel remains available through the API. */ }
        }
        DisposableEffect(route.id) {
            onDispose { engine.action { runCatching { engine.subscribe(route.id, enabled = false) } } }
        }
    }
    Column(Modifier.fillMaxSize().background(Surface1).imePadding()) {
        ThreadTopBar(back, route.title, route.topic?.takeIf { it.isNotBlank() } ?: route.communityName, prefix = "#") {
            if (capabilities?.pins == true) IconAction("Pinned messages", Icons.Rounded.PushPin) { panel = ChannelPanel.Pins }
            if (capabilities?.threads == true) IconAction("Threads", Icons.Rounded.Forum) { threadRoot = null; panel = ChannelPanel.Threads }
            if (capabilities?.communitySearch == true) IconAction("Search", Icons.Rounded.Search) { panel = ChannelPanel.Search }
        }
        Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
            Loaded(route.id, { engine.call(Command.ListMessages(route.id)).rows<MessageItem>("messages")
                .sortedBy { messageDate(it.createdAt) } }, skeleton = { MessageSkeleton() }) { rows ->
                val byId = remember(rows) { rows.associateBy { it.id } }
                ChatTimeline(rows, { it.id }, { it.createdAt }, { it.authorId },
                    onRead = { last -> engine.action { engine.call(Command.MarkChannelRead(route.id, last.id)) } }) { msg, grouped ->
                    ChannelMessage(msg, grouped, Modifier.messageActions(msg.deletedAt == null) { menu = msg },
                        msg.replyToId?.let(byId::get), { react(msg, it) }, { poll = it })
                }
            }
        }
        val composerMenu = buildList {
            if (capabilities?.channelAttachments == true && editing == null) {
                add(ComposerAction("Attach File", Icons.Rounded.AttachFile) { filePicker.launch(arrayOf("*/*")) })
            }
            if (capabilities?.channelPolls == true) add(ComposerAction("Create Poll", Icons.Rounded.BarChart) { panel = ChannelPanel.Poll })
        }
        ChatComposer(
            draft, { draft = it }, "Message #${route.title}", sending,
            context = if (editing != null) "Editing message" else reply?.let { "Reply to ${it.authorDisplayName}" },
            detail = (editing ?: reply)?.content, focus = focus, menu = composerMenu,
            attachments = attachments, removeAttachment = { attachments.remove(it) },
            cancel = { if (editing != null) draft = ""; editing = null; reply = null }
        ) {
            val ready = attachments.filter { it.ready }
            if (!sending && (draft.isNotBlank() || ready.isNotEmpty()) && attachments.none { !it.ready && it.failed == null }) {
                val text = draft.trim()
                val edit = editing
                val command = if (edit != null) Command.EditMessage(route.id, edit.id, text)
                    else Command.SendMessage(route.id, text, reply?.id, ready.mapNotNull { it.ref?.id }.ifEmpty { null })
                sending = true
                haptics.performHapticFeedback(HapticFeedbackType.Confirm)
                scope.launch {
                    try {
                        engine.mutate(command)
                        draft = ""; editing = null; reply = null; attachments.clear()
                    } catch (e: CancellationException) { throw e }
                    catch (e: Exception) { engine.showError(e) }
                    finally { sending = false }
                }
            }
        }
    }
    menu?.let { msg ->
        val mine = msg.authorId == account?.user?.id
        Sheet("Message Actions", { menu = null }, detents = true) {
            MessagePreview(msg.authorDisplayName, msg.content)
            if (capabilities?.channelReactions == true) QuickReactionRow(
                picked = { react(msg, it); menu = null }, more = { picker = msg; menu = null })
            Column {
                SheetActionRow("Reply", Icons.AutoMirrored.Rounded.Reply) { startReply(msg) }
                if (msg.content.isNotBlank()) SheetActionRow("Copy Text", Icons.Rounded.ContentCopy) {
                    menu = null
                    scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("Message", msg.content))) }
                    haptics.performHapticFeedback(HapticFeedbackType.Confirm)
                }
                if (capabilities?.threads == true && msg.threadId == null) SheetActionRow("Start Thread", Icons.Rounded.Forum) {
                    threadRoot = msg; menu = null; panel = ChannelPanel.Threads
                }
                if (capabilities?.pins == true) SheetActionRow(if (msg.pinned) "Unpin Message" else "Pin Message", Icons.Rounded.PushPin) {
                    menu = null
                    engine.action {
                        engine.rest("/api/v1/channels/${route.id}/messages/${msg.id}/pin", if (msg.pinned) "DELETE" else "POST")
                        engine.refresh()
                    }
                }
                if (mine && capabilities?.channelMessageMutations == true && msg.poll == null) {
                    SheetActionRow("Edit Message", Icons.Rounded.Edit) {
                        reply = null; editing = msg; draft = msg.content; menu = null; focus++
                    }
                }
                if ((mine && capabilities?.channelMessageMutations == true) || canModerate) {
                    SheetActionRow("Delete Message", Icons.Rounded.Delete, StatusDanger) { deleting = msg; menu = null }
                }
            }
        }
    }
    picker?.let { msg -> EmojiPickerSheet({ picker = null }) { react(msg, it); picker = null } }
    deleting?.let { msg ->
        KachdDialog("Delete this message?", if (msg.authorId != account?.user?.id) "You’re removing ${msg.authorDisplayName}’s message as a moderator." else null,
            onDismiss = { deleting = null }, confirmLabel = "Delete Message", danger = true, onConfirm = {
                deleting = null
                engine.action { engine.mutate(Command.DeleteMessage(route.id, msg.id)) }
            })
    }
    poll?.let { VoteSheet(it) { poll = null } }
    when (panel) {
        ChannelPanel.Poll -> CreatePollSheet(route.id) { panel = null }
        ChannelPanel.Threads -> ChannelThreadsSheet(route.id, threadRoot) { panel = null }
        ChannelPanel.Search, ChannelPanel.Pins -> ChannelResults(
            route, panel == ChannelPanel.Pins, close = { panel = null }, onReply = ::startReply, react = ::react, vote = { poll = it }
        )
        null -> Unit
    }
}

/** Six quick reactions + "More" opening the full picker. */
@Composable fun QuickReactionRow(picked: (String) -> Unit, more: () -> Unit) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        QuickReactions.forEach { emoji ->
            Box(Modifier.size(44.dp).clip(ShapeMd).background(Surface3).clickable { picked(emoji) }
                .semantics { contentDescription = "React $emoji" }, contentAlignment = Alignment.Center) {
                Text(emoji, style = KachdType.Body.copy(fontSize = 20.sp))
            }
        }
        IconAction("More reactions", Icons.Rounded.AddReaction, onClick = more)
    }
}

private val EmojiGroups = listOf(
    "Smileys" to "😀 😃 😄 😁 😆 😅 😂 🤣 😊 😇 🙂 😉 😍 🥰 😘 😋 😛 😜 🤪 🤨 🧐 🤓 😎 🥳 😏 😒 😞 😔 😟 😕 🙁 😣 😖 😫 😩 🥺 😢 😭 😤 😠 😡 🤯 😳 🥵 🥶 😱 😨 😰 😥 🤗 🤔 🤭 🤫 😶 😐 😑 😬 🙄 😯 😦 😮 😲 🥱 😴 🤤 😪 🤐 🥴 🤢 🤮 🤧 😷 🤒 🤕",
    "Gestures" to "👍 👎 👌 🤌 ✌️ 🤞 🤟 🤘 🤙 👈 👉 👆 👇 ☝️ ✋ 🤚 🖐️ 🖖 👋 👏 🙌 👐 🤲 🤝 🙏 💪 🫶",
    "Hearts" to "❤️ 🧡 💛 💚 💙 💜 🖤 🤍 🤎 💔 ❣️ 💕 💞 💓 💗 💖 💘 💝",
    "Objects" to "🎉 🎊 🔥 ✨ ⭐ 🌟 💯 ✅ ❌ ⚡ 💡 🚀 🎯 🏆 🎮 🎧 🎵 📌 📎 🔒 👀 💬 🍕 ☕ 🍻",
)

/** Full emoji reaction picker sheet (emoji is a reaction payload, never chrome). */
@OptIn(ExperimentalLayoutApi::class)
@Composable fun EmojiPickerSheet(close: () -> Unit, pick: (String) -> Unit) {
    Sheet("Add Reaction", close) {
        EmojiGroups.forEach { (group, emojis) ->
            Eyebrow(group, inset = 0.dp)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                emojis.split(' ').filter { it.isNotBlank() }.forEach { emoji ->
                    Box(Modifier.size(44.dp).clip(ShapeMd).clickable { pick(emoji) }.semantics { contentDescription = emoji },
                        contentAlignment = Alignment.Center) {
                        Text(emoji, style = KachdType.Body.copy(fontSize = 22.sp))
                    }
                }
            }
        }
    }
}

@Composable fun MessagePreview(author: String, content: String) {
    Row(Modifier.fillMaxWidth().clip(ShapeMd).background(Surface1).border(1.dp, Hairline, ShapeMd).padding(12.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        PresenceAvatar(author, 28.dp)
        Column(Modifier.weight(1f)) {
            Text(author, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(content.ifBlank { "Attachment" }, style = KachdType.BodySm, color = InkSecondary, maxLines = 3, overflow = TextOverflow.Ellipsis)
        }
    }
}

/** Skeleton matching the grouped message geometry. */
@Composable fun MessageSkeleton() {
    Column(Modifier.fillMaxSize().padding(top = 8.dp), verticalArrangement = Arrangement.Bottom) {
        repeat(5) { SkeletonRow() }
    }
}

@Composable private fun ChannelMessage(
    msg: MessageItem, grouped: Boolean, modifier: Modifier, parent: MessageItem?,
    react: (String) -> Unit, vote: (PollInfo) -> Unit
) {
    ChatRow(msg.authorDisplayName, msg.createdAt, grouped, msg.editedAt != null, modifier, pinned = msg.pinned) {
        if (msg.replyToId != null) ReplyQuote(parent?.let { "Reply to ${it.authorDisplayName}" } ?: "Reply",
            detail = parent?.let { if (it.deletedAt == null) it.content else "Message deleted" })
        if ((msg.poll == null || msg.poll.question != msg.content) && (msg.content.isNotBlank() || msg.deletedAt != null)) {
            Text(if (msg.deletedAt == null) msg.content else "Message deleted", style = KachdType.Body,
                color = if (msg.deletedAt == null) Ink else InkMuted)
        }
        msg.attachments.forEach { Attachment(it) }
        msg.poll?.let { PollCard(it) { vote(it) } }
        ReactionChips(msg.reactions) { react(it.emoji) }
    }
}

@Composable fun <T> ChatTimeline(
    rows: List<T>, id: (T) -> String, stamp: (T) -> String, author: (T) -> String,
    emptyTitle: String = "No messages yet", loadOlder: (() -> Unit)? = null, loadingOlder: Boolean = false,
    canRead: Boolean = true, onRead: (T) -> Unit,
    content: @Composable (T, Boolean) -> Unit
) {
    if (rows.isEmpty()) {
        EmptyStatePanel(Icons.Rounded.ChatBubbleOutline, emptyTitle)
        return
    }
    val state = rememberLazyListState()
    val latest = id(rows.last())
    // In reverse layout item zero is the newest. Wait for the actual layout:
    // loading a new head or paging back is not itself a read receipt.
    val lifecycle by LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    val endVisible by remember(state, latest) { derivedStateOf {
        state.firstVisibleItemScrollOffset == 0 && state.layoutInfo.visibleItemsInfo.firstOrNull()?.key == latest
    } }
    if (canRead && endVisible && lifecycle == Lifecycle.State.RESUMED) {
        LaunchedEffect(latest) { onRead(rows.last()) }
    }
    var previousLatest by remember { mutableStateOf(latest) }
    LaunchedEffect(latest) {
        if (latest != previousLatest && state.firstVisibleItemIndex <= 1) state.scrollToItem(0)
        previousLatest = latest
    }
    LazyColumn(
        Modifier.widthIn(max = 900.dp).fillMaxWidth().fillMaxHeight(),
        state = state, reverseLayout = true, contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)
    ) {
        items(rows.size, key = { id(rows[rows.lastIndex - it]) }) { reversedIndex ->
            val index = rows.lastIndex - reversedIndex
            val item = rows[index]
            val previous = rows.getOrNull(index - 1)
            val newDay = previous == null || localDay(stamp(previous)) != localDay(stamp(item))
            // Same author within five minutes collapses into a compact continuation row.
            val withinWindow = previous != null && messageDate(stamp(previous))?.let { before ->
                messageDate(stamp(item))?.let { now -> Duration.between(before, now).toMinutes() < 5 }
            } == true
            Column {
                if (newDay) DayDivider(stamp(item))
                content(item, !newDay && author(previous) == author(item) && withinWindow)
            }
        }
        if (loadOlder != null) item(key = "load-older") {
            KachdButton("Load earlier messages", loadOlder, style = KachdButtonStyle.Secondary,
                enabled = !loadingOlder, busy = loadingOlder)
        }
    }
}

@Composable fun ChatRow(
    author: String, stamp: String, grouped: Boolean, edited: Boolean, modifier: Modifier = Modifier,
    pinned: Boolean = false, content: @Composable ColumnScope.() -> Unit
) {
    Row(modifier.fillMaxWidth().padding(top = if (grouped) 2.dp else 14.dp, bottom = 2.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        if (grouped) Spacer(Modifier.width(32.dp))
        else PresenceAvatar(author, 32.dp)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (!grouped || edited || pinned) Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically
            ) {
                if (!grouped) {
                    Text(author, Modifier.weight(1f, fill = false), style = KachdType.BodyStrong,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(formatTime(stamp), style = KachdType.Mono, color = InkMuted, maxLines = 1)
                }
                if (edited) Text("edited", style = KachdType.MonoXs, color = InkMuted)
                if (pinned) StatusPill("Pinned", Icons.Rounded.PushPin)
            }
            content()
        }
    }
}

@Composable private fun DayDivider(stamp: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 12.dp).semantics { heading() },
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        HairlineDivider(Modifier.weight(1f))
        Text(formatDayHeader(stamp), style = KachdType.MonoXs, color = InkMuted)
        HairlineDivider(Modifier.weight(1f))
    }
}

@Composable fun ReplyQuote(title: String, modifier: Modifier = Modifier, detail: String? = null) {
    Row(modifier.height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Box(Modifier.width(2.dp).fillMaxHeight().background(Primary, ShapeXs))
        Column {
            Text(title, style = KachdType.Caption.copy(fontWeight = FontWeight.Medium), color = InkSecondary)
            if (!detail.isNullOrBlank()) Text(detail, style = KachdType.Caption, color = InkMuted, maxLines = 1,
                overflow = TextOverflow.Ellipsis)
        }
    }
}

/** Anchored composer: surface-2, 12dp radius, strong hairline, + menu left, indigo send right. */
@Composable fun ChatComposer(
    draft: String, update: (String) -> Unit, prompt: String, busy: Boolean,
    context: String? = null, detail: String? = null, focus: Int = 0,
    menu: List<ComposerAction> = emptyList(), attachments: List<PendingAttachment> = emptyList(),
    removeAttachment: (PendingAttachment) -> Unit = {}, cancel: (() -> Unit)? = null, send: () -> Unit
) {
    val requester = remember { FocusRequester() }
    var menuOpen by remember { mutableStateOf(false) }
    LaunchedEffect(focus) { if (focus > 0) requester.requestFocus() }
    val uploading = attachments.any { !it.ready && it.failed == null }
    val ready = !busy && !uploading && (draft.isNotBlank() || attachments.any { it.ready })
    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp).clip(ShapeLg).background(Surface2)
        .border(1.dp, HairlineStrong, ShapeLg)) {
        if (context != null) {
            Row(Modifier.fillMaxWidth().padding(start = 12.dp, top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                ReplyQuote(context, Modifier.weight(1f), detail)
                IconAction("Cancel", Icons.Rounded.Close, enabled = !busy) { cancel?.invoke() }
            }
            HairlineDivider()
        }
        PendingAttachments(attachments, removeAttachment)
        Row(Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.Bottom) {
            if (menu.isNotEmpty()) Box {
                IconAction(if (menu.size == 1) menu.first().label else "Add", Icons.Rounded.Add, enabled = !busy) {
                    if (menu.size == 1) menu.first().onClick() else menuOpen = true
                }
                DropdownMenu(menuOpen, { menuOpen = false }, shape = ShapeLg, containerColor = Surface3,
                    border = BorderStroke(1.dp, Hairline), tonalElevation = 0.dp) {
                    menu.forEach { action ->
                        DropdownMenuItem(
                            text = { Text(action.label, style = KachdType.BodyStrong, color = Ink) },
                            leadingIcon = { Icon(action.icon, null, Modifier.size(20.dp), tint = InkSecondary) },
                            onClick = { menuOpen = false; action.onClick() },
                        )
                    }
                }
            } else Spacer(Modifier.width(8.dp))
            BasicTextField(
                draft, update, Modifier.weight(1f).heightIn(min = 40.dp).padding(vertical = 9.dp).focusRequester(requester),
                enabled = !busy, textStyle = KachdType.Body.copy(color = Ink), cursorBrush = SolidColor(Primary), maxLines = 5,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences),
                decorationBox = { inner ->
                    Box {
                        if (draft.isEmpty()) Text(prompt, style = KachdType.Body, color = InkMuted, maxLines = 1,
                            overflow = TextOverflow.Ellipsis)
                        inner()
                    }
                },
            )
            Surface(onClick = send, enabled = ready, shape = ShapeMd, color = if (ready) Primary else Surface3,
                contentColor = if (ready) OnPrimary else InkDisabled, modifier = Modifier.padding(2.dp).size(36.dp)) {
                Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.ArrowUpward, "Send", Modifier.size(18.dp)) }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable fun ReactionChips(reactions: List<ReactionSummary>, toggle: (ReactionSummary) -> Unit) {
    if (reactions.isEmpty()) return
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        reactions.forEach { reaction ->
            val selected = reaction.reactedByMe
            Row(
                Modifier.clip(ShapeSm).background(if (selected) PrimaryTint else Surface2)
                    .border(1.dp, if (selected) Primary else Hairline, ShapeSm)
                    .clickable { toggle(reaction) }.heightIn(min = 32.dp).padding(horizontal = 8.dp)
                    .semantics(mergeDescendants = true) {
                        contentDescription = "${reaction.emoji} ${reaction.count}${if (selected) ", you reacted" else ""}"
                    },
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                Text(reaction.emoji, style = KachdType.BodySm)
                Text(reaction.count.toString(), style = KachdType.MonoXs, color = if (selected) PrimaryHover else InkSecondary)
            }
        }
    }
}

/** Top-lit poll card: indigo tint fill + 2dp progress bar per option, tabular mono percentages. */
@Composable private fun PollCard(poll: PollInfo, vote: () -> Unit) {
    val engine = LocalEngine.current
    val haptics = LocalHapticFeedback.current
    val closed = poll.closed || poll.expiresAt?.let(::messageDate)?.let { it <= Instant.now() } == true
    val percent = remember { NumberFormat.getPercentInstance() }
    val voted = poll.options.any { it.votedByMe }
    MonolithCard(Modifier.widthIn(max = 480.dp).fillMaxWidth(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        spacing = 8.dp) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(poll.question, style = KachdType.SectionTitle)
            if (poll.allowMultiple) Text("Choose any", style = KachdType.Mono, color = InkMuted)
        }
        poll.options.forEach { opt ->
            val target = (opt.votes.toFloat() / poll.totalVotes.coerceAtLeast(1)).coerceIn(0f, 1f)
            val fraction by animateFloatAsState(target, tween(240), label = "pollFill")
            val click = if (closed) Modifier else Modifier.clickable {
                haptics.performHapticFeedback(HapticFeedbackType.SegmentTick)
                if (poll.allowMultiple) vote()
                else engine.action { engine.mutate(Command.VotePoll(poll.channelId, poll.id, listOf(opt.id))) }
            }
            Box(Modifier.fillMaxWidth().clip(ShapeMd).background(Surface1)
                .border(1.dp, if (opt.votedByMe) Primary.copy(alpha = 0.55f) else Hairline, ShapeMd).then(click)
                .heightIn(min = 44.dp)) {
                Box(Modifier.matchParentSize()) {
                    Box(Modifier.fillMaxHeight().fillMaxWidth(fraction).background(if (opt.votedByMe) PrimaryTintStrong else PrimaryTint))
                    Box(Modifier.align(Alignment.BottomStart).fillMaxWidth(fraction).height(2.dp)
                        .background(if (opt.votedByMe) Primary else Primary.copy(alpha = 0.6f)))
                }
                Row(Modifier.align(Alignment.CenterStart).fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (opt.votedByMe) Icon(Icons.Rounded.CheckCircle, "Your vote", Modifier.size(16.dp), tint = PrimaryHover)
                    Text(opt.label, Modifier.weight(1f), style = KachdType.Body, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Text(percent.format(target), style = KachdType.Mono, color = Ink)
                    Text("${opt.votes}", style = KachdType.Mono, color = InkMuted)
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(countLabel(poll.totalVotes, "vote"), Modifier.weight(1f), style = KachdType.Mono, color = InkMuted)
            if (closed) StatusPill("Closed", Icons.Rounded.Lock)
            else {
                if (voted) KachdButton("Clear Vote", {
                    haptics.performHapticFeedback(HapticFeedbackType.SegmentTick)
                    engine.action { engine.rest("/api/v1/channels/${poll.channelId}/polls/${poll.id}/vote", "DELETE"); engine.refresh() }
                }, style = KachdButtonStyle.Ghost, compact = true)
                if (poll.allowMultiple) KachdButton(if (voted) "Change Vote" else "Vote", vote,
                    style = KachdButtonStyle.Ghost, compact = true)
            }
        }
    }
}

@Composable private fun VoteSheet(poll: PollInfo, close: () -> Unit) {
    val engine = LocalEngine.current
    val haptics = LocalHapticFeedback.current
    var selected by remember(poll.id) { mutableStateOf(poll.options.filter { it.votedByMe }.map { it.id }.toSet()) }
    Sheet(poll.question, close, detents = true) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            poll.options.forEach { opt ->
                SelectRow(opt.label, opt.id in selected, poll.allowMultiple, {
                    haptics.performHapticFeedback(HapticFeedbackType.SegmentTick)
                    selected = when {
                        !poll.allowMultiple -> setOf(opt.id)
                        opt.id in selected -> selected - opt.id
                        else -> selected + opt.id
                    }
                })
            }
        }
        Action("Vote", selected.isNotEmpty(), modifier = Modifier.fillMaxWidth(), haptic = HapticFeedbackType.Confirm) {
            engine.mutate(Command.VotePoll(poll.channelId, poll.id, selected.toList()))
            close()
        }
    }
}

@Composable private fun CreatePollSheet(channelId: String, close: () -> Unit) {
    val engine = LocalEngine.current
    var question by remember { mutableStateOf("") }
    val options = remember { mutableStateListOf("", "") }
    var multiple by remember { mutableStateOf(false) }
    Sheet("Create Poll", close) {
        Field("Question", question, { question = it },
            keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
        options.forEachIndexed { index, value ->
            Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Box(Modifier.weight(1f)) {
                    Field("Option ${index + 1}", value, { options[index] = it },
                        keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
                }
                if (options.size > 2) IconAction("Remove option ${index + 1}", Icons.Rounded.RemoveCircleOutline,
                    tint = InkMuted) { options.removeAt(index) }
            }
        }
        if (options.size < 10) KachdButton("Add Option", { options.add("") }, style = KachdButtonStyle.Ghost,
            icon = Icons.Rounded.Add, compact = true)
        MonolithCard(contentPadding = PaddingValues(0.dp), spacing = 0.dp, color = Surface1) {
            ToggleRow("Allow multiple choices", multiple) { multiple = it }
        }
        val clean = question.trim()
        val choices = options.map { it.trim() }
        Action("Create Poll", clean.length in 1..300 && choices.all { it.length in 1..100 }, modifier = Modifier.fillMaxWidth(),
            haptic = HapticFeedbackType.Confirm) {
            engine.mutate(Command.CreatePoll(channelId, CreatePollRequest(clean, choices, multiple)))
            close()
        }
    }
}

@Composable private fun ChannelResults(
    route: Route.Channel, pinned: Boolean, close: () -> Unit, onReply: (MessageItem) -> Unit,
    react: (MessageItem, String) -> Unit, vote: (PollInfo) -> Unit
) {
    val engine = LocalEngine.current
    var query by remember(pinned) { mutableStateOf("") }
    Sheet(if (pinned) "Pinned Messages" else "Search #${route.title}", close) {
        if (!pinned) SearchField("Search messages", query, { query = it })
        if (pinned || query.isNotBlank()) Loaded(query to pinned, {
            if (pinned) engine.rest("/api/v1/channels/${route.id}/messages?pinned=true").rows<MessageItem>("messages")
            else {
                kotlinx.coroutines.delay(250)
                engine.call(Command.Search(query.trim(), route.community)).decode<SearchResponse>()
                    .messages.filter { it.channelId == route.id && it.threadId == null }
            }
        }) { rows ->
            if (rows.isEmpty()) EmptyStatePanel(
                if (pinned) Icons.Rounded.PushPin else Icons.Rounded.Search,
                if (pinned) "No pinned messages" else "No matches",
            )
            rows.forEachIndexed { index, msg ->
                ChannelMessage(msg, false, Modifier, null, { react(msg, it) }, vote)
                KachdButton("Reply", { onReply(msg) }, style = KachdButtonStyle.Ghost, compact = true,
                    icon = Icons.AutoMirrored.Rounded.Reply)
                if (index < rows.lastIndex) HairlineDivider()
            }
        }
    }
}

@Composable private fun ChannelThreadsSheet(channelId: String, root: MessageItem?, close: () -> Unit) {
    val engine = LocalEngine.current
    val path = "/api/v1/channels/$channelId/threads"
    var creating by remember { mutableStateOf(root != null) }
    var title by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<ThreadSummary?>(null) }
    val active = selected
    if (active != null) ThreadMessagesSheet(active) { selected = null }
    else Sheet("Threads", close) {
        if (creating) {
            if (root != null) MessagePreview(root.authorDisplayName, root.content)
            Field("Thread title", title, { title = it },
                keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
            Action("Start Thread", title.trim().length in 1..100, modifier = Modifier.fillMaxWidth(),
                haptic = HapticFeedbackType.Confirm) {
                val body = CreateThreadRequest(title.trim(), root?.id)
                selected = engine.rest(path, "POST", wire.encodeToString(body)).decode<ThreadSummary>()
                engine.refresh(); creating = false; title = ""
            }
        } else KachdSecondaryButton("Start Thread", { creating = true }, Modifier.fillMaxWidth(), icon = Icons.Rounded.Add)
        Loaded(fetch = { engine.rest(path).rows<ThreadSummary>("threads") }) { rows ->
            if (rows.isEmpty() && !creating) EmptyStatePanel(Icons.Rounded.Forum, "No threads yet")
            Column {
                rows.forEachIndexed { index, thread ->
                    Row(Modifier.fillMaxWidth().clip(ShapeMd).clickable { selected = thread }.heightIn(min = 56.dp).padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        IconTile(Icons.Rounded.Forum)
                        Column(Modifier.weight(1f)) {
                            Text(thread.title, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text("${countLabel(thread.messageCount, "reply", "replies")} · ${formatRelative(thread.lastMessageAt ?: thread.createdAt)}",
                                style = KachdType.Mono, color = InkMuted)
                        }
                        if (thread.archived) StatusPill("Archived")
                        Icon(Icons.Rounded.ChevronRight, null, Modifier.size(18.dp), tint = InkMuted)
                    }
                    if (index < rows.lastIndex) HairlineDivider(start = 48.dp)
                }
            }
        }
    }
}

@Composable private fun ThreadMessagesSheet(thread: ThreadSummary, close: () -> Unit) {
    val engine = LocalEngine.current
    val haptics = LocalHapticFeedback.current
    val path = "/api/v1/threads/${thread.id}/messages"
    var draft by remember(thread.id) { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Sheet(thread.title, close) {
        Loaded(fetch = { engine.rest(path).rows<MessageItem>("messages").sortedBy { messageDate(it.createdAt) } }) { rows ->
            if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.ChatBubbleOutline, "No messages yet")
            Column {
                rows.forEach { msg ->
                    ChatRow(msg.authorDisplayName, msg.createdAt, false, msg.editedAt != null) {
                        Text(if (msg.deletedAt == null) msg.content else "Message deleted", style = KachdType.Body,
                            color = if (msg.deletedAt == null) Ink else InkMuted)
                        msg.attachments.forEach { Attachment(it) }
                    }
                }
            }
        }
        if (thread.archived) Text("This thread is archived.", style = KachdType.Caption, color = InkMuted)
        else ChatComposer(draft, { draft = it }, "Reply in thread", busy) {
            busy = true
            haptics.performHapticFeedback(HapticFeedbackType.Confirm)
            scope.launch {
                try {
                    engine.rest(path, "POST", wire.encodeToString(SendMessageRequest(draft.trim())))
                    engine.refresh(); draft = ""
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) { engine.showError(e) }
                finally { busy = false }
            }
        }
    }
}

/** Attachment chip: authenticated in-app download to Downloads, then open. Never an unauthenticated browser hop. */
@Composable fun Attachment(file: AttachmentRef) {
    val context = LocalContext.current
    val engine = LocalEngine.current
    val scope = rememberCoroutineScope()
    var busy by remember(file.id) { mutableStateOf(false) }
    Row(Modifier.widthIn(max = 420.dp).clip(ShapeMd).background(Surface2).border(1.dp, Hairline, ShapeMd)
        .clickable(enabled = !busy, onClickLabel = "Download ${file.filename}") {
            busy = true
            scope.launch {
                try { downloadAndOpen(engine, context, "/api/v1/attachments/${file.id}", file.filename, file.contentType) }
                catch (e: CancellationException) { throw e } catch (e: Exception) { engine.showError(e) }
                finally { busy = false }
            }
        }
        .heightIn(min = 44.dp).padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        if (busy) CircularProgressIndicator(Modifier.size(16.dp), color = InkSecondary, strokeWidth = 2.dp, trackColor = Surface3)
        else Icon(if (file.contentType.startsWith("image/")) Icons.Rounded.Image else Icons.Rounded.AttachFile, null,
            Modifier.size(18.dp), tint = InkSecondary)
        Text(file.filename, Modifier.weight(1f, fill = false), style = KachdType.BodySm, color = Ink,
            maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(Formatter.formatShortFileSize(context, file.sizeBytes), style = KachdType.Mono, color = InkMuted, maxLines = 1)
        Icon(Icons.Rounded.Download, null, Modifier.size(16.dp), tint = InkMuted)
    }
}
