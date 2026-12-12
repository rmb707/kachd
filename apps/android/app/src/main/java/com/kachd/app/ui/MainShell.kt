package com.kachd.app.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.*
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kachd.app.R
import com.kachd.app.rust.*
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonObject

/** Locked tab labels (§1.1): the notifications destination is "Alerts" everywhere. */
private enum class Tab(val label: String, val icon: ImageVector) {
    Home("Home", Icons.Rounded.Home),
    Messages("Messages", Icons.Rounded.ChatBubbleOutline),
    Communities("Communities", Icons.Rounded.Groups),
    Vault("Vault", Icons.Rounded.Inventory2),
    Alerts("Alerts", Icons.Rounded.Notifications),
}

sealed interface Route {
    val title: String
    data class Community(val row: CommunitySummary) : Route { override val title = row.name }
    data class Channel(
        val id: String, val community: String, override val title: String, val communityName: String = "",
        val topic: String? = null,
    ) : Route
    data class Dm(val row: DmConversationSummary, override val title: String) : Route
    data object Settings : Route { override val title = "Settings" }
}

private val Route?.isThread get() = this is Route.Channel || this is Route.Dm

/** Stable identity for per-route saveable state (scroll position, drafts). */
private val Route?.stateKey: String
    get() = when (this) {
        null -> "root"
        is Route.Community -> "community:${row.id}"
        is Route.Channel -> "channel:$id"
        is Route.Dm -> "dm:${row.id}"
        Route.Settings -> "settings"
    }

@Composable fun MainShell() {
    val state = LocalState.current
    val engine = LocalEngine.current
    var tab by rememberSaveable { mutableStateOf(Tab.Home) }
    // Tabs are peers: each keeps its own stack, so switching tabs never wipes an open DM or channel.
    val stacks = remember { Tab.entries.associateWith { mutableStateListOf<Route>() } }
    val holder = rememberSaveableStateHolder()
    val stack = stacks.getValue(tab)
    val current = stack.lastOrNull()
    var call by rememberSaveable { mutableStateOf(false) }
    var audioRetry by remember { mutableIntStateOf(0) }
    val incoming = state.activeCall?.let { it.status == "ringing" && it.initiatedBy != state.account?.user?.id } == true
    val inCall = state.activeCall != null || state.voice != null

    fun pop(from: Tab = tab) {
        val list = stacks.getValue(from)
        list.removeLastOrNull()?.let { holder.removeState("${from.name}/${it.stateKey}") }
    }
    val open: (Route) -> Unit = { route ->
        if (stack.lastOrNull().isThread) pop()
        if (stack.lastOrNull() != route) stack.add(route)
    }
    val back: () -> Unit = { pop() }
    val tap by engine.pushTap.collectAsState()
    LaunchedEffect(tap) {
        val pending = tap ?: return@LaunchedEffect
        if (engine.acceptsPush(pending)) {
            val target = runCatching {
                val item = engine.rest("/api/v1/notifications/${pending.notification}").decode<NotificationItem>()
                if (item.id == pending.notification && engine.acceptsPush(pending)) {
                    val destination = engine.alertRoute(item, state.account?.user?.id)
                    if (!item.read && engine.acceptsPush(pending)) {
                        runCatching { engine.mutate(Command.MarkNotificationRead(item.id)) }
                    }
                    destination
                } else null
            }.getOrElse { failure ->
                if (failure is CancellationException) throw failure
                null
            }
            if (engine.pushTap.value == pending && engine.acceptsPush(pending)) {
                tab = Tab.Alerts
                val alerts = stacks.getValue(Tab.Alerts)
                while (alerts.isNotEmpty()) pop(Tab.Alerts)
                if (target != null) alerts.add(target)
            }
        }
        engine.pushTap.compareAndSet(pending, null)
    }
    val openCall: () -> Unit = { call = true }
    val settings: () -> Unit = { if (stack.lastOrNull() != Route.Settings) stack.add(Route.Settings) }
    fun choose(next: Tab) {
        // Re-tapping the active tab pops it to root; other tabs keep their stacks.
        if (next == tab) {
            while (stacks.getValue(tab).isNotEmpty()) pop()
        } else {
            tab = next
        }
    }
    // Back pops the current tab, then returns to Home, then exits from Home root (never to Sign-In).
    BackHandler(enabled = stack.isNotEmpty() || tab != Tab.Home) {
        if (stack.isNotEmpty()) pop() else tab = Tab.Home
    }
    LaunchedEffect(state.audioTarget, audioRetry) { engine.connectAudio(state.audioTarget) }
    LaunchedEffect(inCall) { if (!inCall) call = false }

    CompositionLocalProvider(LocalOpenCall provides openCall) {
        BoxWithConstraints(Modifier.fillMaxSize().background(CanvasDeep)
            .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))) {
            val wide = maxWidth >= 760.dp
            val splitThread = wide && current.isThread
            val parent = if (splitThread) stack.dropLast(1).lastOrNull() else current
            val showTabs = !wide && !current.isThread && current !is Route.Settings
            Row(Modifier.fillMaxSize()) {
                if (wide) {
                    ShellRail(tab, ::choose, settings)
                    VerticalHairline()
                }
                Column(Modifier.weight(1f).fillMaxHeight().statusBarsPadding()
                    .then(if (showTabs) Modifier else Modifier.navigationBarsPadding())) {
                    Box(Modifier.weight(1f).fillMaxWidth()) {
                        Row(Modifier.fillMaxSize()) {
                            val pane = if (splitThread) Modifier.width(320.dp).fillMaxHeight() else Modifier.weight(1f).fillMaxHeight()
                            Column(pane) {
                                if (!parent.isThread) ShellHeader(parent, tab.label, back, settings, showSettings = !wide)
                                Box(Modifier.weight(1f).fillMaxWidth().background(Surface1)) {
                                    // On thread routes the live call lives in the top bar chip, never over the first messages.
                                    val floatsBottom = inCall && !parent.isThread
                                    CompositionLocalProvider(LocalFloatingInset provides if (floatsBottom) 64.dp else 0.dp) {
                                        holder.SaveableStateProvider("${tab.name}/${parent.stateKey}") {
                                            ShellScreen(tab, parent, open, back, openCall)
                                        }
                                    }
                                    if (floatsBottom) VoicePill(state, incoming, openCall,
                                        Modifier.align(Alignment.BottomCenter).padding(bottom = 12.dp))
                                }
                            }
                            if (splitThread) {
                                VerticalHairline()
                                Box(Modifier.weight(1f).fillMaxHeight().background(Surface1)) {
                                    holder.SaveableStateProvider("${tab.name}/${current.stateKey}") {
                                        ShellScreen(tab, current, open, back, openCall)
                                    }
                                }
                            }
                        }
                        // C-1: inline, dismissible error banner pinned under the 56dp top bar.
                        AnimatedErrorBanner(state.error,
                            Modifier.align(Alignment.TopCenter).padding(top = 64.dp, start = 12.dp, end = 12.dp).widthIn(max = 560.dp),
                            dismiss = engine::clearError)
                    }
                    if (showTabs) ShellTabBar(tab, ::choose)
                }
            }
        }
    }

    if (call && inCall) CallSheet(incoming, { call = false }) { audioRetry++ }
}

/** Resolves the other participant's name for a DM call ("{Caller} · 03:12"). */
@Composable private fun callTitle(conversationId: String?): String {
    val engine = LocalEngine.current
    val me = LocalState.current.account?.user?.id
    val title by produceState<String?>(null, conversationId) {
        value = conversationId?.let { id ->
            runCatching {
                engine.call(Command.ListConversations).rows<DmConversationSummary>("conversations").firstOrNull { it.id == id }?.title(me)
            }.getOrNull()
        }
    }
    return title ?: "Call"
}

@Composable private fun liveLabel(state: AppState, incoming: Boolean): String {
    val currentCall = state.activeCall
    val elapsed = rememberElapsed(state.liveSince)
    return when {
        currentCall != null -> {
            val caller = callTitle(currentCall.conversationId)
            when {
                incoming -> if (currentCall.video) "$caller · Video call" else "$caller · Incoming call"
                currentCall.status == "ringing" -> "$caller · Calling…"
                else -> "$caller · $elapsed"
            }
        }
        else -> state.voice?.let { "#${it.name} · $elapsed" }.orEmpty()
    }
}

/** Truthful live indicator: ringing shows a ringing glyph; the green dot means live audio only. */
@Composable private fun LiveIndicator(state: AppState) {
    if (state.activeCall?.status == "ringing") Icon(Icons.Rounded.RingVolume, "Ringing", Modifier.size(16.dp), tint = InkSecondary)
    else if (state.audioConnected) LiveDot()
    else Icon(Icons.Rounded.Sync, "Not connected", Modifier.size(16.dp), tint = InkMuted)
}

@Composable private fun CallSheet(incoming: Boolean, close: () -> Unit, retry: () -> Unit) {
    val state = LocalState.current
    val engine = LocalEngine.current
    val haptics = LocalHapticFeedback.current
    val currentCall = state.activeCall
    val voice = state.voice
    val label = liveLabel(state, incoming)
    Sheet(if (currentCall != null) callTitle(currentCall.conversationId) else voice?.let { "#${it.name}" } ?: "Voice", close) {
        MonolithCard(contentPadding = PaddingValues(16.dp), spacing = 6.dp) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                LiveIndicator(state)
                Text(label, style = KachdType.Mono.copy(fontSize = 14.sp), color = Ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        if (currentCall != null) {
            if (incoming) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Action("Decline", style = KachdButtonStyle.Danger, modifier = Modifier.weight(1f), icon = Icons.Rounded.CallEnd,
                        haptic = HapticFeedbackType.LongPress) {
                        engine.rest("/api/v1/dm-calls/${currentCall.id}/reject", "POST")
                        if (engine.state.value.activeCall?.id == currentCall.id) { engine.setCall(null); close() }
                    }
                    Action("Accept", modifier = Modifier.weight(1f), icon = Icons.Rounded.Call, haptic = HapticFeedbackType.Confirm) {
                        val result = engine.call(Command.AcceptDmCall(currentCall.id))
                        if (engine.state.value.activeCall?.id == currentCall.id) {
                            engine.setCall(((result as? JsonObject)?.get("activeCall") ?: result).decode<DmCallInfo>())
                        }
                    }
                }
            } else {
                CallAudio(retry)
                KachdButton("End Call", {
                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    if (engine.state.value.activeCall?.id == currentCall.id) {
                        engine.setCall(null)
                        close()
                        engine.action { engine.mutate(Command.EndDmCall(currentCall.id)) }
                    }
                }, Modifier.fillMaxWidth(), KachdButtonStyle.Danger, icon = Icons.Rounded.CallEnd)
                ConnectedGallery()
            }
        } else if (voice != null) {
            CallAudio(retry)
            KachdButton("Leave Voice", {
                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                engine.action {
                    if (engine.state.value.voice?.id == voice.id) engine.toggleVoiceChannel(voice)
                    close()
                }
            }, Modifier.fillMaxWidth(), KachdButtonStyle.Danger, icon = Icons.Rounded.CallEnd)
            ConnectedGallery()
            Eyebrow("In voice", inset = 0.dp)
            Loaded(fetch = { engine.rest("/api/v1/voice/${voice.id}/participants").rows<VoiceParticipant>("participants") }) { participants ->
                Column {
                    participants.forEachIndexed { index, member ->
                        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            PresenceAvatar(member.displayName, 32.dp, true, ring = Surface2)
                            Text(member.displayName, Modifier.weight(1f), style = KachdType.BodyStrong, maxLines = 1,
                                overflow = TextOverflow.Ellipsis)
                            if (member.deafened) Icon(Icons.Rounded.HeadsetOff, "Deafened", Modifier.size(18.dp), tint = InkMuted)
                            Icon(if (member.muted) Icons.Rounded.MicOff else Icons.Rounded.Mic,
                                if (member.muted) "Muted" else "Speaking", Modifier.size(18.dp),
                                tint = if (member.muted) InkMuted else StatusOnline)
                        }
                        if (index < participants.lastIndex) HairlineDivider(start = 44.dp)
                    }
                }
            }
        }
    }
}

/** Floating live LiveKit return pill for list screens: "{Caller} · 03:12" / "#voice · 03:12". */
@Composable private fun VoicePill(state: AppState, incoming: Boolean, onClick: () -> Unit, modifier: Modifier) {
    val label = liveLabel(state, incoming)
    Surface(onClick = onClick, modifier = modifier, shape = CircleShape, color = Surface3, contentColor = Ink,
        border = BorderStroke(1.dp, HairlineStrong)) {
        Row(Modifier.height(40.dp).padding(start = 8.dp, end = 14.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            LiveIndicator(state)
            CaptureBadge()
            Text(label, style = KachdType.Mono.copy(fontSize = 13.sp, fontWeight = FontWeight.Medium), maxLines = 1,
                overflow = TextOverflow.Ellipsis, modifier = Modifier.widthIn(max = 240.dp))
            if (state.deafened) Icon(Icons.Rounded.HeadsetOff, "Deafened", Modifier.size(16.dp), tint = InkSecondary)
            Icon(if (state.microphoneOn) Icons.Rounded.Mic else Icons.Rounded.MicOff,
                if (state.microphoneOn) "Microphone on" else "Microphone muted", Modifier.size(16.dp), tint = InkSecondary)
        }
    }
}

/** 32dp trailing chip in thread top bars while a call or voice session is live (C-6). */
@Composable fun ActiveCallChip() {
    val state = LocalState.current
    val openCall = LocalOpenCall.current
    if (state.activeCall == null && state.voice == null) return
    val ringing = state.activeCall?.status == "ringing"
    val elapsed = rememberElapsed(state.liveSince)
    Surface(onClick = openCall, shape = CircleShape, color = Surface3, contentColor = Ink, border = BorderStroke(1.dp, Hairline),
        modifier = Modifier.padding(horizontal = 4.dp).semantics { contentDescription = if (ringing) "Call ringing" else "Return to call, $elapsed" }) {
        Row(Modifier.height(32.dp).padding(horizontal = 10.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            CaptureBadge()
            if (ringing) Icon(Icons.Rounded.RingVolume, null, Modifier.size(16.dp), tint = InkSecondary)
            else if (state.audioConnected) Icon(Icons.Rounded.GraphicEq, null, Modifier.size(16.dp), tint = StatusOnline)
            else Icon(Icons.Rounded.Sync, "Not connected", Modifier.size(16.dp), tint = InkMuted)
            Text(if (ringing) "Ringing" else elapsed, style = KachdType.MonoXs, color = Ink, maxLines = 1)
        }
    }
}

@Composable private fun ShellHeader(current: Route?, tab: String, back: () -> Unit, settings: () -> Unit, showSettings: Boolean) {
    val account = LocalState.current.account
    Column(Modifier.fillMaxWidth().background(CanvasDeep)) {
        Row(Modifier.fillMaxWidth().height(56.dp).padding(start = if (current == null) 16.dp else 4.dp, end = 8.dp),
            verticalAlignment = Alignment.CenterVertically) {
            if (current != null) IconButton(back) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Back", tint = Ink) }
            Column(Modifier.weight(1f)) {
                Text(current?.title ?: tab, style = if (current == null) KachdType.Headline else KachdType.Title,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (current is Route.Community) Text(countLabel(current.row.memberCount, "member"),
                    style = KachdType.Mono, color = InkMuted, maxLines = 1)
            }
            if (current == null && showSettings && account != null) {
                Box(Modifier.size(48.dp).clip(CircleShape).clickable(onClickLabel = "Settings", onClick = settings)
                    .semantics { contentDescription = "Settings" }, contentAlignment = Alignment.Center) {
                    PresenceAvatar(account.user.displayName, 30.dp, account.user.status == "online", ring = CanvasDeep)
                }
            }
        }
        HairlineDivider()
    }
}

/** 5-tab obsidian bottom bar: hairline top edge, indigo active state, no Material indicator pill. */
@Composable private fun ShellTabBar(tab: Tab, choose: (Tab) -> Unit) {
    val haptics = LocalHapticFeedback.current
    Column(Modifier.fillMaxWidth().background(CanvasDeep).navigationBarsPadding()) {
        HairlineDivider()
        Row(Modifier.fillMaxWidth().height(56.dp).selectableGroup()) {
            Tab.entries.forEach { item ->
                val active = item == tab
                val tint by animateColorAsState(if (active) Primary else InkMuted, tween(120), label = "tabTint")
                Column(
                    Modifier.weight(1f).fillMaxHeight().selectable(selected = active, role = Role.Tab) {
                        if (!active) haptics.performHapticFeedback(HapticFeedbackType.SegmentTick)
                        choose(item)
                    },
                    verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(item.icon, null, Modifier.size(22.dp), tint = tint)
                    Spacer(Modifier.height(3.dp))
                    Text(item.label, style = KachdType.Caption.copy(fontSize = 11.sp, fontWeight = FontWeight.Medium), color = tint,
                        maxLines = 1)
                }
            }
        }
    }
}

/** Tablet / foldable rail: canvas-deep, surface-3 active tile with a 3x18 indigo pip. */
@Composable private fun ShellRail(tab: Tab, choose: (Tab) -> Unit, settings: () -> Unit) {
    val account = LocalState.current.account
    Column(Modifier.width(72.dp).fillMaxHeight().background(CanvasDeep).statusBarsPadding().navigationBarsPadding()
        .padding(vertical = 12.dp).selectableGroup(), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Image(painterResource(R.drawable.kachd_logo), "Kachd", Modifier.size(32.dp).clip(ShapeMd))
        HairlineDivider(Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
        Tab.entries.forEach { item ->
            val active = item == tab
            Box(Modifier.size(56.dp, 52.dp).selectable(selected = active, role = Role.Tab) { choose(item) },
                contentAlignment = Alignment.Center) {
                if (active) Box(Modifier.align(Alignment.CenterStart).size(3.dp, 18.dp).background(Primary, ShapeXs))
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(Modifier.size(36.dp).clip(ShapeMd).background(if (active) Surface3 else CanvasDeep),
                        contentAlignment = Alignment.Center) {
                        Icon(item.icon, null, Modifier.size(20.dp), tint = if (active) Primary else InkMuted)
                    }
                    Text(item.label, style = KachdType.MonoXs, color = if (active) Ink else InkMuted, maxLines = 1)
                }
            }
        }
        Spacer(Modifier.weight(1f))
        if (account != null) Box(Modifier.size(48.dp).clip(CircleShape).clickable(onClickLabel = "Settings", onClick = settings)
            .semantics { contentDescription = "Settings" }, contentAlignment = Alignment.Center) {
            PresenceAvatar(account.user.displayName, 32.dp, account.user.status == "online", ring = CanvasDeep)
        }
    }
}

@Composable private fun ShellScreen(tab: Tab, current: Route?, open: (Route) -> Unit, back: () -> Unit, openCall: () -> Unit) {
    when (current) {
        is Route.Community -> ChannelsScreen(current.row, open, back)
        is Route.Channel -> ChannelThreadScreen(current, back, openCall)
        is Route.Dm -> DmThreadScreen(current.row, back, openCall)
        Route.Settings -> SettingsScreen()
        null -> when (tab) {
            Tab.Home -> HomeScreen(open)
            Tab.Messages -> MessagesScreen(open)
            Tab.Communities -> CommunitiesScreen(open)
            Tab.Vault -> VaultScreen()
            Tab.Alerts -> NotificationsScreen(open)
        }
    }
}

@Composable private fun ConnectedGallery() {
    val media by LocalEngine.current.video.collectAsState()
    media?.let { key(it) { VideoGallery(it) } }
}

@Composable private fun CallAudio(retry: () -> Unit) {
    val state = LocalState.current
    val engine = LocalEngine.current
    val context = LocalContext.current
    val haptics = LocalHapticFeedback.current
    val media by engine.video.collectAsState()
    var requested by remember(media) { mutableStateOf<CallVideo?>(null) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val session = requested ?: return@rememberLauncherForActivityResult
        requested = null
        if (granted) engine.action { engine.setMicrophone(session, true) }
        else session.message("Allow microphone access in Settings to speak.")
    }
    when {
        state.audioConnected -> Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            KachdButton(
                if (state.microphoneOn) "Mute" else "Unmute",
                {
                    haptics.performHapticFeedback(if (state.microphoneOn) HapticFeedbackType.ToggleOff else HapticFeedbackType.ToggleOn)
                    if (state.microphoneOn || context.checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                        media?.let { session -> engine.action { engine.setMicrophone(session, !state.microphoneOn) } }
                    } else {
                        requested = media
                        permission.launch(Manifest.permission.RECORD_AUDIO)
                    }
                },
                Modifier.weight(1f), KachdButtonStyle.Secondary, enabled = !state.deafened,
                icon = if (state.microphoneOn) Icons.Rounded.MicOff else Icons.Rounded.Mic,
            )
            KachdButton(
                if (state.deafened) "Undeafen" else "Deafen",
                {
                    haptics.performHapticFeedback(if (state.deafened) HapticFeedbackType.ToggleOn else HapticFeedbackType.ToggleOff)
                    media?.let { session -> engine.action { engine.setDeafened(session, !state.deafened) } }
                },
                Modifier.weight(1f), KachdButtonStyle.Secondary,
                icon = if (state.deafened) Icons.Rounded.Headset else Icons.Rounded.HeadsetOff,
            )
        }
        state.audioError != null -> ErrorBanner(state.audioError, retry)
        else -> Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Connecting…", style = KachdType.Caption, color = InkMuted)
            LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp), color = Primary, trackColor = Surface3)
        }
    }
    if (state.audioConnected) media?.let { key(it) { CallVideoView(it) } }
}
