package com.kachd.app.ui

import android.app.TimePickerDialog
import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import com.kachd.app.Push
import android.content.ClipData
import android.os.Build
import android.text.format.DateFormat
import android.widget.Toast
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.autofill.ContentType
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import com.kachd.app.rust.*
import java.net.URI
import java.util.Locale

/** Presence picker labels → server status values. */
private val Presence = listOf("Online" to "online", "Idle" to "idle", "Do Not Disturb" to "dnd", "Invisible" to "offline")

@Composable fun SettingsScreen() {
    val engine = LocalEngine.current
    val state = LocalState.current
    val haptics = LocalHapticFeedback.current
    val account = state.account ?: return
    val user = account.user
    var name by remember(user.displayName) { mutableStateOf(user.displayName) }
    var bio by remember(user.bio) { mutableStateOf(user.bio.orEmpty()) }
    var customStatus by remember(user.customStatus) { mutableStateOf(user.customStatus.orEmpty()) }
    var confirm by remember { mutableStateOf("") }
    var enrolling by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf(false) }
    var revoke by remember { mutableStateOf<DeviceSessionInfo?>(null) }
    val host = remember(state.origin) { runCatching { URI(state.origin).host }.getOrNull() ?: state.origin }
    suspend fun patchProfile(request: UpdateProfileRequest) {
        engine.rest("/api/v1/account/profile", "PATCH", wire.encodeToString(request))
        engine.reloadProfile()
    }
    Page(spacing = 8.dp) {
        MonolithCard(contentPadding = PaddingValues(16.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
                PresenceAvatar(user.displayName, 52.dp, user.status == "online", ring = Surface2)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(user.displayName, style = KachdType.Title, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text("@${user.username}", style = KachdType.Mono, color = InkSecondary)
                    user.customStatus?.takeIf { it.isNotBlank() }?.let {
                        Text(it, style = KachdType.Caption, color = InkMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
                if (user.isInstanceOwner) StatusPill("Owner", Icons.Rounded.Shield)
            }
        }

        SettingsGroup("Account") {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Status", style = KachdType.Caption, color = InkSecondary)
                Chips(Presence.map { it.first }, Presence.firstOrNull { it.second == user.status }?.first ?: "Online") { label ->
                    val value = Presence.first { it.first == label }.second
                    if (value != user.status) {
                        haptics.performHapticFeedback(HapticFeedbackType.SegmentTick)
                        engine.action { patchProfile(UpdateProfileRequest(status = value)) }
                    }
                }
                Field("Custom status", customStatus, { customStatus = it.take(128) }, placeholder = "What’s happening?",
                    keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
                Field("Display name", name, { name = it }, keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Words))
                Field("Bio", bio, { bio = it }, placeholder = "A line about you", singleLine = false,
                    keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
                Action("Save Profile",
                    name.isNotBlank() && (name != user.displayName || bio != user.bio.orEmpty() || customStatus != user.customStatus.orEmpty()),
                    modifier = Modifier.fillMaxWidth(), compact = true, haptic = HapticFeedbackType.Confirm) {
                    patchProfile(UpdateProfileRequest(displayName = name.trim(), bio = bio, customStatus = customStatus.trim()))
                }
            }
            GroupDivider()
            GroupRow("Change Password", Icons.Rounded.Password, onClick = { password = true }) {
                Icon(Icons.Rounded.ChevronRight, null, Modifier.size(18.dp), tint = InkMuted)
            }
        }

        SettingsGroup("Privacy & security") { PrivacySection { enrolling = true } }

        SettingsGroup("Active sessions") {
            Loaded(fetch = { engine.rest("/api/v1/account/devices").rows<DeviceSessionInfo>("devices") },
                skeleton = { SkeletonRow(avatar = false) }) { devices ->
                if (devices.isEmpty()) GroupRow("No active sessions", Icons.Rounded.Devices)
                devices.forEachIndexed { index, device ->
                    GroupRow(device.deviceName, Icons.Rounded.Devices,
                        if (device.current) "This device" else "${device.platform} · ${formatRelative(device.lastSeenAt)}", mono = !device.current) {
                        if (device.current) StatusPill("Current", tint = StatusOnline)
                        else KachdButton("Revoke", { revoke = device }, style = KachdButtonStyle.Ghost, compact = true)
                    }
                    if (index < devices.lastIndex) GroupDivider()
                }
            }
        }

        SettingsGroup("Notifications") {
            PushPreferences()
            GroupDivider()
            NotificationPreferences()
        }

        SettingsGroup("Server") {
            GroupRow(account.instanceName, Icons.Rounded.Dns, if (state.realtimeConnected) host else "$host · Connecting…", mono = true) {
                LiveDot(if (state.realtimeConnected) StatusOnline else InkMuted, 6.dp)
            }
            GroupDivider()
            GroupRow("Switch Server", Icons.Rounded.SwapHoriz, onClick = { confirm = "Switch server" }) {
                Icon(Icons.Rounded.ChevronRight, null, Modifier.size(18.dp), tint = InkMuted)
            }
        }

        Spacer(Modifier.height(8.dp))
        KachdButton("Sign Out", { confirm = "Sign out" }, Modifier.fillMaxWidth(), KachdButtonStyle.Danger,
            icon = Icons.AutoMirrored.Rounded.Logout)
    }
    if (confirm.isNotEmpty()) KachdDialog(
        title = "$confirm?",
        text = "This removes your sign-in token from this device and asks ${state.origin} to revoke the session.",
        onDismiss = { confirm = "" },
        confirm = {
            Action(if (confirm == "Switch server") "Sign Out and Choose Server" else "Sign Out", style = KachdButtonStyle.Danger,
                compact = true) { engine.signOut(chooseServer = confirm == "Switch server") }
        },
    )
    if (enrolling) MlsEnrollmentSheet { enrolling = false }
    if (password) ChangePasswordSheet { password = false }
    revoke?.let { device ->
        KachdDialog("Revoke this session?", "${device.deviceName} will be signed out.", onDismiss = { revoke = null },
            confirmLabel = "Revoke Session", danger = true, onConfirm = {
                revoke = null
                engine.action { engine.rest("/api/v1/account/devices/${device.id}", "DELETE"); engine.refresh() }
            })
    }
}

/** Honest OpenMLS state: Ready / Not set up / Unavailable, device id, key packages, inbox sync and trusted devices. */
@Composable private fun PrivacySection(enroll: () -> Unit) {
    val engine = LocalEngine.current
    val capabilities = LocalState.current.account?.capabilities
    val clipboard = LocalClipboard.current
    val haptics = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    if (capabilities?.mlsDms != true) {
        GroupRow("Private messaging", Icons.Rounded.Lock, "Unavailable") { StatusPill("Unavailable") }
        return
    }
    Loaded(fetch = { engine.call(Command.MlsStatus).decode<MlsStatusSummary>() }, skeleton = { SkeletonRow(avatar = false) }) { status ->
        val label = privateMessagingState(status, capabilities)
        GroupRow("Private messaging", if (status.enrolled) Icons.Rounded.VerifiedUser else Icons.Rounded.Lock, label, tint = Ink) {
            StatusPill(label, tint = if (status.enrolled) StatusEncrypted else InkMuted)
        }
        if (!status.enrolled) {
            GroupDivider()
            Box(Modifier.padding(16.dp)) {
                KachdPrimaryButton("Set Up This Device", enroll, Modifier.fillMaxWidth(), compact = true)
            }
            return@Loaded
        }
        status.deviceId?.let { id ->
            GroupDivider()
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("DEVICE ID", Modifier.weight(1f), style = KachdType.Eyebrow, color = InkMuted)
                    IconAction("Copy device ID", Icons.Rounded.ContentCopy, tint = InkMuted) {
                        scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("Device ID", id))) }
                        haptics.performHapticFeedback(HapticFeedbackType.Confirm)
                    }
                }
                SunkenWell { SelectionContainer { Text(id, style = KachdType.Mono, color = InkSecondary) } }
            }
        }
        GroupDivider()
        GroupRow("Key packages", Icons.Rounded.Inventory2,
            "${status.keyPackagesRemaining} remaining · ${countLabel(status.activeGroupCount.toLong(), "active group")}", mono = true)
        GroupDivider()
        Box(Modifier.padding(16.dp)) {
            Action("Sync Inbox", style = KachdButtonStyle.Secondary, modifier = Modifier.fillMaxWidth(),
                icon = Icons.Rounded.Sync, compact = true, haptic = HapticFeedbackType.Confirm) {
                engine.syncPrivateInbox()
                engine.platformCall("mls_refresh_status")
                engine.refresh()
            }
        }
        GroupDivider()
        Text("TRUSTED DEVICES", Modifier.padding(start = 16.dp, top = 14.dp, bottom = 2.dp), style = KachdType.Eyebrow, color = InkMuted)
        Loaded(fetch = { engine.rest("/api/secure/v1/device-lists").decode<DeviceListView>() }, skeleton = { SkeletonRow(avatar = false) }) { list ->
            if (list.devices.isEmpty()) GroupRow("No trusted devices", Icons.Rounded.PhonelinkLock)
            list.devices.forEachIndexed { index, device ->
                GroupRow(device.deviceName.ifBlank { device.platform }, Icons.Rounded.PhonelinkLock,
                    "${device.platform} · ${formatRelative(device.createdAt)}", mono = true) {
                    when {
                        device.deviceId == status.deviceId -> StatusPill("This device", tint = StatusEncrypted)
                        device.status != "active" -> StatusPill(device.status.replaceFirstChar { it.titlecase(Locale.getDefault()) })
                    }
                }
                if (index < list.devices.lastIndex) GroupDivider()
            }
            list.version?.let {
                Text("Signed list v$it", Modifier.padding(start = 16.dp, bottom = 12.dp), style = KachdType.MonoXs, color = InkMuted)
            }
        }
    }
}

@Composable private fun PushPreferences() {
    val engine = LocalEngine.current
    val context = LocalContext.current
    val status by Push.status.collectAsState()
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        engine.syncPush(true)
    }
    ToggleRow("Push notifications", status.enabled, status.detail, enabled = status.available) { enable ->
        if (enable && Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            permission.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else engine.syncPush(enable)
    }
    if (status.enabled && !Push.permitted()) {
        TextButton(onClick = {
            context.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName))
        }) { Text("Android notification settings") }
    }
    if (status.retry) TextButton(onClick = { engine.syncPush() }) { Text("Retry") }
}

/** Notification preferences save optimistically on every change (no Save button), reverting on failure. */
@Composable private fun NotificationPreferences() {
    val engine = LocalEngine.current
    val context = LocalContext.current
    Loaded(fetch = { engine.call(Command.GetAccountSettings).decode<AccountSettings>() },
        skeleton = { SkeletonRow(avatar = false) }) { current ->
        var value by remember(current) { mutableStateOf(current) }
        fun save(next: AccountSettings) {
            val previous = value
            value = next
            engine.action {
                try { engine.call(Command.UpdateAccountSettings(next)) }
                catch (e: CancellationException) { throw e }
                catch (e: Exception) { value = previous; throw e }
            }
        }
        fun pickTime(stamp: String?, fallback: String, update: (String) -> Unit) {
            val (hour, minute) = (stamp ?: fallback).split(":").let { parts ->
                (parts.getOrNull(0)?.toIntOrNull() ?: 22) to (parts.getOrNull(1)?.toIntOrNull() ?: 0)
            }
            TimePickerDialog(context, { _, h, m -> update(String.format(Locale.ROOT, "%02d:%02d", h, m)) }, hour, minute,
                DateFormat.is24HourFormat(context)).show()
        }
        ToggleRow("Direct messages", value.notifyDms) { save(value.copy(notifyDms = it)) }
        GroupDivider()
        ToggleRow("Mentions", value.notifyMentions) { save(value.copy(notifyMentions = it)) }
        GroupDivider()
        ToggleRow("Replies", value.notifyReplies) { save(value.copy(notifyReplies = it)) }
        GroupDivider()
        ToggleRow("Invites", value.notifyInvites) { save(value.copy(notifyInvites = it)) }
        GroupDivider()
        ToggleRow("Friend requests", value.notifyFriendRequests) { save(value.copy(notifyFriendRequests = it)) }
        GroupDivider()
        ToggleRow("Calls", value.notifyCalls) { save(value.copy(notifyCalls = it)) }
        GroupDivider()
        ToggleRow("Quiet hours", value.quietHoursEnabled) {
            save(value.copy(quietHoursEnabled = it,
                quietHoursStart = value.quietHoursStart ?: "22:00", quietHoursEnd = value.quietHoursEnd ?: "07:00"))
        }
        if (value.quietHoursEnabled) {
            GroupDivider()
            GroupRow("Starts", Icons.Rounded.Bedtime, onClick = {
                pickTime(value.quietHoursStart, "22:00") { save(value.copy(quietHoursStart = it)) }
            }) { Text(value.quietHoursStart ?: "22:00", style = KachdType.Mono, color = Ink) }
            GroupDivider()
            GroupRow("Ends", Icons.Rounded.WbSunny, onClick = {
                pickTime(value.quietHoursEnd, "07:00") { save(value.copy(quietHoursEnd = it)) }
            }) { Text(value.quietHoursEnd ?: "07:00", style = KachdType.Mono, color = Ink) }
        }
    }
}

@Composable private fun ChangePasswordSheet(close: () -> Unit) {
    val engine = LocalEngine.current
    val context = LocalContext.current
    var current by remember { mutableStateOf("") }
    var next by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    val mismatch = repeat.isNotEmpty() && repeat != next
    Sheet("Change Password", close) {
        Field("Current password", current, { current = it }, visual = PasswordVisualTransformation(),
            keyboard = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next, autoCorrectEnabled = false),
            autofill = ContentType.Password)
        Field("New password", next, { next = it }, visual = PasswordVisualTransformation(),
            keyboard = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next, autoCorrectEnabled = false),
            autofill = ContentType.NewPassword)
        Field("Confirm new password", repeat, { repeat = it }, visual = PasswordVisualTransformation(),
            keyboard = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done, autoCorrectEnabled = false),
            autofill = ContentType.NewPassword)
        if (mismatch) Text("Passwords don’t match.", style = KachdType.Caption, color = StatusDanger)
        Action("Change Password", current.isNotEmpty() && next.length >= 8 && next == repeat, modifier = Modifier.fillMaxWidth(),
            haptic = HapticFeedbackType.Confirm) {
            engine.rest("/api/v1/account/password", "POST", wire.encodeToString(ChangePasswordRequest(current, next)))
            Toast.makeText(context, "Password changed", Toast.LENGTH_SHORT).show()
            close()
        }
    }
}

/**
 * Set up private messaging. The Rust core enrolls the device against a signed server challenge in one step and
 * returns `stage = enrolled`; there is no email-code or recovery-phrase stage on this platform.
 */
@Composable fun MlsEnrollmentSheet(close: () -> Unit) {
    val engine = LocalEngine.current
    val haptics = LocalHapticFeedback.current
    var loading by remember { mutableStateOf(true) }
    var failure by remember { mutableStateOf<String?>(null) }
    var attempt by remember { mutableIntStateOf(0) }
    LaunchedEffect(attempt) {
        loading = true; failure = null
        try {
            val next = engine.call(Command.MlsEnrollDevice(Build.MODEL.take(80), "android")).jsonObject
            if (next["stage"]?.jsonPrimitive?.contentOrNull == "enrolled") {
                haptics.performHapticFeedback(HapticFeedbackType.Confirm)
                engine.refresh()
                close()
            } else failure = "This server asked for a setup step this app doesn’t support yet."
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) { failure = e.localizedMessage ?: "Couldn’t set up this device." }
        finally { loading = false }
    }
    Sheet("Set up private messaging", close, detents = true) {
        if (loading) {
            Text("Setting up this device…", style = KachdType.BodySm, color = InkSecondary)
            LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp), color = Primary, trackColor = Surface3)
        }
        failure?.let { ErrorBanner(it, if (!loading) ({ attempt++ }) else null) }
    }
}
