package com.kachd.app.ui

import android.os.Build
import androidx.browser.customtabs.CustomTabColorSchemeParams
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.autofill.ContentType
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import com.kachd.app.BuildConfig
import com.kachd.app.R
import com.kachd.app.rust.*
import kotlinx.coroutines.*
import java.net.URI

@Composable fun SignInScreen() {
    val engine = LocalEngine.current
    val initial = LocalState.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var server by remember { mutableStateOf(initial.origin) }
    var choosing by remember { mutableStateOf(initial.choosingServer || initial.origin.isBlank()) }
    var probe by remember { mutableStateOf(initial.origin.takeUnless { choosing }) }
    var attempt by remember { mutableIntStateOf(0) }
    var descriptor by remember { mutableStateOf<InstanceDescriptor?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var probing by remember { mutableStateOf(probe != null) }
    var busy by remember { mutableStateOf(false) }
    var mode by remember { mutableStateOf("Sign In") }
    var user by remember { mutableStateOf("") }
    var invite by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    val darkTab = remember {
        CustomTabsIntent.Builder()
            .setColorScheme(CustomTabsIntent.COLOR_SCHEME_DARK)
            .setDefaultColorSchemeParams(CustomTabColorSchemeParams.Builder().setToolbarColor(0xFF08090B.toInt())
                .setNavigationBarColor(0xFF08090B.toInt()).build())
            .setColorSchemeParams(CustomTabsIntent.COLOR_SCHEME_DARK, CustomTabColorSchemeParams.Builder()
                .setToolbarColor(0xFF08090B.toInt()).setNavigationBarColor(0xFF08090B.toInt()).build())
            .build()
    }

    fun connect(input: String) {
        engine.cancelHandoff()
        server = input
        choosing = false
        descriptor = null
        mode = "Sign In"
        password = ""
        invite = ""
        error = null
        probe = input
        attempt++
    }

    LaunchedEffect(probe, attempt) {
        val target = probe
        if (target == null) { probing = false; return@LaunchedEffect }
        probing = true
        try { descriptor = engine.discover(target) }
        catch (e: CancellationException) { throw e }
        catch (e: Exception) { error = e.localizedMessage; choosing = true }
        finally { probing = false }
    }
    fun submit(work: suspend () -> Unit) {
        busy = true
        error = null
        scope.launch {
            try { work() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { error = e.localizedMessage }
            finally { busy = false }
        }
    }

    // Obsidian backdrop: canvas center fading into the canvas-deep vignette. No mesh, no glow.
    Box(
        Modifier.fillMaxSize().drawBehind {
            drawRect(Brush.radialGradient(listOf(Canvas, CanvasDeep), center = center, radius = size.maxDimension * 0.62f))
        }.safeDrawingPadding().imePadding(),
        contentAlignment = Alignment.Center,
    ) {
        Column(Modifier.widthIn(max = 400.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            // Global errors (e.g. sign-out revocation failures) render inline above the card, never as a modal.
            AnimatedErrorBanner(initial.error, dismiss = engine::clearError)
            MonolithCard(contentPadding = PaddingValues(24.dp), spacing = 16.dp) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Image(painterResource(R.drawable.kachd_logo), null, Modifier.size(44.dp).clip(ShapeLg))
                    Text("Kachd", style = KachdType.Display.copy(fontSize = 24.sp, lineHeight = 28.sp, letterSpacing = (-0.03).em))
                }
                if (choosing) {
                    Field("Server", server, { server = it }, mono = true, placeholder = "api.kachd.com",
                        keyboard = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Go, autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None),
                        actions = KeyboardActions(onGo = { if (server.isNotBlank()) connect(server) }))
                    val recents = engine.recentOrigins.filter { it != KachdEngine.LOCAL_ORIGIN }
                    if (BuildConfig.DEBUG || recents.isNotEmpty()) {
                        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (BuildConfig.DEBUG) ServerChoice("Local server") { connect(KachdEngine.LOCAL_ORIGIN) }
                            recents.forEach { recent -> ServerChoice(URI(recent).host ?: recent) { connect(recent) } }
                        }
                    }
                    KachdInverseButton("Connect", { connect(server) }, Modifier.fillMaxWidth(), enabled = server.isNotBlank())
                } else {
                    val host = probe?.let { runCatching { URI(KachdEngine.canonical(it)).host }.getOrNull() }
                    val label = host ?: descriptor?.instanceName?.ifBlank { null } ?: server
                    ServerChip(label, live = descriptor != null, enabled = !busy) {
                        engine.cancelHandoff()
                        choosing = true; probe = null; descriptor = null; password = ""; error = null
                    }
                }
                if (probing) LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp), color = Primary, trackColor = Surface3)
                descriptor?.takeUnless { choosing }?.let { info ->
                    val base = KachdEngine.canonical(info.canonicalOrigin)
                    val registering = mode == "Create Account"
                    val inviteRequired = info.registrationMode in listOf("invite", "invite_only")
                    val ready = user.isNotBlank() && password.isNotEmpty() &&
                        (!registering || (email.isNotBlank() && (!inviteRequired || invite.isNotBlank())))
                    fun signIn() = submit {
                        val deviceName = listOf(Build.MANUFACTURER, Build.MODEL)
                            .map { it.trim() }.filter { it.isNotEmpty() }.distinct().joinToString(" ").take(80)
                            .ifBlank { "Android device" }
                        val command = if (registering) {
                            Command.Register(RegisterRequest(email.trim(), user.trim(), password = password,
                                inviteCode = invite.trim().ifBlank { null }, deviceName = deviceName, platform = "android"))
                        } else Command.Login(LoginRequest(user.trim(), password, deviceName = deviceName, platform = "android"))
                        engine.cancelHandoff()
                        engine.login(command, base)
                    }
                    if (info.localAuthEnabled) {
                        if (info.registrationMode !in listOf("closed", "disabled")) {
                            KachdSegmentedControl(listOf("Sign In", "Create Account"), mode, { mode = it }, enabled = !busy)
                        }
                        Field(if (registering) "Username" else "Username or email", user, { user = it }, !busy,
                            keyboard = KeyboardOptions(keyboardType = if (registering) KeyboardType.Ascii else KeyboardType.Email,
                                imeAction = ImeAction.Next, autoCorrectEnabled = false, capitalization = KeyboardCapitalization.None),
                            autofill = if (registering) ContentType.NewUsername else ContentType.Username)
                        if (registering) {
                            Field("Email", email, { email = it }, !busy,
                                keyboard = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Next,
                                    autoCorrectEnabled = false, capitalization = KeyboardCapitalization.None),
                                autofill = ContentType.EmailAddress)
                            if (inviteRequired) Field("Invite code", invite, { invite = it }, !busy, mono = true,
                                keyboard = KeyboardOptions(imeAction = ImeAction.Next, autoCorrectEnabled = false))
                        }
                        Field("Password", password, { password = it }, !busy, PasswordVisualTransformation(),
                            keyboard = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done,
                                autoCorrectEnabled = false),
                            actions = KeyboardActions(onDone = { if (ready && !busy) signIn() }),
                            autofill = if (registering) ContentType.NewPassword else ContentType.Password)
                        KachdInverseButton(
                            if (registering) "Create Account" else "Sign In", { signIn() },
                            Modifier.fillMaxWidth(), busy = busy, enabled = ready,
                        )
                    }
                    if (info.oidcEnabled) KachdSecondaryButton(
                        "Continue with Single Sign-On",
                        { submit { darkTab.launchUrl(context, engine.startOidc(base)) } },
                        Modifier.fillMaxWidth(), enabled = !busy, icon = Icons.Rounded.Key,
                    )
                    if (!info.localAuthEnabled && !info.oidcEnabled) {
                        Text("This server has no native sign-in method enabled.", style = KachdType.BodySm, color = InkSecondary)
                    }
                }
                error?.let { ErrorBanner(it, dismiss = { error = null }) }
                HairlineDivider()
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.Top) {
                    Icon(Icons.Rounded.Lock, null, Modifier.padding(top = 2.dp).size(12.dp), tint = StatusEncrypted)
                    Text("OpenMLS E2EE private DMs · Self-hostable Rust servers.", style = KachdType.Caption, color = InkMuted)
                }
            }
        }
    }
}

/** Surface-3 server selector row: live indicator, mono origin, Switch ghost action. */
@Composable private fun ServerChip(host: String, live: Boolean, enabled: Boolean, switch: () -> Unit) {
    Row(Modifier.fillMaxWidth().clip(ShapeMd).background(Surface3).border(1.dp, Hairline, ShapeMd).heightIn(min = 44.dp)
        .padding(start = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        LiveDot(if (live) StatusOnline else InkMuted, 6.dp)
        Text(host, Modifier.weight(1f), style = KachdType.Mono.copy(fontSize = 13.sp), color = Ink, maxLines = 1,
            overflow = TextOverflow.Ellipsis)
        TextButton(switch, enabled = enabled, shape = ShapeSm) {
            Text("Switch", style = KachdType.Button.copy(fontWeight = FontWeight.Medium), color = if (enabled) PrimaryHover else InkDisabled)
        }
    }
}

@Composable private fun ServerChoice(label: String, pick: () -> Unit) {
    Surface(onClick = pick, shape = ShapeSm, color = Canvas, contentColor = InkSecondary, border = BorderStroke(1.dp, Hairline)) {
        Text(label, Modifier.padding(horizontal = 10.dp, vertical = 7.dp), style = KachdType.Mono, maxLines = 1)
    }
}
