package com.kachd.app.ui

import android.provider.Settings
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.*
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.*
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.pulltorefresh.PullToRefreshDefaults
import androidx.compose.material3.pulltorefresh.rememberPullToRefreshState
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.autofill.ContentType
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.contentType
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.*
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.*
import com.kachd.app.R
import com.kachd.app.rust.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.time.format.TextStyle as DateTextStyle
import java.util.Locale

// ---------------------------------------------------------------------------------------------
// Obsidian Craft v2.0 tokens (DESIGN.md is the single source of truth)
// ---------------------------------------------------------------------------------------------

// 5-step obsidian surface ladder. Elevation comes from surface lift + hairlines, never shadows.
val CanvasDeep = Color(0xFF08090B)
val Canvas = Color(0xFF0C0D10)
val Surface1 = Color(0xFF111216)
val Surface2 = Color(0xFF16181D)
val Surface3 = Color(0xFF1E2028)
val Surface4 = Color(0xFF262934)

// One cool-white alpha hairline family.
val Hairline = Color.White.copy(alpha = 0.07f)
val HairlineTop = Color.White.copy(alpha = 0.12f)
val HairlineStrong = Color.White.copy(alpha = 0.16f)

// Single locked brand accent: Kachd Indigo.
val Primary = Color(0xFF5E6AD2)
val PrimaryHover = Color(0xFF7480E8)
val PrimaryPressed = Color(0xFF4B56BA)
val PrimaryTint = Color(0xFF5E6AD2).copy(alpha = 0.14f)
val PrimaryTintStrong = Color(0xFF5E6AD2).copy(alpha = 0.24f)
val OnPrimary = Color(0xFFFFFFFF)

// Singular inverse hero CTA (max one per viewport).
val ActionInverse = Color(0xFFF7F8F8)
val ActionInversePressed = Color(0xFFE2E4E9)
val OnActionInverse = Color(0xFF090A0D)

// Cool ink ladder.
val Ink = Color(0xFFF4F5F7)
val InkSecondary = Color(0xFFA6ABB8)
val InkMuted = Color(0xFF6B7080)
val InkDisabled = Color(0xFF454957)

// Functional status: semantic only, never decorative.
val StatusOnline = Color(0xFF3DD68C)
val StatusEncrypted = Color(0xFF7C88EC)
val StatusWarning = Color(0xFFF5B841)
val StatusDanger = Color(0xFFEF6461)
val StatusOnlineTint = StatusOnline.copy(alpha = 0.14f)
val StatusEncryptedTint = StatusEncrypted.copy(alpha = 0.12f)
val StatusDangerTint = StatusDanger.copy(alpha = 0.12f)

// Tight architectural shape scale: 4 / 6 / 8 / 12 / 16 / pill. Nothing else.
val ShapeXs = RoundedCornerShape(4.dp)
val ShapeSm = RoundedCornerShape(6.dp)
val ShapeMd = RoundedCornerShape(8.dp)
val ShapeLg = RoundedCornerShape(12.dp)
val ShapeXl = RoundedCornerShape(16.dp)
val ShapePill = CircleShape

val LocalEngine = staticCompositionLocalOf<KachdEngine> { error("Missing engine") }
val LocalState = compositionLocalOf<AppState> { error("Missing session") }

/** Extra bottom space reserved by floating chrome (the live voice pill) so lists never hide under it. */
val LocalFloatingInset = compositionLocalOf { 0.dp }

/** Opens the live call / voice sheet from anywhere (thread top-bar call chip). */
val LocalOpenCall = staticCompositionLocalOf<() -> Unit> { {} }

/** System "Remove animations" (animator duration scale 0): spatial motion collapses to fades. */
@Composable fun reduceMotion(): Boolean {
    val context = LocalContext.current
    return remember(context) {
        runCatching { Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f }
            .getOrDefault(false)
    }
}

// ---------------------------------------------------------------------------------------------
// Typography: Space Grotesk display (negative tracking), Inter UI (tnum), monospace metadata.
// ---------------------------------------------------------------------------------------------

val InterFamily = FontFamily(
    Font(R.font.inter, FontWeight.Normal),
    Font(R.font.inter, FontWeight.Medium),
    Font(R.font.inter, FontWeight.SemiBold),
)
val GroteskFamily = FontFamily(
    Font(R.font.space_grotesk, FontWeight.Medium),
    Font(R.font.space_grotesk, FontWeight.SemiBold),
)

/** Inter OpenType features with tabular numerals on every counter, timestamp and percentage. */
private const val UiFeatures = "\"calt\", \"kern\", \"liga\", \"ss03\", \"tnum\""
private const val MonoFeatures = "\"tnum\""

object KachdType {
    val Display = TextStyle(fontFamily = GroteskFamily, fontWeight = FontWeight.SemiBold, fontSize = 32.sp,
        lineHeight = 35.sp, letterSpacing = (-0.03).em)
    val Headline = TextStyle(fontFamily = GroteskFamily, fontWeight = FontWeight.SemiBold, fontSize = 22.sp,
        lineHeight = 26.sp, letterSpacing = (-0.02).em)
    val Title = TextStyle(fontFamily = GroteskFamily, fontWeight = FontWeight.SemiBold, fontSize = 17.sp,
        lineHeight = 21.sp, letterSpacing = (-0.015).em)
    val SectionTitle = TextStyle(fontFamily = InterFamily, fontWeight = FontWeight.SemiBold, fontSize = 15.sp,
        lineHeight = 20.sp, letterSpacing = (-0.01).em, fontFeatureSettings = UiFeatures)
    val Body = TextStyle(fontFamily = InterFamily, fontWeight = FontWeight.Normal, fontSize = 15.sp,
        lineHeight = 22.sp, letterSpacing = (-0.005).em, fontFeatureSettings = UiFeatures)
    val BodyStrong = TextStyle(fontFamily = InterFamily, fontWeight = FontWeight.Medium, fontSize = 15.sp,
        lineHeight = 21.sp, letterSpacing = (-0.005).em, fontFeatureSettings = UiFeatures)
    val BodySm = TextStyle(fontFamily = InterFamily, fontWeight = FontWeight.Normal, fontSize = 13.sp,
        lineHeight = 19.sp, fontFeatureSettings = UiFeatures)
    val Button = TextStyle(fontFamily = InterFamily, fontWeight = FontWeight.Medium, fontSize = 14.sp,
        lineHeight = 17.sp, fontFeatureSettings = UiFeatures)
    val Eyebrow = TextStyle(fontFamily = InterFamily, fontWeight = FontWeight.SemiBold, fontSize = 11.sp,
        lineHeight = 13.sp, letterSpacing = 0.08.em, fontFeatureSettings = UiFeatures)
    val Caption = TextStyle(fontFamily = InterFamily, fontWeight = FontWeight.Normal, fontSize = 12.sp,
        lineHeight = 16.sp, fontFeatureSettings = UiFeatures)
    val Mono = TextStyle(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Normal, fontSize = 12.sp,
        lineHeight = 17.sp, fontFeatureSettings = MonoFeatures)
    val MonoXs = TextStyle(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium, fontSize = 11.sp,
        lineHeight = 13.sp, letterSpacing = 0.02.em, fontFeatureSettings = MonoFeatures)
}

@Composable fun KachdTheme(content: @Composable () -> Unit) {
    // Every Material slot maps onto the obsidian ladder so no stock purple or tonal tint can leak.
    val colors = darkColorScheme(
        primary = Primary, onPrimary = OnPrimary, primaryContainer = PrimaryTint, onPrimaryContainer = Ink,
        inversePrimary = PrimaryHover,
        secondary = Primary, onSecondary = OnPrimary, secondaryContainer = Surface3, onSecondaryContainer = Ink,
        tertiary = Primary, onTertiary = OnPrimary, tertiaryContainer = Surface3, onTertiaryContainer = Ink,
        background = Canvas, onBackground = Ink, surface = Surface1, onSurface = Ink,
        surfaceVariant = Surface2, onSurfaceVariant = InkSecondary, surfaceTint = Color.Transparent,
        inverseSurface = ActionInverse, inverseOnSurface = OnActionInverse,
        error = StatusDanger, onError = OnPrimary, errorContainer = StatusDangerTint, onErrorContainer = StatusDanger,
        outline = HairlineStrong, outlineVariant = Hairline, scrim = Color.Black,
        surfaceBright = Surface3, surfaceDim = Canvas, surfaceContainerLowest = Canvas, surfaceContainerLow = Surface1,
        surfaceContainer = Surface2, surfaceContainerHigh = Surface3, surfaceContainerHighest = Surface4,
    )
    val typography = Typography(
        displayLarge = KachdType.Display, displayMedium = KachdType.Display, displaySmall = KachdType.Display,
        headlineLarge = KachdType.Headline, headlineMedium = KachdType.Headline, headlineSmall = KachdType.Headline,
        titleLarge = KachdType.Headline, titleMedium = KachdType.Title, titleSmall = KachdType.SectionTitle,
        bodyLarge = KachdType.Body, bodyMedium = KachdType.Body.copy(fontSize = 14.sp, lineHeight = 20.sp),
        bodySmall = KachdType.BodySm, labelLarge = KachdType.Button, labelMedium = KachdType.Caption,
        labelSmall = KachdType.Eyebrow,
    )
    MaterialTheme(
        colorScheme = colors, typography = typography,
        shapes = Shapes(extraSmall = ShapeXs, small = ShapeSm, medium = ShapeMd, large = ShapeLg, extraLarge = ShapeXl),
    ) {
        CompositionLocalProvider(LocalContentColor provides Ink, content = content)
    }
}

// ---------------------------------------------------------------------------------------------
// Craft primitives
// ---------------------------------------------------------------------------------------------

/** 1dp top-edge specular catchlight that gives lifted panels Linear's pixel-rendered edge. */
fun Modifier.catchlight(radius: Dp = 12.dp): Modifier = drawWithContent {
    drawContent()
    val inset = radius.toPx() * 0.6f
    val y = 0.5.dp.toPx()
    drawLine(
        brush = Brush.horizontalGradient(
            listOf(Color.Transparent, HairlineTop, HairlineTop, Color.Transparent),
            startX = 0f, endX = size.width,
        ),
        start = Offset(inset, y), end = Offset(size.width - inset, y), strokeWidth = 1.dp.toPx(),
    )
}

/** Elevated surface-2 panel: hairline perimeter + top catchlight. Reserved for structured objects. */
@Composable fun MonolithCard(
    modifier: Modifier = Modifier,
    color: Color = Surface2,
    contentPadding: PaddingValues = PaddingValues(20.dp),
    spacing: Dp = 12.dp,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val click = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier
    Column(
        modifier.fillMaxWidth().clip(ShapeLg).background(color).then(click).catchlight(12.dp).border(1.dp, Hairline, ShapeLg)
            .padding(contentPadding),
        verticalArrangement = Arrangement.spacedBy(spacing), content = content,
    )
}

/** Sunken canvas-deep well for codes, fingerprints and recovery phrases. */
@Composable fun SunkenWell(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth().clip(ShapeMd).background(CanvasDeep).border(1.dp, Hairline, ShapeMd).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp), content = content)
}

enum class KachdButtonStyle { Primary, Inverse, Secondary, Ghost, Danger }

@Composable fun KachdButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    style: KachdButtonStyle = KachdButtonStyle.Primary,
    enabled: Boolean = true,
    busy: Boolean = false,
    icon: ImageVector? = null,
    compact: Boolean = false,
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.98f else 1f, tween(120), label = "buttonPress")
    val container = when {
        !enabled -> if (style == KachdButtonStyle.Ghost) Color.Transparent else Surface3
        else -> when (style) {
            KachdButtonStyle.Primary -> if (pressed) PrimaryPressed else Primary
            KachdButtonStyle.Inverse -> if (pressed) ActionInversePressed else ActionInverse
            KachdButtonStyle.Secondary -> if (pressed) Surface4 else Surface3
            KachdButtonStyle.Ghost -> if (pressed) Surface3 else Color.Transparent
            KachdButtonStyle.Danger -> if (pressed) StatusDanger.copy(alpha = 0.2f) else StatusDangerTint
        }
    }
    val content = when {
        !enabled -> InkDisabled
        else -> when (style) {
            KachdButtonStyle.Primary -> OnPrimary
            KachdButtonStyle.Inverse -> OnActionInverse
            KachdButtonStyle.Secondary -> Ink
            KachdButtonStyle.Ghost -> InkSecondary
            KachdButtonStyle.Danger -> StatusDanger
        }
    }
    val border = when (style) {
        KachdButtonStyle.Secondary -> BorderStroke(1.dp, Hairline)
        KachdButtonStyle.Danger -> BorderStroke(1.dp, StatusDanger.copy(alpha = if (enabled) 0.28f else 0.12f))
        else -> null
    }
    Surface(
        onClick = onClick, enabled = enabled && !busy, shape = ShapeMd, color = container, contentColor = content,
        border = border, interactionSource = interaction,
        modifier = modifier.graphicsLayer { scaleX = scale; scaleY = scale },
    ) {
        Row(
            Modifier.height(if (compact) 36.dp else 48.dp).padding(horizontal = if (compact) 12.dp else 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (busy) CircularProgressIndicator(Modifier.size(16.dp), color = content, strokeWidth = 2.dp, trackColor = Color.Transparent)
            else if (icon != null) Icon(icon, null, Modifier.size(18.dp))
            Text(label, style = KachdType.Button.copy(
                fontWeight = if (style == KachdButtonStyle.Inverse) FontWeight.SemiBold else FontWeight.Medium),
                maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable fun KachdPrimaryButton(label: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true,
                                   busy: Boolean = false, icon: ImageVector? = null, compact: Boolean = false) =
    KachdButton(label, onClick, modifier, KachdButtonStyle.Primary, enabled, busy, icon, compact)

@Composable fun KachdInverseButton(label: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true,
                                   busy: Boolean = false, icon: ImageVector? = null) =
    KachdButton(label, onClick, modifier, KachdButtonStyle.Inverse, enabled, busy, icon, compact = false)

@Composable fun KachdSecondaryButton(label: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true,
                                     busy: Boolean = false, icon: ImageVector? = null, compact: Boolean = false) =
    KachdButton(label, onClick, modifier, KachdButtonStyle.Secondary, enabled, busy, icon, compact)

/** Button that runs suspend work, shows an inline busy state and routes failures to the global error dialog. */
@Composable fun Action(
    label: String,
    enabled: Boolean = true,
    style: KachdButtonStyle = KachdButtonStyle.Primary,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    compact: Boolean = false,
    haptic: HapticFeedbackType? = null,
    work: suspend () -> Unit,
) {
    val engine = LocalEngine.current
    val haptics = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    KachdButton(label, onClick = {
        busy = true
        scope.launch {
            try { work(); haptic?.let(haptics::performHapticFeedback) }
            catch (e: CancellationException) { throw e } catch (e: Exception) { engine.showError(e) }
            finally { busy = false }
        }
    }, modifier = modifier, style = style, enabled = enabled, busy = busy, icon = icon, compact = compact)
}

/** Obsidian segmented control: canvas track, surface-3 thumb with catchlight. Zero stock tint. */
@Composable fun KachdSegmentedControl(
    options: List<String>,
    selected: String,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val haptics = LocalHapticFeedback.current
    Row(
        modifier.fillMaxWidth().height(44.dp).clip(ShapeMd).background(Canvas).border(1.dp, Hairline, ShapeMd)
            .padding(3.dp).selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        options.forEach { option ->
            val active = option == selected
            val thumb by animateColorAsState(if (active) Surface3 else Color.Transparent, tween(120), label = "segment")
            val ink by animateColorAsState(if (active) Ink else InkSecondary, tween(120), label = "segmentInk")
            Box(
                Modifier.weight(1f).fillMaxHeight().clip(ShapeSm).background(thumb)
                    .then(if (active) Modifier.catchlight(6.dp).border(1.dp, Hairline, ShapeSm) else Modifier)
                    .selectable(selected = active, enabled = enabled, role = Role.Tab) {
                        if (!active) haptics.performHapticFeedback(HapticFeedbackType.SegmentTick)
                        onSelect(option)
                    },
                contentAlignment = Alignment.Center,
            ) {
                Text(option, style = KachdType.Button, color = ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

/** 8dp input: canvas resting well, surface-2 + indigo border on focus. */
@Composable fun KachdTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String = "",
    enabled: Boolean = true,
    singleLine: Boolean = true,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    autofill: ContentType? = null,
    leadingIcon: ImageVector? = null,
    mono: Boolean = false,
    trailing: (@Composable () -> Unit)? = null,
) {
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val container by animateColorAsState(if (focused) Surface2 else Canvas, tween(120), label = "fieldFill")
    val stroke by animateColorAsState(if (focused) Primary else Hairline, tween(120), label = "fieldStroke")
    val textStyle = if (mono) KachdType.Mono.copy(fontSize = 14.sp, lineHeight = 20.sp) else KachdType.Body
    Column(modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (label != null) Text(label, style = KachdType.Caption.copy(fontWeight = FontWeight.Medium), color = InkSecondary)
        BasicTextField(
            value = value, onValueChange = onValueChange, enabled = enabled,
            modifier = Modifier.fillMaxWidth().then(if (autofill != null) Modifier.semantics { contentType = autofill } else Modifier),
            singleLine = singleLine, maxLines = if (singleLine) 1 else 6,
            textStyle = textStyle.copy(color = if (enabled) Ink else InkMuted), cursorBrush = SolidColor(Primary),
            visualTransformation = visualTransformation, keyboardOptions = keyboardOptions, keyboardActions = keyboardActions,
            interactionSource = interaction,
            decorationBox = { inner ->
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 44.dp).clip(ShapeMd).background(container)
                        .border(1.dp, stroke, ShapeMd).padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (leadingIcon != null) Icon(leadingIcon, null, Modifier.size(18.dp), tint = InkMuted)
                    Box(Modifier.weight(1f)) {
                        if (value.isEmpty() && placeholder.isNotEmpty()) Text(placeholder, style = textStyle, color = InkMuted,
                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                        inner()
                    }
                    trailing?.invoke()
                }
            },
        )
    }
}

@Composable fun Field(
    label: String, value: String, update: (String) -> Unit, enabled: Boolean = true,
    visual: VisualTransformation = VisualTransformation.None, mono: Boolean = false,
    keyboard: KeyboardOptions = KeyboardOptions.Default, placeholder: String = "",
    actions: KeyboardActions = KeyboardActions.Default, autofill: ContentType? = null, singleLine: Boolean = true,
) {
    KachdTextField(value, update, Modifier.fillMaxWidth(), label = label, placeholder = placeholder, enabled = enabled,
        visualTransformation = visual, keyboardOptions = keyboard, keyboardActions = actions, autofill = autofill, mono = mono,
        singleLine = singleLine)
}

@Composable fun SearchField(label: String, value: String, update: (String) -> Unit) {
    KachdTextField(value, update, Modifier.fillMaxWidth(), placeholder = label, leadingIcon = Icons.Rounded.Search) {
        if (value.isNotEmpty()) Box(Modifier.size(24.dp), contentAlignment = Alignment.Center) {
            Box(Modifier.requiredSize(40.dp)) { IconAction("Clear search", Icons.Rounded.Close, tint = InkMuted) { update("") } }
        }
    }
}

/** Crisp mono lock badge for OpenMLS conversations. Callers pass the label and gate it on isPrivate. */
@Composable fun EncryptionBadge(label: String, modifier: Modifier = Modifier) {
    Row(
        modifier.clip(ShapeXs).background(StatusEncryptedTint).border(1.dp, StatusEncrypted.copy(alpha = 0.24f), ShapeXs)
            .padding(horizontal = 7.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Icon(Icons.Rounded.Lock, null, Modifier.size(11.dp), tint = StatusEncrypted)
        Text(label, style = KachdType.MonoXs, color = StatusEncrypted, maxLines = 1)
    }
}

/** Ladder-aligned monogram tones only (surface-3 / surface-4): no off-ladder greys. */
private val avatarTones = listOf(Surface3, Surface4)

/** Monogram avatar with an optional live presence dot. Pass [ShapeMd] for community squircles. */
@Composable fun PresenceAvatar(
    name: String, size: Dp, online: Boolean? = null, shape: Shape = CircleShape, ring: Color = Surface1,
) {
    val initials = name.trim().split(Regex("\\s+")).take(2).joinToString("") { word ->
        word.codePoints().findFirst().orElse(-1).takeIf { it >= 0 }?.let { String(Character.toChars(it)) }.orEmpty()
    }.uppercase()
    val index = name.lowercase().toByteArray().fold(0) { hash, byte -> (hash * 31 + (byte.toInt() and 0xff)) % avatarTones.size }
    val glyph = (size.value * 0.38f).sp
    Box(Modifier.size(size)) {
        Box(Modifier.matchParentSize().clip(shape).background(avatarTones[index]).border(1.dp, Hairline, shape),
            contentAlignment = Alignment.Center) {
            Text(initials.ifEmpty { "?" }, color = Ink, maxLines = 1,
                style = KachdType.Title.copy(fontSize = glyph, lineHeight = glyph, letterSpacing = 0.sp))
        }
        if (online == true) {
            val dot = (size * 0.3f).coerceAtLeast(10.dp)
            Box(Modifier.align(Alignment.BottomEnd).offset(1.dp, 1.dp).size(dot).clip(CircleShape).background(ring)
                .padding(2.dp).clip(CircleShape).background(StatusOnline).semantics { contentDescription = "Online" })
        }
    }
}

@Composable fun HairlineDivider(modifier: Modifier = Modifier, start: Dp = 0.dp, color: Color = Hairline) {
    Box(modifier.fillMaxWidth().padding(start = start).height(0.5.dp).background(color))
}

@Composable fun VerticalHairline(modifier: Modifier = Modifier) {
    Box(modifier.fillMaxHeight().width(0.5.dp).background(Hairline))
}

@Composable private fun rememberSkeletonPulse(): State<Float> =
    rememberInfiniteTransition(label = "skeleton").animateFloat(
        0.45f, 0.9f, infiniteRepeatable(tween(900, easing = LinearEasing), RepeatMode.Reverse), label = "skeletonPulse",
    )

/** Structural skeleton matching the 64dp list-row geometry. */
@Composable fun SkeletonRow(avatar: Boolean = true) {
    val pulse = rememberSkeletonPulse()
    val faded = Modifier.graphicsLayer { alpha = pulse.value }
    Row(Modifier.fillMaxWidth().height(64.dp).padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        if (avatar) Box(faded.size(40.dp).background(Surface3, CircleShape))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(faded.fillMaxWidth(0.42f).height(10.dp).background(Surface3, ShapeXs))
            Box(faded.fillMaxWidth(0.72f).height(8.dp).background(Surface2, ShapeXs))
        }
        Box(faded.size(28.dp, 8.dp).background(Surface2, ShapeXs))
    }
}

@Composable fun SkeletonList(rows: Int = 5, avatar: Boolean = true) {
    Column(Modifier.fillMaxWidth().clearAndSetSemantics { contentDescription = "Loading" }) {
        repeat(rows) { SkeletonRow(avatar) }
    }
}

/** Composed empty state: icon tile + one-line title + one concrete action. No hint paragraphs (DESIGN law 6). */
@Composable fun EmptyStatePanel(
    icon: ImageVector, title: String, actionLabel: String? = null, onAction: (() -> Unit)? = null,
) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 40.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(48.dp).clip(ShapeLg).background(Surface2).catchlight(12.dp).border(1.dp, Hairline, ShapeLg),
            contentAlignment = Alignment.Center) {
            Icon(icon, null, Modifier.size(22.dp), tint = InkSecondary)
        }
        Text(title, style = KachdType.SectionTitle, color = Ink, textAlign = TextAlign.Center)
        if (actionLabel != null && onAction != null) KachdSecondaryButton(actionLabel, onAction, compact = true)
    }
}

/** Inline status-danger-tint banner with Try Again / Dismiss. Never a blocking modal (DESIGN §6). */
@Composable fun ErrorBanner(
    message: String, retry: (() -> Unit)? = null, dismiss: (() -> Unit)? = null, modifier: Modifier = Modifier,
) {
    val haptics = LocalHapticFeedback.current
    LaunchedEffect(message) { haptics.performHapticFeedback(HapticFeedbackType.Reject) }
    Row(
        modifier.fillMaxWidth().clip(ShapeMd).background(Surface2).background(StatusDangerTint)
            .border(1.dp, StatusDanger.copy(alpha = 0.28f), ShapeMd)
            .padding(start = 12.dp, end = 2.dp, top = 2.dp, bottom = 2.dp).heightIn(min = 44.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(Icons.Rounded.ErrorOutline, null, Modifier.size(18.dp), tint = StatusDanger)
        Text(message, Modifier.weight(1f).padding(vertical = 8.dp), style = KachdType.BodySm, color = Ink, maxLines = 4,
            overflow = TextOverflow.Ellipsis)
        if (retry != null) TextButton(retry) { Text("Try Again", style = KachdType.Button, color = StatusDanger) }
        if (dismiss != null) IconAction("Dismiss", Icons.Rounded.Close, tint = InkSecondary, onClick = dismiss)
    }
}

/** Animated global error banner pinned under the top bar: slide + fade, fade only when animations are off. */
@Composable fun AnimatedErrorBanner(message: String?, modifier: Modifier = Modifier, retry: (() -> Unit)? = null, dismiss: () -> Unit) {
    var last by remember { mutableStateOf(message.orEmpty()) }
    if (message != null) last = message
    val still = reduceMotion()
    AnimatedVisibility(
        visible = message != null, modifier = modifier,
        enter = if (still) fadeIn(tween(120)) else slideInVertically(tween(220)) { -it / 2 } + fadeIn(tween(220)),
        exit = if (still) fadeOut(tween(120)) else slideOutVertically(tween(160)) { -it / 2 } + fadeOut(tween(160)),
    ) {
        ErrorBanner(last, retry, dismiss)
    }
}

/** Uppercase section eyebrow (TEXT CHANNELS, VOICE CHANNELS, …). */
@Composable fun Eyebrow(text: String, inset: Dp = 16.dp, trailing: (@Composable () -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().padding(start = inset, end = inset, top = 20.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(text.uppercase(), Modifier.weight(1f).semantics { heading() }, style = KachdType.Eyebrow, color = InkMuted)
        trailing?.invoke()
    }
}

/** Edge-to-edge list row with a 0.5dp inset hairline. */
@OptIn(ExperimentalFoundationApi::class)
@Composable fun ListRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    emphasized: Boolean = false,
    minHeight: Dp = 64.dp,
    divider: Boolean = true,
    dividerInset: Dp = 68.dp,
    titleColor: Color = Ink,
    onClick: (() -> Unit)? = null,
    onLongClick: (() -> Unit)? = null,
    leading: (@Composable () -> Unit)? = null,
    titleAccessory: (@Composable RowScope.() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
) {
    val click = when {
        onClick != null && onLongClick != null -> Modifier.combinedClickable(onClick = onClick, onLongClick = onLongClick)
        onClick != null -> Modifier.clickable(onClick = onClick)
        else -> Modifier
    }
    Column(modifier.fillMaxWidth()) {
        Row(
            Modifier.fillMaxWidth().then(click).heightIn(min = minHeight).padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            leading?.invoke()
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(title, Modifier.weight(1f, fill = false), color = titleColor, maxLines = 1, overflow = TextOverflow.Ellipsis,
                        style = KachdType.BodyStrong.copy(fontWeight = if (emphasized) FontWeight.SemiBold else FontWeight.Medium))
                    titleAccessory?.invoke(this)
                }
                if (!subtitle.isNullOrBlank()) Text(subtitle, style = KachdType.BodySm,
                    color = if (emphasized) InkSecondary else InkMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            trailing?.invoke()
        }
        if (divider) HairlineDivider(start = dividerInset)
    }
}

/** Small squircle icon tile used as a list-row leading glyph. */
@Composable fun IconTile(icon: ImageVector, tint: Color = InkSecondary, background: Color = Surface3, size: Dp = 36.dp) {
    Box(Modifier.size(size).clip(ShapeMd).background(background).border(1.dp, Hairline, ShapeMd), contentAlignment = Alignment.Center) {
        Icon(icon, null, Modifier.size(size * 0.5f), tint = tint)
    }
}

/** Action row for bottom sheets (Reply, Pin, Delete…). */
@Composable fun SheetActionRow(label: String, icon: ImageVector, tint: Color = Ink, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clip(ShapeMd).clickable(onClick = onClick).heightIn(min = 48.dp).padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Icon(icon, null, Modifier.size(20.dp), tint = if (tint == Ink) InkSecondary else tint)
        Text(label, style = KachdType.BodyStrong, color = tint)
    }
}

/** Selectable option row (poll options, friend pickers). */
@Composable fun SelectRow(
    label: String, selected: Boolean, multiple: Boolean, onClick: () -> Unit, leading: (@Composable () -> Unit)? = null,
) {
    val fill by animateColorAsState(if (selected) PrimaryTint else Color.Transparent, tween(120), label = "selectFill")
    Row(
        Modifier.fillMaxWidth().clip(ShapeMd).background(fill)
            .border(1.dp, if (selected) Primary.copy(alpha = 0.5f) else Hairline, ShapeMd)
            .selectable(selected = selected, role = if (multiple) Role.Checkbox else Role.RadioButton, onClick = onClick)
            .heightIn(min = 48.dp).padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        leading?.invoke()
        Text(label, Modifier.weight(1f), style = KachdType.Body, maxLines = 2, overflow = TextOverflow.Ellipsis)
        val mark = if (multiple) ShapeXs else CircleShape
        Box(Modifier.size(18.dp).clip(mark).background(if (selected) Primary else Color.Transparent)
            .border(1.5.dp, if (selected) Primary else HairlineStrong, mark), contentAlignment = Alignment.Center) {
            if (selected) Icon(Icons.Rounded.Check, null, Modifier.size(12.dp), tint = OnPrimary)
        }
    }
}

@Composable fun KachdSwitch(checked: Boolean, onCheckedChange: ((Boolean) -> Unit)?) {
    Switch(checked, onCheckedChange, colors = SwitchDefaults.colors(
        checkedThumbColor = OnPrimary, checkedTrackColor = Primary, checkedBorderColor = Primary, checkedIconColor = Primary,
        uncheckedThumbColor = InkMuted, uncheckedTrackColor = Surface3, uncheckedBorderColor = HairlineStrong,
        uncheckedIconColor = Surface3,
    ))
}

@Composable fun ToggleRow(label: String, checked: Boolean, detail: String? = null, enabled: Boolean = true, update: (Boolean) -> Unit) {
    val haptics = LocalHapticFeedback.current
    Row(Modifier.fillMaxWidth().toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = {
        haptics.performHapticFeedback(if (it) HapticFeedbackType.ToggleOn else HapticFeedbackType.ToggleOff)
        update(it)
    })
        .heightIn(min = 52.dp).padding(horizontal = 16.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(Modifier.weight(1f)) {
            Text(label, style = KachdType.Body)
            if (detail != null) Text(detail, style = KachdType.Caption, color = InkMuted)
        }
        KachdSwitch(checked, null)
    }
}

/** Settings-style grouped card: eyebrow + monolith with hairline-separated rows. */
@Composable fun SettingsGroup(title: String?, content: @Composable ColumnScope.() -> Unit) {
    Column {
        if (title != null) Eyebrow(title, inset = 4.dp)
        MonolithCard(contentPadding = PaddingValues(0.dp), spacing = 0.dp, content = content)
    }
}

@Composable fun GroupRow(
    title: String, icon: ImageVector? = null, detail: String? = null, mono: Boolean = false, tint: Color = Ink,
    onClick: (() -> Unit)? = null, trailing: (@Composable () -> Unit)? = null,
) {
    val click = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier
    Row(Modifier.fillMaxWidth().then(click).heightIn(min = 52.dp).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        if (icon != null) Icon(icon, null, Modifier.size(20.dp), tint = if (tint == Ink) InkSecondary else tint)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = KachdType.Body, color = tint, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (!detail.isNullOrBlank()) Text(detail, style = if (mono) KachdType.Mono else KachdType.Caption, color = InkMuted,
                maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        trailing?.invoke()
    }
}

@Composable fun GroupDivider() = HairlineDivider(start = 16.dp)

/** Horizontal filter chips: 6dp radius, surface-3 when selected. */
@Composable fun Chips(labels: List<String>, selected: String, modifier: Modifier = Modifier, select: (String) -> Unit) {
    Row(modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically) {
        labels.forEach { label ->
            val active = label == selected
            Surface(selected = active, onClick = { select(label) }, shape = ShapeSm,
                color = if (active) Surface3 else Color.Transparent, contentColor = if (active) Ink else InkSecondary,
                border = BorderStroke(1.dp, if (active) HairlineStrong else Hairline)) {
                Text(label, Modifier.padding(horizontal = 12.dp, vertical = 7.dp), style = KachdType.Button, maxLines = 1)
            }
        }
    }
}

@Composable fun IconAction(label: String, icon: ImageVector, tint: Color = InkSecondary, enabled: Boolean = true, onClick: () -> Unit) {
    IconButton(onClick, Modifier.size(40.dp), enabled = enabled) {
        Icon(icon, label, Modifier.size(20.dp), tint = if (enabled) tint else InkDisabled)
    }
}

@Composable fun UnreadBadge(count: Long, modifier: Modifier = Modifier) {
    if (count <= 0) return
    Box(modifier.clearAndSetSemantics { contentDescription = "$count unread" }.heightIn(min = 18.dp).widthIn(min = 18.dp)
        .clip(CircleShape).background(Primary).padding(horizontal = 6.dp), contentAlignment = Alignment.Center) {
        Text(if (count > 99) "99+" else count.toString(), style = KachdType.MonoXs, color = OnPrimary)
    }
}

/** Compact 4dp mono chip for metadata (file type, pinned, closed…). */
@Composable fun StatusPill(text: String, icon: ImageVector? = null, tint: Color = InkSecondary) {
    Row(Modifier.clip(ShapeXs).background(Surface3).border(1.dp, Hairline, ShapeXs).padding(horizontal = 7.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        if (icon != null) Icon(icon, null, Modifier.size(11.dp), tint = tint)
        Text(text, style = KachdType.MonoXs, color = tint, maxLines = 1)
    }
}

@Composable fun LiveDot(color: Color = StatusOnline, size: Dp = 8.dp) {
    Box(Modifier.size(size * 2).background(color.copy(alpha = 0.16f), CircleShape), contentAlignment = Alignment.Center) {
        Box(Modifier.size(size).background(color, CircleShape))
    }
}

/** Truthful mono server connection pill: green only while the realtime socket is live, else "Connecting…". */
@Composable fun ServerStatusPill(host: String, live: Boolean) {
    Row(Modifier.clip(ShapeSm).background(Surface2).border(1.dp, Hairline, ShapeSm).padding(start = 4.dp, end = 10.dp, top = 2.dp, bottom = 2.dp)
        .semantics(mergeDescendants = true) { contentDescription = if (live) "$host, connected" else "$host, connecting" },
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        LiveDot(if (live) StatusOnline else InkMuted, 6.dp)
        Text(host, style = KachdType.Mono, color = InkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (!live) Text("· Connecting…", style = KachdType.Mono, color = InkMuted, maxLines = 1)
    }
}

/** Native bottom sheet on surface-2 with a 16dp top radius and custom obsidian drag handle. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable fun Sheet(
    title: String, close: () -> Unit, detents: Boolean = false, secure: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = close,
        properties = ModalBottomSheetProperties(securePolicy = if (secure) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit),
        // Short sheets (actions, invites, votes) rest at a partial detent; forms open full height.
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = !detents),
        // One bottom inset source (navigation bar ∪ IME) so content never clips behind the gesture pill.
        contentWindowInsets = { WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom) },
        shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
        containerColor = Surface2, contentColor = Ink, tonalElevation = 0.dp,
        scrimColor = Color.Black.copy(alpha = 0.6f),
        dragHandle = { Box(Modifier.padding(top = 10.dp, bottom = 4.dp).size(36.dp, 4.dp).background(Surface4, CircleShape)) },
    ) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())
            .padding(start = 20.dp, end = 20.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, Modifier.weight(1f).semantics { heading() }, style = KachdType.Title, maxLines = 2,
                    overflow = TextOverflow.Ellipsis)
                IconAction("Close", Icons.Rounded.Close, onClick = close)
            }
            content()
        }
    }
}

@Composable fun KachdDialog(
    title: String, text: String?, onDismiss: () -> Unit, confirmLabel: String = "OK", onConfirm: () -> Unit = onDismiss,
    dismissLabel: String? = "Cancel", danger: Boolean = false, confirm: (@Composable () -> Unit)? = null,
) {
    val body: (@Composable () -> Unit)? = if (text != null) { { Text(text, style = KachdType.Body, color = InkSecondary) } } else null
    val dismiss: (@Composable () -> Unit)? = if (dismissLabel != null) {
        { TextButton(onDismiss) { Text(dismissLabel, style = KachdType.Button, color = InkSecondary) } }
    } else null
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            if (confirm != null) confirm()
            else TextButton(onConfirm) { Text(confirmLabel, style = KachdType.Button, color = if (danger) StatusDanger else PrimaryHover) }
        },
        dismissButton = dismiss,
        title = { Text(title, style = KachdType.Title) },
        text = body,
        shape = ShapeXl, containerColor = Surface2, titleContentColor = Ink, textContentColor = InkSecondary, tonalElevation = 0.dp,
    )
}

/** Native pull-to-refresh on the obsidian ladder (surface-2 container, indigo spinner). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable fun Refreshable(modifier: Modifier = Modifier, content: @Composable BoxScope.() -> Unit) {
    val engine = LocalEngine.current
    val state = rememberPullToRefreshState()
    var refreshing by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    PullToRefreshBox(
        isRefreshing = refreshing,
        onRefresh = {
            refreshing = true
            engine.refresh()
            scope.launch { delay(650); refreshing = false }
        },
        modifier = modifier.fillMaxSize(), state = state,
        indicator = {
            PullToRefreshDefaults.Indicator(state = state, isRefreshing = refreshing, modifier = Modifier.align(Alignment.TopCenter),
                containerColor = Surface2, color = Primary)
        },
        content = content,
    )
}

/** Scrollable workspace column. [padding] 0 gives edge-to-edge list layouts. */
@Composable fun Page(
    padding: Dp = 16.dp, spacing: Dp = 12.dp, refresh: Boolean = false, maxWidth: Dp = 840.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val floating = LocalFloatingInset.current
    val body: @Composable BoxScope.() -> Unit = {
        Box(Modifier.fillMaxSize().background(Surface1), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = maxWidth).fillMaxWidth().verticalScroll(rememberScrollState())
                .padding(start = padding, end = padding, top = padding, bottom = 24.dp + floating),
                verticalArrangement = Arrangement.spacedBy(spacing), content = content)
        }
    }
    if (refresh) Refreshable(content = body) else Box(Modifier.fillMaxSize(), content = body)
}

@Composable fun ListPage(content: @Composable ColumnScope.() -> Unit) =
    Page(padding = 0.dp, spacing = 0.dp, refresh = true, content = content)

/** Virtualized edge-to-edge list page with pull-to-refresh; keeps 60 fps on long lists. */
@Composable fun LazyListPage(state: LazyListState = rememberLazyListState(), content: LazyListScope.() -> Unit) {
    val floating = LocalFloatingInset.current
    Refreshable {
        Box(Modifier.fillMaxSize().background(Surface1), contentAlignment = Alignment.TopCenter) {
            LazyColumn(Modifier.widthIn(max = 840.dp).fillMaxWidth().fillMaxHeight(), state = state,
                contentPadding = PaddingValues(bottom = 24.dp + floating), content = content)
        }
    }
}

/** Revision-driven fetch state shared by [Loaded] and virtualized lists. */
class LoadState<T>(val value: T?, val error: String?, val retry: () -> Unit)

@Composable fun <T : Any> rememberLoad(key: Any? = Unit, fetch: suspend () -> T): LoadState<T> {
    val engine = LocalEngine.current
    val currentFetch by rememberUpdatedState(fetch)
    var value by remember(key) { mutableStateOf<T?>(null) }
    var error by remember(key) { mutableStateOf<String?>(null) }
    var retry by remember(key) { mutableIntStateOf(0) }
    LaunchedEffect(key, retry) {
        engine.state.map { it.revision }.distinctUntilChanged().conflate().collect {
            try { value = currentFetch(); error = null }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { error = e.localizedMessage ?: "Couldn’t load" }
        }
    }
    return LoadState(value, error, { retry++ })
}

/** Emits skeleton / error / rows for a [LoadState] list inside a LazyColumn. */
fun <T> LazyListScope.loadedItems(
    load: LoadState<List<T>>,
    key: (T) -> Any,
    skeleton: @Composable () -> Unit = { SkeletonList(5) },
    empty: @Composable () -> Unit,
    row: @Composable (T) -> Unit,
) {
    val rows = load.value
    when {
        rows == null && load.error != null -> item("error") {
            Box(Modifier.fillMaxWidth().padding(12.dp)) { ErrorBanner(load.error, load.retry) }
        }
        rows == null -> item("skeleton") { skeleton() }
        rows.isEmpty() -> item("empty") { empty() }
        else -> items(rows.size, key = { key(rows[it]) }) { row(rows[it]) }
    }
}

@Composable fun <T : Any> Loaded(
    key: Any? = Unit,
    fetch: suspend () -> T,
    skeleton: @Composable () -> Unit = { SkeletonList(3) },
    content: @Composable (T) -> Unit,
) {
    val load = rememberLoad(key, fetch)
    val current = load.value
    when {
        load.error != null && current == null -> Box(Modifier.fillMaxWidth().padding(12.dp)) { ErrorBanner(load.error, load.retry) }
        current != null -> content(current)
        else -> skeleton()
    }
}

/** Product-style counts: 1.4k, 38k, 1.2M. */
fun compactCount(value: Long): String = when {
    value >= 1_000_000 -> String.format(Locale.ROOT, "%.1fM", value / 1_000_000.0).replace(".0M", "M")
    value >= 1_000 -> String.format(Locale.ROOT, "%.1fk", value / 1_000.0).replace(".0k", "k")
    else -> value.toString()
}

/** "1 reply" / "12 replies", "1 download" / "1.4k downloads". */
fun countLabel(value: Long, one: String, many: String = one + "s"): String =
    if (value == 1L) "1 $one" else "${compactCount(value)} $many"

// ---------------------------------------------------------------------------------------------
// Time formatting (tabular mono metadata)
// ---------------------------------------------------------------------------------------------

fun messageDate(stamp: String): Instant? = runCatching { Instant.parse(stamp) }.getOrNull()

fun localDay(stamp: String): LocalDate = messageDate(stamp)?.atZone(ZoneId.systemDefault())?.toLocalDate() ?: LocalDate.MIN

fun formatTime(stamp: String): String = messageDate(stamp)?.atZone(ZoneId.systemDefault())
    ?.format(DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT)).orEmpty()

fun formatDayHeader(stamp: String): String {
    val date = localDay(stamp)
    val today = LocalDate.now()
    return when (date) {
        LocalDate.MIN -> ""
        today -> "Today"
        today.minusDays(1) -> "Yesterday"
        else -> date.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM))
    }
}

/** Cross-platform locked relative stamp (X-1): now · 12m · 3h · Yesterday · Mon · Mar 4 · Mar 4, 2025. */
fun formatRelative(stamp: String): String {
    val zone = ZoneId.systemDefault()
    val date = messageDate(stamp) ?: return ""
    val local = date.atZone(zone).toLocalDate()
    val today = LocalDate.now(zone)
    val minutes = Duration.between(date, Instant.now()).toMinutes().coerceAtLeast(0)
    return when {
        minutes < 1 -> "now"
        minutes < 60 -> "${minutes}m"
        local == today -> "${minutes / 60}h"
        local == today.minusDays(1) -> "Yesterday"
        local.isAfter(today.minusDays(7)) -> local.dayOfWeek.getDisplayName(DateTextStyle.SHORT, Locale.getDefault())
        local.year == today.year -> local.format(DateTimeFormatter.ofPattern("MMM d", Locale.getDefault()))
        else -> local.format(DateTimeFormatter.ofPattern("MMM d, yyyy", Locale.getDefault()))
    }
}

/** Live mm:ss (or h:mm:ss) elapsed timer for calls and voice. */
@Composable fun rememberElapsed(startMillis: Long?): String {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(startMillis) {
        while (startMillis != null) { now = System.currentTimeMillis(); delay(1000) }
    }
    if (startMillis == null) return "00:00"
    val total = ((now - startMillis) / 1000).coerceAtLeast(0)
    val hours = total / 3600
    val minutes = (total % 3600) / 60
    val seconds = total % 60
    return if (hours > 0) String.format(Locale.ROOT, "%d:%02d:%02d", hours, minutes, seconds)
    else String.format(Locale.ROOT, "%02d:%02d", minutes, seconds)
}
