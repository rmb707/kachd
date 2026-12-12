package com.kachd.app.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material.icons.automirrored.rounded.ScreenShare
import androidx.compose.material.icons.automirrored.rounded.StopScreenShare
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.kachd.app.rust.CallVideo
import com.kachd.app.rust.VideoTile
import io.livekit.android.renderer.TextureViewRenderer
import livekit.org.webrtc.RendererCommon

@Composable internal fun CaptureBadge() {
    val active by LocalEngine.current.video.collectAsState()
    val session = active ?: return
    val state by session.state.collectAsState()
    if (state.sharing) Icon(Icons.AutoMirrored.Rounded.ScreenShare, "Sharing screen", Modifier.size(18.dp), tint = StatusWarning)
    if (state.cameraOn) Icon(Icons.Rounded.Videocam, "Camera on", Modifier.size(18.dp), tint = StatusWarning)
}

@Composable internal fun CallVideoView(session: CallVideo) {
    val context = LocalContext.current
    val state by session.state.collectAsState()
    // Never save a projection Intent or replay consent across room changes, relaunches or rotation.
    var cameraRequest by remember(session) { mutableStateOf(false) }
    var shareRequest by remember(session) { mutableStateOf(false) }
    var confirm by remember(session) { mutableStateOf(false) }
    val camera = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!cameraRequest) return@rememberLauncherForActivityResult
        cameraRequest = false
        if (granted) session.startCamera() else session.message("Allow camera access in Settings to start video.")
    }
    val projection = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (!shareRequest) return@rememberLauncherForActivityResult
        shareRequest = false
        if (result.resultCode == Activity.RESULT_OK) result.data?.let(session::share)
    }
    if (state.reconnecting) {
        Text("Reconnecting…", style = KachdType.Caption, color = InkSecondary)
    } else if (!state.canUseCamera && !state.canShare && !state.broadcasting) {
        Text("Watching only", style = KachdType.Caption, color = InkSecondary)
    }
    state.problem?.let { ErrorBanner(it, dismiss = { session.message(null) }) }
    if (state.canUseCamera || state.cameraOn) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            KachdButton(if (state.cameraOn) "Stop camera" else "Start camera", {
                when {
                    state.cameraOn -> session.stopCamera()
                    context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED -> session.startCamera()
                    else -> { cameraRequest = true; camera.launch(Manifest.permission.CAMERA) }
                }
            }, Modifier.weight(1f), if (state.cameraOn) KachdButtonStyle.Danger else KachdButtonStyle.Secondary,
                enabled = !cameraRequest, icon = if (state.cameraOn) Icons.Rounded.VideocamOff else Icons.Rounded.Videocam)
            if (state.cameraOn) IconAction("Switch camera", Icons.Rounded.Cameraswitch,
                enabled = !state.startingCamera, onClick = session::flip)
        }
    }
    if (state.canShare || state.sharing) {
        KachdButton(if (state.sharing) "Stop sharing" else "Share screen", {
            if (state.sharing) session.stopSharing() else confirm = true
        }, Modifier.fillMaxWidth(), if (state.sharing) KachdButtonStyle.Danger else KachdButtonStyle.Secondary,
            enabled = !shareRequest, icon = if (state.sharing) Icons.AutoMirrored.Rounded.StopScreenShare else Icons.AutoMirrored.Rounded.ScreenShare)
    }
    if (confirm) KachdDialog("Share your screen?",
        "Everyone in this call can see what you select, including private messages and notifications. Sharing continues outside Kachd until you stop it. Device audio isn’t shared.",
        onDismiss = { confirm = false }, confirmLabel = "Choose what to share", onConfirm = {
            confirm = false
            try {
                val manager = context.getSystemService(MediaProjectionManager::class.java)
                shareRequest = true
                projection.launch(manager.createScreenCaptureIntent())
            } catch (_: Exception) {
                shareRequest = false
                session.message("Screen sharing isn’t available on this device.")
            }
        })
}

@Composable internal fun VideoGallery(session: CallVideo) {
    val state by session.state.collectAsState()
    var large by remember(session) { mutableStateOf<String?>(null) }
    state.tiles.forEach { tile ->
        key(tile.id, tile.track) {
            VideoFrame(session, tile, Modifier.fillMaxWidth().aspectRatio(16f / 9).clip(ShapeMd)
                .clickable(onClickLabel = "Enlarge ${tile.name}") { large = tile.id })
        }
    }
    val selected = state.tiles.firstOrNull { it.id == large }
    if (selected != null) Dialog(onDismissRequest = { large = null }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Box(Modifier.fillMaxSize().background(Color.Black).safeDrawingPadding()) {
            VideoFrame(session, selected, Modifier.fillMaxSize())
            Box(Modifier.align(Alignment.TopEnd).padding(8.dp).background(Surface3, ShapeMd)) {
                IconAction("Close video", Icons.Rounded.Close) { large = null }
            }
        }
    }
    LaunchedEffect(selected) { if (selected == null) large = null }
}

@Composable private fun VideoFrame(session: CallVideo, tile: VideoTile, modifier: Modifier) {
    Box(modifier.background(Color.Black)) {
        key(session, tile.track) {
            // WebRTC measures the rotated frame with SCALE_ASPECT_FIT. Keep both axes AT_MOST:
            // exact match-parent bounds make its EGL renderer crop landscape shares in portrait.
            AndroidView(factory = { context ->
                TextureViewRenderer(context).apply {
                    session.room.initVideoRenderer(this)
                    setScalingType(RendererCommon.ScalingType.SCALE_ASPECT_FIT)
                    tile.track.addRenderer(this)
                }
            }, modifier = Modifier.align(Alignment.Center).wrapContentSize(), onRelease = { renderer ->
                try { tile.track.removeRenderer(renderer) } finally { renderer.release() }
            })
        }
        Text(tile.name + if (tile.screen) " · Screen" else " · Camera",
            Modifier.align(Alignment.BottomStart).padding(8.dp).background(Color.Black.copy(alpha = .75f), ShapeMd)
                .padding(horizontal = 8.dp, vertical = 4.dp), color = Color.White, style = KachdType.Caption,
            maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}
