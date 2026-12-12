package com.kachd.app

import android.content.Intent
import android.graphics.Color as AndroidColor
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.style.TextAlign
import androidx.core.graphics.drawable.toDrawable
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.kachd.app.rust.KachdEngine
import com.kachd.app.ui.*

/** Obsidian chrome floor (#08090B) shared by the status bar, navigation bar and window backdrop. */
private val ObsidianBar = AndroidColor.rgb(0x08, 0x09, 0x0B)

class MainActivity : ComponentActivity() {
    private val engine by viewModels<KachdEngine>()
    override fun onCreate(savedInstanceState: Bundle?) {
        // Android's single-app picker can launch another copy of the selected launcher in our task.
        // Return to the original owner before creating a second engine. singleTask would instead
        // clear the picker itself and cancel the user's projection result.
        if (!isTaskRoot && intent.action == Intent.ACTION_MAIN && intent.hasCategory(Intent.CATEGORY_LAUNCHER)) {
            super.onCreate(savedInstanceState)
            finish()
            return
        }
        // One system splash (Android 12+ API, backported) held until the saved session restores: no double splash.
        installSplashScreen().setKeepOnScreenCondition { engine.state.value.restoring }
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(ObsidianBar),
            navigationBarStyle = SystemBarStyle.dark(ObsidianBar)
        )
        window.setBackgroundDrawable(ObsidianBar.toDrawable())
        intent.data?.let(engine::claim)
        if (savedInstanceState == null) handlePush(intent)
        setContent {
            val state by engine.state.collectAsStateWithLifecycle()
            KachdTheme {
                Surface(Modifier.fillMaxSize(), color = CanvasDeep, contentColor = Ink) {
                    CompositionLocalProvider(LocalEngine provides engine, LocalState provides state) {
                        // Errors render inline (MainShell / SignInScreen banners), never as a blocking modal.
                        when {
                            state.restorePending -> Box(Modifier.fillMaxSize().safeDrawingPadding().padding(24.dp),
                                contentAlignment = Alignment.Center) {
                                Column(Modifier.widthIn(max = 400.dp), horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(16.dp)) {
                                    Text("Couldn’t restore your session", style = MaterialTheme.typography.titleLarge)
                                    Text(state.error ?: "Your sign-in is saved. Check the connection to ${state.origin} and try again.",
                                        textAlign = TextAlign.Center)
                                    Button(onClick = engine::retryRestore, enabled = !state.restoring) {
                                        Text(if (state.restoring) "Connecting…" else "Try Again")
                                    }
                                    TextButton(onClick = engine::forgetSavedLogin, enabled = !state.restoring) {
                                        Text("Forget sign-in on this device")
                                    }
                                }
                            }
                            state.restoring -> Box(Modifier.fillMaxSize())
                            state.account == null -> SignInScreen()
                            else -> MainShell()
                        }
                    }
                }
            }
        }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        intent.data?.let(engine::claim)
        handlePush(intent)
    }

    override fun onStop() {
        // A background app must never silently resume the camera. Screen projection has its own system control.
        if (!isFinishing && !isChangingConfigurations) engine.video.value?.stopCamera()
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        if (!isFinishing) engine.syncPush()
    }

    private fun handlePush(intent: Intent) {
        if (intent.action != Push.ACTION) return
        engine.pushTap.value = PushTap(intent.getStringExtra("deviceId") ?: return,
            intent.getStringExtra("notificationId") ?: return)
    }
}
