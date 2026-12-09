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
        // One system splash (Android 12+ API, backported) held until the saved session restores: no double splash.
        installSplashScreen().setKeepOnScreenCondition { engine.state.value.restoring }
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(ObsidianBar),
            navigationBarStyle = SystemBarStyle.dark(ObsidianBar)
        )
        window.setBackgroundDrawable(ObsidianBar.toDrawable())
        intent.data?.let(engine::claim)
        setContent {
            val state by engine.state.collectAsStateWithLifecycle()
            KachdTheme {
                Surface(Modifier.fillMaxSize(), color = CanvasDeep, contentColor = Ink) {
                    CompositionLocalProvider(LocalEngine provides engine, LocalState provides state) {
                        // Errors render inline (MainShell / SignInScreen banners), never as a blocking modal.
                        when {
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
    }
}
