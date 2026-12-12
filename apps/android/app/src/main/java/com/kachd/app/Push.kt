package com.kachd.app

import android.Manifest
import android.app.*
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.installations.FirebaseInstallations
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.kachd.app.rust.KachdEngine
import com.kachd.app.rust.SecurePrefsStore
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.tasks.await
import kotlinx.serialization.json.*
import java.security.MessageDigest
import java.time.ZoneId

class KachdApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        Push.start(this)
    }
}

data class PushStatus(val enabled: Boolean = false, val available: Boolean = false,
    val detail: String = "Checking push availability…", val retry: Boolean = false)

data class PushTap(val device: String, val notification: String)

object Push {
    const val CHANNEL = "private-alerts"
    const val ACTION = "com.kachd.app.OPEN_ALERT"
    private const val DEVICES = "/api/v1/push/devices"
    private val uuid = Regex("[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
    private lateinit var app: Application
    private val prefs get() = app.getSharedPreferences("push", Context.MODE_PRIVATE)
    private val manager get() = app.getSystemService(NotificationManager::class.java)!!
    private val lock = Mutex()
    private var registered: Pair<String, String>? = null
    private val configured get() = BuildConfig.FCM_APP_ID.isNotEmpty()
    private val enabled get() = prefs.getBoolean("enabled", false)
    val status = MutableStateFlow(PushStatus())

    fun start(application: Application) {
        app = application
        if (configured && enabled && permitted()) runCatching { messaging() }
    }

    private fun messaging(): FirebaseMessaging {
        if (FirebaseApp.getApps(app).isEmpty()) {
            FirebaseApp.initializeApp(app, FirebaseOptions.Builder()
                .setApplicationId(BuildConfig.FCM_APP_ID).setApiKey(BuildConfig.FCM_API_KEY)
                .setProjectId(BuildConfig.FCM_PROJECT_ID).setGcmSenderId(BuildConfig.FCM_SENDER_ID).build())
        }
        return FirebaseMessaging.getInstance()
    }

    fun permitted(): Boolean = (Build.VERSION.SDK_INT < 33 ||
        app.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) &&
        manager.areNotificationsEnabled() && manager.getNotificationChannel(CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE

    private fun fingerprint(session: String) = MessageDigest.getInstance("SHA-256")
        .digest(session.toByteArray()).joinToString("") { "%02x".format(it) }

    private fun matches(origin: String, user: String, session: String) = prefs.getString("origin", null) == origin &&
        prefs.getString("user", null) == user && prefs.getString("session", null) == fingerprint(session)

    fun bound(tap: PushTap, origin: String, user: String, session: String) = matches(origin, user, session) && accepts(tap)

    private val localTest get() = BuildConfig.DEBUG && BuildConfig.APPLICATION_ID == "com.kachd.app.localqa" && !configured
    private fun accepts(tap: PushTap) = (configured || localTest) && enabled && uuid.matches(tap.notification) &&
        uuid.matches(tap.device) && prefs.getString("device", null) == tap.device

    @Synchronized private fun clear() {
        registered = null
        if (enabled) manager.cancelAll()
        prefs.edit().clear().apply()
        if (FirebaseApp.getApps(app).isNotEmpty()) runCatching {
            FirebaseMessaging.getInstance().isAutoInitEnabled = false
        }
        status.value = PushStatus()
    }

    suspend fun forget() = lock.withLock { clear() }

    suspend fun sync(origin: String, user: String, session: String, native: Boolean, choice: Boolean? = null,
                     logout: Boolean = false) = lock.withLock {
        if (prefs.contains("origin") && !matches(origin, user, session)) clear()
        val removing = choice == false && (enabled || prefs.getBoolean("pendingDelete", false))
        if (removing) {
            clear()
            prefs.edit().putString("origin", origin).putString("user", user).putString("session", fingerprint(session))
                .putBoolean("pendingDelete", true).apply()
        }
        try {
            if (prefs.getBoolean("pendingDelete", false)) {
                if (FirebaseApp.getApps(app).isNotEmpty()) {
                    runCatching { withTimeout(4000) { FirebaseMessaging.getInstance().unregister().await() } }
                }
                KachdEngine.Http.request(origin, "$DEVICES/current", "DELETE", null, session)
                prefs.edit().clear().apply()
            }
            if (logout) return@withLock
            if (!configured) {
                status.value = PushStatus(detail = "This build has no Firebase configuration.")
                return@withLock
            }
            if (enabled && !permitted()) {
                registered = null
                if (prefs.contains("device")) {
                    KachdEngine.Http.request(origin, "$DEVICES/current", "DELETE", null, session)
                    prefs.edit().remove("device").apply()
                    manager.cancelAll()
                }
            }
            val supported = native && KachdEngine.Http.request(origin, "/api/v1/push/capabilities", "GET", null, session)
                .jsonObject["android"]?.jsonPrimitive?.booleanOrNull == true
            if (!supported) {
                registered = null
                status.value = PushStatus(enabled, enabled, "Android push is unavailable on this server.")
                return@withLock
            }
            if (choice == true) {
                prefs.edit().putString("origin", origin).putString("user", user).putString("session", fingerprint(session))
                    .putBoolean("enabled", true).apply()
            }
            if (!enabled) {
                status.value = PushStatus(available = true, detail = "Use Google Firebase for private alerts on this device.")
                return@withLock
            }
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "Private alerts", NotificationManager.IMPORTANCE_HIGH))
            if (!permitted()) {
                registered = null
                status.value = PushStatus(true, true, "Blocked by Android notification settings.")
                return@withLock
            }
            if (registered == null) status.value = PushStatus(true, true, "Registering this device…")
            val client = messaging()
            client.isAutoInitEnabled = true
            val fid = withTimeout(15000) {
                client.register().await()
                FirebaseInstallations.getInstance().id.await()
            }
            register(origin, session, fid)
        } catch (failure: Exception) {
            currentCoroutineContext().ensureActive()
            registered = null
            status.value = PushStatus(enabled, enabled, if (prefs.getBoolean("pendingDelete", false))
                "Off locally. Retry to remove the server registration." else "Could not verify push registration.", true)
        } finally {
            if (logout) clear()
        }
    }

    private suspend fun register(origin: String, session: String, fid: String) {
        // Distinguish FIDs from older token targets without guessing by length.
        require(fid.isNotBlank())
        val token = "fid:$fid"
        val zone = ZoneId.systemDefault().id
        val registration = fingerprint(token) to zone
        if (registration == registered) {
            status.value = PushStatus(true, true, "Private alerts are on for this account.")
            return
        }
        val body = buildJsonObject {
            put("platform", "android")
            put("environment", "production")
            put("token", token)
            put("timeZone", zone)
        }
        val device = KachdEngine.Http.request(origin, DEVICES, "POST", body.toString(), session).jsonObject
        val id = device.getValue("id").jsonPrimitive.content
        require(uuid.matches(id) && device.getValue("platform").jsonPrimitive.content == "android" &&
            device.getValue("environment").jsonPrimitive.content == "production")
        prefs.edit().putString("device", id).apply()
        registered = registration
        status.value = PushStatus(true, true, "Private alerts are on for this account.")
    }

    // Explicit, provider-free emulator check. Only the isolated debug app can
    // bind a synthetic installation, and only against the disposable server.
    fun allowsTest(origin: String, native: Boolean) = localTest && origin == "http://127.0.0.1:18665" && !native

    internal suspend fun localAlert(origin: String, user: String, session: String, native: Boolean) {
        val tap = lock.withLock {
            check(allowsTest(origin, native) && permitted()) { "Allow notifications to test alerts." }
            val items = KachdEngine.Http.request(origin, "/api/v1/notifications?unread=true&limit=1", "GET", null, session)
                .jsonObject.getValue("items").jsonArray
            val notification = items.firstOrNull()?.jsonObject?.get("id")?.jsonPrimitive?.content
                ?: error("Create an unread local alert first.")
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "Private alerts", NotificationManager.IMPORTANCE_HIGH))
            prefs.edit().putString("origin", origin).putString("user", user).putString("session", fingerprint(session))
                .putBoolean("enabled", true).apply()
            register(origin, session, java.util.UUID.randomUUID().toString())
            status.value = PushStatus(detail = "Local test only. Firebase is off.")
            PushTap(checkNotNull(prefs.getString("device", null)), notification)
        }
        delay(6000)
        if (bound(tap, origin, user, session)) deliver(tap)
    }

    suspend fun rotate(fid: String) = lock.withLock {
        if (!configured || !enabled || !permitted()) return@withLock
        val origin = prefs.getString("origin", null) ?: return@withLock
        val session = SecurePrefsStore(app).read(origin, "session") ?: return@withLock
        if (prefs.getString("session", null) != fingerprint(session)) return@withLock
        try {
            // A queued callback must not supersede a newer installation.
            if (withTimeout(4000) { FirebaseInstallations.getInstance().id.await() } == fid) {
                register(origin, session, fid)
            }
        } catch (failure: Exception) {
            registered = null
            status.value = PushStatus(true, true, "Could not refresh push registration.", true)
        }
    }

    @Synchronized fun deliver(tap: PushTap) {
        if (!accepts(tap) || !permitted()) return
        val intent = Intent(app, MainActivity::class.java).setAction(ACTION)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra("deviceId", tap.device).putExtra("notificationId", tap.notification)
        // Intent extras alone do not distinguish PendingIntents. A category
        // prevents hash collisions from sending two alerts to the same thread.
        intent.addCategory("com.kachd.app.alert.${tap.notification}")
        val pending = PendingIntent.getActivity(app, 0, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        manager.notify(tap.notification, 1, Notification.Builder(app, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_chat).setContentTitle("Kachd")
            .setContentText("You have a new alert.").setVisibility(Notification.VISIBILITY_PRIVATE)
            .setContentIntent(pending).setAutoCancel(true).build())
    }
}

class PushService : FirebaseMessagingService() {
    override fun onRegistered(fid: String) {
        runCatching { runBlocking { Push.rotate(fid) } }
    }

    override fun onMessageReceived(message: RemoteMessage) {
        val device = message.data["deviceId"] ?: return
        val notification = message.data["notificationId"] ?: return
        runCatching { Push.deliver(PushTap(device, notification)) }
    }
}
