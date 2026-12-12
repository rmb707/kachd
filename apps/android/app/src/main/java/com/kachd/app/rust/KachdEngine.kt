package com.kachd.app.rust

import com.kachd.app.BuildConfig
import com.kachd.app.Push
import com.kachd.app.PushTap
import android.app.Application
import android.content.ContentValues
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Base64
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.*
import kotlinx.serialization.json.*
import io.livekit.android.LiveKit
import io.livekit.android.events.RoomEvent
import io.livekit.android.room.Room
import io.livekit.android.util.flow
import io.livekit.android.room.track.RemoteAudioTrack
import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant

val wire = Json { ignoreUnknownKeys = true; classDiscriminator = "op"; explicitNulls = false }

@Serializable
private data class ApiError(val code: String, val message: String)
@Serializable
private data class ApiEnvelope(val ok: Boolean, val data: JsonElement? = null, val error: ApiError? = null)

inline fun <reified T> JsonElement.decode(): T = wire.decodeFromJsonElement(this)
inline fun <reified T> JsonElement.rows(key: String): List<T> {
    val obj = this as? JsonObject
    return (obj?.get(key) ?: obj?.get("items") ?: this).decode()
}

data class AppState(
    val origin: String = "", val account: BootstrapResponse? = null, val revision: Long = 0,
    val ongoingCalls: Map<String, DmCallInfo> = emptyMap(),
    val activeCall: DmCallInfo? = null, val voice: ChannelInfo? = null, val error: String? = null,
    val restoring: Boolean = true, val restorePending: Boolean = false, val choosingServer: Boolean = false,
    val audioConnected: Boolean = false, val microphoneOn: Boolean = false, val audioError: String? = null,
    /** True only while the realtime WebSocket is connected and draining events. Drives every live dot. */
    val realtimeConnected: Boolean = false,
    /** Remote audio is silenced locally (and reported to the voice channel). */
    val deafened: Boolean = false,
    val voiceJoinedAt: Long? = null,
) {
    /** Start of the live call/voice session for the mono elapsed timer; null while ringing. */
    val liveSince: Long?
        get() = activeCall?.takeIf { it.status == "active" }?.let { runCatching { Instant.parse(it.startedAt).toEpochMilli() }.getOrNull() }
            ?: voiceJoinedAt
    val audioTarget: LiveKitTokenRequest?
        get() = CallPolicy.target(activeCall, account?.user?.id) ?: voice?.let { LiveKitTokenRequest("channel", it.id) }
}

private class SessionRejected : IllegalStateException("Your session has expired. Please sign in again.")

private data class Handoff(val origin: String, val attempt: NativeAuthStartResponse, val verifier: String)

/** A user-picked document resolved through the ContentResolver (name, MIME type and exact byte size). */
class LocalFile(val uri: Uri, val name: String, val contentType: String, val size: Long)

/** A file saved by an authenticated download (MediaStore Downloads or FileProvider uri). */
class SavedFile(val uri: Uri, val contentType: String, val name: String)

/** Filename from a Content-Disposition header (RFC 6266 filename* first, then quoted filename). */
private fun dispositionName(header: String?): String? {
    if (header.isNullOrBlank()) return null
    Regex("filename\\*=UTF-8''([^;]+)", RegexOption.IGNORE_CASE).find(header)?.groupValues?.get(1)?.let { encoded ->
        return runCatching { java.net.URLDecoder.decode(encoded.trim(), "UTF-8") }.getOrNull()
    }
    return Regex("filename=\"?([^\";]+)\"?", RegexOption.IGNORE_CASE).find(header)?.groupValues?.get(1)?.trim()
}

class KachdEngine(private val app: Application) : AndroidViewModel(app) {
    private val prefs = app.getSharedPreferences("instance", 0)
    private val secrets = SecurePrefsStore(app)
    private val mutable = MutableStateFlow(AppState(origin = prefs.getString("origin", null) ?: BuildConfig.DEFAULT_SERVER_URL))
    val recentOrigins: List<String>
        get() = prefs.getString("recentOrigins", "").orEmpty().lines().filter { it.isNotBlank() }
    val state = mutable.asStateFlow()
    private var token: String? = null
    val pushTap = MutableStateFlow<PushTap?>(null)
    private var signingOut = false

    fun syncPush(choice: Boolean? = null) {
        val account = state.value.account ?: return
        val session = token ?: return
        if (signingOut) return
        val origin = state.value.origin
        viewModelScope.launch {
            Push.sync(origin, account.user.id, session, account.capabilities.nativePush, choice)
        }
    }

    fun testLocalAlert() {
        val state = state.value
        val account = state.account ?: return
        val session = token ?: return
        if (!signingOut && Push.allowsTest(state.origin, account.capabilities.nativePush)) action {
            Push.localAlert(state.origin, account.user.id, session, account.capabilities.nativePush)
        }
    }

    fun acceptsPush(tap: PushTap): Boolean {
        val user = state.value.account?.user?.id ?: return false
        return !signingOut && Push.bound(tap, state.value.origin, user, token ?: return false)
    }
    private val currentVideo = MutableStateFlow<CallVideo?>(null)
    internal val video = currentVideo.asStateFlow()
    private var callRevision = 0L
    private var ringCheck: Job? = null
    private var room: Room? = null
    private var roomTarget: LiveKitTokenRequest? = null
    private var roomEvents: Job? = null
    private val audioLock = Mutex()
    private val voiceLock = Mutex()
    private val lock = Mutex()
    private var events: Job? = null
    private var handoff: Handoff? = null
    @Volatile private var generation = 0L

    init { restoreSavedLogin() }

    fun retryRestore() {
        if (mutable.value.restorePending && !mutable.value.restoring) restoreSavedLogin()
    }

    private fun restoreSavedLogin() {
        mutable.update { it.copy(restoring = true, error = null) }
        viewModelScope.launch {
            try {
                val origin = mutable.value.origin
                val base = origin.takeIf { it.isNotBlank() }?.let { canonical(it) }
                val saved = base?.let { withContext(Dispatchers.IO) { secrets.read(it, "session") } }
                if (base != null && saved != null) {
                    configure(base)
                    try {
                        val account = call(Command.RestoreSession(base, saved)).decode<BootstrapResponse>()
                        finish(base, saved, account)
                    } catch (_: SessionRejected) {
                        withContext(Dispatchers.IO) { secrets.removeToken(base) }
                    }
                }
                if (token == null) {
                    pushTap.value = null
                    Push.forget()
                }
                mutable.update { it.copy(restorePending = false) }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                // Do not discard a valid login, pending notification or push
                // consent just because the network or keystore is unavailable.
                mutable.update { it.copy(restorePending = true) }
            } finally { mutable.update { it.copy(restoring = false) } }
        }
    }

    fun forgetSavedLogin() {
        val current = mutable.value
        if (!current.restorePending || current.restoring || current.account != null) return
        mutable.update { it.copy(restoring = true) }
        action {
            try {
                val base = canonical(current.origin)
                withContext(Dispatchers.IO) { secrets.removeToken(base) }
                pushTap.value = null
                Push.forget()
                mutable.update { it.copy(restorePending = false) }
            } finally { mutable.update { it.copy(restoring = false) } }
        }
    }

    fun showError(e: Throwable) { mutable.update { it.copy(error = e.localizedMessage ?: "Something went wrong.") } }
    fun clearError() { mutable.update { it.copy(error = null) } }
    fun refresh() { mutable.update { it.copy(revision = it.revision + 1) } }
    fun action(work: suspend () -> Unit) = viewModelScope.launch {
        try { work() } catch (e: CancellationException) { throw e } catch (e: Exception) { showError(e) }
    }

    suspend fun call(command: Command): JsonElement = invoke { wire.encodeToString<Command>(command) }

    suspend fun platformCall(op: String, fields: JsonObjectBuilder.() -> Unit = {}): JsonElement = invoke {
        buildJsonObject { put("op", op); fields() }.toString()
    }

    suspend fun subscribe(channel: String, enabled: Boolean = true) {
        if (enabled) call(Command.ConnectRealtime)
        platformCall("send_realtime") {
            putJsonObject("frame") {
                put("type", if (enabled) "subscribe" else "unsubscribe")
                putJsonArray("channel_ids") { add(channel) }
                putJsonArray("conversation_ids") {}
                putJsonArray("community_ids") {}
            }
        }
    }

    suspend fun syncPrivateInbox(conversation: String? = null): Long {
        call(Command.MlsSyncInbox)
        return 0L
    }

    private suspend fun invoke(encode: () -> String): JsonElement {
        val session = generation
        val result = withContext(Dispatchers.IO) {
            lock.withLock {
                if (session != generation) throw CancellationException()
                val payload = encode().toByteArray(Charsets.UTF_8)
                val response = try {
                    KachdNative.nativeCall(payload)
                } finally {
                    payload.fill(0)
                }
                val decoded = try {
                    String(response, Charsets.UTF_8)
                } finally {
                    response.fill(0)
                }
                Http.unpack(decoded)
            }
        }
        if (session != generation) throw CancellationException()
        return result
    }

    suspend fun mutate(command: Command) { call(command); refresh() }

    companion object {
        const val LOCAL_ORIGIN = "http://127.0.0.1:8080"

        fun canonical(input: String): String {
            val text = input.trim()
            require(text.none { it.isWhitespace() || it in "@%\\" }) { "Enter a server origin without credentials." }
            val bareHost = text.substringBefore(':').removeSuffix("/").lowercase()
            val defaultScheme = if (BuildConfig.DEBUG && bareHost in listOf("localhost", "127.0.0.1")) "http" else "https"
            val uri = runCatching { URI(if ("://" in text) text else "$defaultScheme://$text") }
                .getOrElse { throw IllegalArgumentException("Enter a valid server origin.") }
            val scheme = uri.scheme?.lowercase()
            val host = uri.host?.lowercase()
            val local = BuildConfig.DEBUG && scheme == "http" && host in listOf("localhost", "127.0.0.1")
            require((scheme == "https" || local) && !host.isNullOrEmpty() && uri.userInfo == null &&
                uri.rawAuthority?.endsWith(":") == false &&
                (uri.port == -1 || uri.port in 1..65535) && uri.path.orEmpty() in listOf("", "/") &&
                uri.query == null && uri.fragment == null) { "Enter an HTTPS server origin." }
            val defaultPort = if (local) 80 else 443
            return URI(scheme, null, host, if (uri.port == defaultPort) -1 else uri.port, null, null, null).toASCIIString()
        }
    }

    suspend fun discover(input: String): InstanceDescriptor {
        val base = canonical(input)
        val info = call(Command.DiscoverInstance(base)).decode<InstanceDescriptor>()
        require(canonical(info.canonicalOrigin) == base) { "Enter the server's canonical origin: ${info.canonicalOrigin}" }
        rememberOrigin(base)
        return info
    }

    private fun rememberOrigin(base: String) {
        val recent = (listOf(base) + recentOrigins.filter { it != base }).take(5)
        prefs.edit().putString("recentOrigins", recent.joinToString("\n")).apply()
    }

    private suspend fun configure(base: String) {
        val digest = MessageDigest.getInstance("SHA-256").digest(base.toByteArray()).joinToString("") { "%02x".format(it) }
        val dir = File(app.noBackupFilesDir, digest)
        val key = withContext(Dispatchers.IO) { dir.mkdirs(); secrets.storageKey(base) }
        call(Command.ConfigureInstance(base, dir.absolutePath, key))
    }

    suspend fun login(command: Command, base: String) {
        configure(base)
        val session = call(command).decode<AuthSessionResponse>()
        finish(base, session.token, call(Command.Bootstrap).decode())
    }

    private suspend fun finish(base: String, saved: String, account: BootstrapResponse) {
        require(canonical(account.canonicalOrigin) == base) { "The server origin changed." }
        withContext(Dispatchers.IO) { secrets.write(base, "session", saved) }
        prefs.edit().putString("origin", base).apply()
        token = saved
        signingOut = false
        rememberOrigin(base)
        mutable.update { it.copy(origin = base, account = account, choosingServer = false) }
        syncPush()
        events?.cancel()
        events = viewModelScope.launch {
            var connected = false
            var recovery: Job? = null
            while (isActive) {
                try {
                    if (!connected) {
                        call(Command.ConnectRealtime)
                        connected = true
                        // A slow or unavailable call history must never block the realtime event pump.
                        if (account.capabilities.dmCalls && account.capabilities.livekitConfigured) {
                            recovery?.cancel()
                            recovery = launch { recoverCall() }
                        }
                    }
                    val batch = call(Command.DrainRealtimeEvents).rows<JsonObject>("events")
                    if (!mutable.value.realtimeConnected) mutable.update { it.copy(realtimeConnected = true) }
                    batch.forEach { event ->
                        runCatching { event["call"]?.decode<DmCallInfo>() }.getOrNull()?.let { call ->
                            // Even a missed hangup must invalidate an older in-flight history response.
                            callRevision++
                            mutable.update { it.copy(ongoingCalls = CallPolicy.updateInvitations(it.ongoingCalls, call, account.user.id)) }
                            val previous = mutable.value.activeCall
                            val next = CallPolicy.onEvent(previous, call, account.user.id, mutable.value.voice != null)
                            if (previous != next) setCall(next)
                        }
                    }
                    if (batch.any { it["type"]?.jsonPrimitive?.content !in listOf("pong", "typing_started", "error") }) refresh()
                } catch (e: CancellationException) { throw e } catch (_: Exception) {
                    recovery?.cancel()
                    connected = false
                    mutable.update { it.copy(realtimeConnected = false) }
                }
                delay(if (connected) 350 else 5000)
            }
        }
    }

    private suspend fun recoverCall() {
        val revision = callRevision
        val calls = try {
            rest("/api/v1/dm-calls").rows<DmCallInfo>("calls")
        } catch (cancel: CancellationException) { throw cancel }
        catch (_: Exception) { return } // Optional on older servers. Keep receiving live invites.
        if (!signingOut && revision == callRevision) {
            val state = mutable.value
            val user = state.account?.user?.id ?: return
            mutable.update { it.copy(ongoingCalls = CallPolicy.invitations(calls, user)) }
            setCall(CallPolicy.restore(calls, user, state.activeCall?.id, state.voice != null))
        }
    }

    suspend fun connectAudio(target: LiveKitTokenRequest?) = audioLock.withLock {
        if (target != mutable.value.audioTarget) return@withLock
        // Activity recreation must not discard an active projection or reconnect the same identity.
        if (target != null && roomTarget == target && room != null && mutable.value.audioConnected) return@withLock
        releaseAudio()
        mutable.update { it.copy(audioConnected = false, microphoneOn = false, deafened = false, audioError = null) }
        if (target == null || signingOut) return@withLock
        var next: Room? = null
        try {
            val access = rest("/api/v1/livekit/token", "POST", wire.encodeToString(target)).decode<LiveKitTokenResponse>()
            val connected = LiveKit.create(app)
            next = connected
            connected.connect(access.url, access.token)
            ensureCurrent(target, connected)
            room = connected
            roomTarget = target
            val media = CallVideo(app, viewModelScope, connected,
                current = { room === connected && mutable.value.audioTarget == target && !signingOut },
                presenceChanged = {
                    if (target.roomKind == "channel") action {
                        audioLock.withLock {
                            if (room === connected && mutable.value.audioTarget == target && !signingOut)
                                updateVoiceMute(target.targetId, muted = !mutable.value.microphoneOn)
                        }
                    }
                })
            currentVideo.value = media
            mutable.update { it.copy(audioConnected = true) }
            roomEvents = viewModelScope.launch {
                connected.events.events.collect { event ->
                    if (room !== connected) return@collect
                    if (event is RoomEvent.TrackSubscribed && mutable.value.deafened) {
                        (event.track as? RemoteAudioTrack)?.setVolume(0.0)
                    }
                    if (event is RoomEvent.Disconnected) {
                        releaseAudio()
                        mutable.update { it.copy(audioConnected = false, microphoneOn = false, audioError = "Call disconnected.") }
                    } else media.refresh()
                }
            }
            media.refresh()
        } catch (e: CancellationException) {
            if (room === next) releaseAudio() else next?.release()
            throw e
        } catch (e: Exception) {
            if (room === next) releaseAudio() else next?.release()
            mutable.update { it.copy(audioConnected = false, audioError = "Couldn’t connect to this call.") }
        }
    }

    private suspend fun ensureCurrent(target: LiveKitTokenRequest, connected: Room) {
        currentCoroutineContext().ensureActive()
        if (signingOut || mutable.value.audioTarget != target) throw CancellationException()
        // Signaling can return before ICE is ready. Observe the state rather than losing that transition.
        val ready = withTimeoutOrNull(20_000) {
            connected::state.flow.first { it == Room.State.CONNECTED || it == Room.State.DISCONNECTED }
        }
        check(ready == Room.State.CONNECTED)
        if (signingOut || mutable.value.audioTarget != target) throw CancellationException()
    }

    private fun releaseAudio() {
        roomEvents?.cancel()
        roomEvents = null
        val previous = room
        room = null
        roomTarget = null
        currentVideo.value?.close()
        currentVideo.value = null
        previous?.let { try { it.disconnect() } finally { it.release() } }
        mutable.update { it.copy(audioConnected = false, microphoneOn = false) }
    }

    override fun onCleared() {
        releaseAudio()
        super.onCleared()
    }

    internal suspend fun setMicrophone(session: CallVideo, enabled: Boolean) = audioLock.withLock {
        if (session !== video.value || (enabled && mutable.value.deafened)) return@withLock
        val connected = room ?: return@withLock
        val target = mutable.value.audioTarget
        check(connected.localParticipant.setMicrophoneEnabled(enabled)) { "Couldn’t change microphone access." }
        if (room !== connected) return@withLock
        try {
            if (target?.roomKind == "channel") updateVoiceMute(target.targetId, !enabled)
        } catch (e: Exception) {
            if (room === connected) {
                if (enabled) connected.localParticipant.setMicrophoneEnabled(false)
                mutable.update { it.copy(microphoneOn = false) }
            }
            throw e
        }
        if (room === connected) mutable.update { it.copy(microphoneOn = enabled) }
    }

    private suspend fun updateVoiceMute(id: String, muted: Boolean) {
        rest("/api/v1/voice/$id/join", "POST",
            wire.encodeToString(VoiceJoinRequest(muted = muted, deafened = mutable.value.deafened,
                videoEnabled = roomTarget == LiveKitTokenRequest("channel", id) && video.value?.state?.value?.broadcasting == true)))
    }

    /** Deafen silences every remote audio track locally, mutes the microphone and reports the state to voice channels. */
    internal suspend fun setDeafened(session: CallVideo, enabled: Boolean) = audioLock.withLock {
        if (session !== video.value) return@withLock
        val connected = room ?: return@withLock
        if (enabled && mutable.value.microphoneOn) {
            check(connected.localParticipant.setMicrophoneEnabled(false)) { "Couldn’t mute the microphone." }
            if (room !== connected) return@withLock
        }
        connected.remoteParticipants.values.forEach { participant ->
            participant.audioTrackPublications.forEach { (_, track) ->
                (track as? RemoteAudioTrack)?.setVolume(if (enabled) 0.0 else 1.0)
            }
        }
        mutable.update { it.copy(deafened = enabled, microphoneOn = if (enabled) false else it.microphoneOn) }
        val target = mutable.value.audioTarget
        if (target?.roomKind == "channel") {
            updateVoiceMute(target.targetId, muted = !mutable.value.microphoneOn)
        }
    }

    suspend fun toggleVoiceChannel(channel: ChannelInfo) = voiceLock.withLock {
        val previous = mutable.value.voice
        check(mutable.value.activeCall == null || previous?.id == channel.id) { "End your current call first." }
        if (previous != null) {
            setVoice(null)
            mutate(Command.LeaveVoiceChannel(previous.id))
        }
        if (previous?.id != channel.id) {
            updateVoiceMute(channel.id, muted = true)
            setVoice(channel)
            refresh()
        }
    }

    suspend fun reloadProfile() {
        val account = call(Command.Bootstrap).decode<BootstrapResponse>()
        mutable.update { it.copy(account = account) }
    }

    suspend fun joinOngoingCall(invite: DmCallInfo) = voiceLock.withLock {
        val state = mutable.value
        val user = state.account?.user?.id ?: return@withLock
        check(state.activeCall == null && state.voice == null && !signingOut) { "Leave the current call or voice channel first." }
        check(state.ongoingCalls[invite.conversationId]?.id == invite.id) { "This call is no longer available." }
        val result = call(Command.AcceptDmCall(invite.id))
        val joined = ((result as? JsonObject)?.get("activeCall") ?: result).decode<DmCallInfo>()
        val now = mutable.value
        // The realtime answer can arrive first. A hangup or a different room wins over this response.
        if (now.activeCall?.id == invite.id) return@withLock
        if (signingOut || now.activeCall != null || now.voice != null || now.ongoingCalls[invite.conversationId]?.id != invite.id)
            throw CancellationException()
        check(joined.id == invite.id && joined.conversationId == invite.conversationId &&
            joined.status == "active" && user in joined.participantIds) { "Couldn’t join this call." }
        mutable.update { it.copy(ongoingCalls = it.ongoingCalls - invite.conversationId) }
        setCall(joined)
    }

    fun setCall(call: DmCallInfo?) {
        if (mutable.value.activeCall != call) {
            ringCheck?.cancel()
            ringCheck = null
            if (call?.status == "ringing") ringCheck = viewModelScope.launch {
                delay(CallPolicy.ringCheckDelay(call))
                // Reconcile only this call. A late answer or hangup always wins over the read.
                val latest = try {
                    rest("/api/v1/dm-calls").rows<DmCallInfo>("calls").firstOrNull { it.id == call.id }
                } catch (cancel: CancellationException) { throw cancel }
                catch (_: Exception) { null }
                val state = mutable.value
                val user = state.account?.user?.id ?: return@launch
                if (!signingOut && state.activeCall == call) {
                    ringCheck = null
                    if (latest != null) mutable.update { it.copy(ongoingCalls = CallPolicy.updateInvitations(it.ongoingCalls, latest, user)) }
                    setCall(latest?.takeIf { it.status == "active" && user in it.participantIds && state.voice == null })
                }
            }
        }
        callRevision++
        mutable.update { it.copy(activeCall = call) }
        if (roomTarget != mutable.value.audioTarget) releaseAudio()
    }
    private fun setVoice(channel: ChannelInfo?) {
        mutable.update { it.copy(voice = channel, voiceJoinedAt = channel?.let { _ -> System.currentTimeMillis() }) }
        if (roomTarget != mutable.value.audioTarget) releaseAudio()
    }

    suspend fun signOut(chooseServer: Boolean = false) {
        val base = mutable.value.origin
        signingOut = true
        ringCheck?.cancel()
        ringCheck = null
        releaseAudio()
        pushTap.value = null
        val account = mutable.value.account
        val session = token
        if (account != null && session != null) {
            Push.sync(base, account.user.id, session, false, choice = false, logout = true)
        } else Push.forget()
        mutable.value.voice?.let { runCatching { call(Command.LeaveVoiceChannel(it.id)) } }
        mutable.value.activeCall?.takeIf { mutable.value.audioTarget?.targetId == it.id }?.let {
            runCatching { call(Command.EndDmCall(it.id)) }
        }
        val failure = try {
            call(Command.Logout)
            null
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { "You signed out on this device. The server could not confirm session revocation." }
        withContext(Dispatchers.IO) { secrets.removeToken(base) }
        generation++; events?.cancel(); token = null; handoff = null
        mutable.value = AppState(origin = base, restoring = false, choosingServer = chooseServer, error = failure)
        connectAudio(null)
    }

    suspend fun rest(path: String, method: String = "GET", body: String? = null, publicOrigin: String? = null): JsonElement {
        require(path.startsWith("/api/v1/") || (publicOrigin == null && path.startsWith("/api/secure/v1/")))
        val session = generation
        val base = canonical(publicOrigin ?: mutable.value.origin)
        val credential = if (publicOrigin == null) requireNotNull(token) else null
        val response = Http.request(base, path, method, body, credential)
        if (session != generation) throw CancellationException()
        return response
    }

    internal object Http {
        fun unpack(json: String): JsonElement {
            val result = wire.decodeFromString<ApiEnvelope>(json)
            if (!result.ok && result.error?.code == "unauthorized") throw SessionRejected()
            check(result.ok) { result.error?.message ?: "The server declined the request." }
            return result.data ?: JsonNull
        }

        suspend fun request(base: String, path: String, method: String, body: String?, credential: String?) = withContext(Dispatchers.IO) {
            val connection = URI(base + path).toURL().openConnection() as HttpURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.requestMethod = method
                val shortRequest = path.startsWith("/api/v1/push/") || path == "/api/v1/dm-calls"
                connection.connectTimeout = if (shortRequest) 4000 else 15000
                connection.readTimeout = if (shortRequest) 5000 else 30000
                credential?.let { connection.setRequestProperty("Authorization", "Bearer $it") }
                body?.let {
                    connection.doOutput = true
                    connection.setRequestProperty("Content-Type", "application/json")
                    connection.outputStream.use { out -> out.write(it.toByteArray()) }
                }
                val code = connection.responseCode
                if (code == 204) JsonNull else {
                    val stream = if (code in 200..299) connection.inputStream else connection.errorStream
                    unpack(stream?.bufferedReader()?.use { it.readText() } ?: error("Server returned HTTP $code"))
                }
            } finally { connection.disconnect() }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Authenticated file transfer: Vault uploads, message attachments and Downloads saves.
    // -----------------------------------------------------------------------------------------

    suspend fun describe(uri: Uri): LocalFile = withContext(Dispatchers.IO) {
        val resolver = app.contentResolver
        var name: String? = null
        var size = -1L
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIndex >= 0 && !cursor.isNull(nameIndex)) name = cursor.getString(nameIndex)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) size = cursor.getLong(sizeIndex)
            }
        }
        if (size < 0) {
            size = resolver.openInputStream(uri)?.use { input ->
                val buffer = ByteArray(64 * 1024)
                var total = 0L
                while (true) { val read = input.read(buffer); if (read < 0) break; total += read }
                total
            } ?: error("Couldn’t read this file.")
        }
        val clean = (name ?: uri.lastPathSegment ?: "file").substringAfterLast('/').trim().take(200).ifBlank { "file" }
        LocalFile(uri, clean, resolver.getType(uri)?.takeIf { it.isNotBlank() } ?: "application/octet-stream", size)
    }

    private fun serverMessage(body: String?, code: Int): String =
        body?.let { text -> runCatching { wire.decodeFromString<ApiEnvelope>(text).error?.message }.getOrNull() }
            ?: "Upload failed (HTTP $code)."

    /** Streams bytes to a presigned or local upload URL. The bearer token is never sent to upload targets. */
    private suspend fun putBytes(url: String, file: LocalFile, progress: (Float) -> Unit) = withContext(Dispatchers.IO) {
        val target = URI(url)
        val scheme = target.scheme?.lowercase()
        require(scheme == "https" || (scheme == "http" && url.startsWith(canonical(mutable.value.origin) + "/"))) {
            "The server returned an insecure upload address."
        }
        val connection = target.toURL().openConnection() as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.requestMethod = "PUT"
            connection.connectTimeout = 15000
            connection.readTimeout = 120000
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", file.contentType)
            connection.setFixedLengthStreamingMode(file.size)
            app.contentResolver.openInputStream(file.uri)?.use { input ->
                connection.outputStream.use { out ->
                    val buffer = ByteArray(64 * 1024)
                    var sent = 0L
                    while (true) {
                        ensureActive()
                        val read = input.read(buffer)
                        if (read < 0) break
                        out.write(buffer, 0, read)
                        sent += read
                        progress(if (file.size > 0) (sent.toFloat() / file.size).coerceIn(0f, 1f) else 1f)
                    }
                }
            } ?: error("Couldn’t open this file.")
            val code = connection.responseCode
            if (code !in 200..299) error(serverMessage(connection.errorStream?.bufferedReader()?.use { it.readText() }, code))
        } finally { connection.disconnect() }
    }

    /** Upload to Vault: create the file record, PUT the bytes, then confirm. Abandoned records are removed. */
    suspend fun uploadVaultFile(file: LocalFile, title: String, progress: (Float) -> Unit): VaultFileItem {
        val body = CreateVaultFileRequest(title.trim().ifBlank { file.name }.take(200), file.name, file.contentType, file.size)
        val created = rest("/api/v1/vault/files", "POST", wire.encodeToString(body)).decode<CreateVaultFileResponse>()
        try {
            putBytes(created.uploadUrl, file, progress)
        } catch (e: Exception) {
            withContext(NonCancellable) { runCatching { rest("/api/v1/vault/files/${created.file.id}", "DELETE") } }
            throw e
        }
        val confirmed = rest("/api/v1/vault/files/${created.file.id}/confirm", "POST").decode<VaultFileItem>()
        refresh()
        return confirmed
    }

    /** Presign → PUT → confirm. Returns the attachment ref whose id is attached to the next message send. */
    suspend fun uploadAttachment(file: LocalFile, channelId: String?, progress: (Float) -> Unit): AttachmentRef {
        val body = PresignAttachmentRequest(file.name, file.contentType, file.size, channelId)
        val ticket = rest("/api/v1/attachments/presign", "POST", wire.encodeToString(body)).decode<PresignAttachmentResponse>()
        require(ticket.uploadMethod.equals("PUT", ignoreCase = true)) { "Unsupported upload method." }
        putBytes(ticket.uploadUrl, file, progress)
        return rest("/api/v1/attachments/confirm", "POST", wire.encodeToString(ConfirmAttachmentRequest(ticket.attachmentId)))
            .decode<AttachmentRef>()
    }

    /**
     * Authenticated download of an API resource into the public Downloads collection (Android 10+) or the app's
     * shareable download folder. Redirects to object storage are followed without the bearer token.
     */
    suspend fun download(path: String, filename: String, contentType: String): SavedFile {
        require(path.startsWith("/api/v1/"))
        val session = generation
        val base = canonical(mutable.value.origin)
        val credential = requireNotNull(token)
        val saved = withContext(Dispatchers.IO) {
            var target = URI(base + path)
            var authorized = true
            var hops = 0
            while (true) {
                val connection = target.toURL().openConnection() as HttpURLConnection
                try {
                    connection.instanceFollowRedirects = false
                    connection.connectTimeout = 15000
                    connection.readTimeout = 120000
                    if (authorized) connection.setRequestProperty("Authorization", "Bearer $credential")
                    val code = connection.responseCode
                    if (code in 300..399) {
                        val location = connection.getHeaderField("Location") ?: error("Download failed (HTTP $code).")
                        val next = target.resolve(location)
                        require(next.scheme.equals("https", true) || next.toString().startsWith("$base/")) {
                            "The server redirected to an insecure download address."
                        }
                        authorized = authorized && next.toString().startsWith("$base/")
                        target = next
                        require(++hops <= 4) { "Too many redirects." }
                        continue
                    }
                    if (code !in 200..299) error(serverMessage(connection.errorStream?.bufferedReader()?.use { it.readText() }, code)
                        .replace("Upload failed", "Download failed"))
                    val type = connection.contentType?.substringBefore(';')?.trim()?.takeIf { it.isNotEmpty() }
                        ?: contentType.substringBefore(';').trim().ifEmpty { "application/octet-stream" }
                    val name = dispositionName(connection.getHeaderField("Content-Disposition"))?.takeIf { it.isNotBlank() } ?: filename
                    return@withContext SavedFile(connection.inputStream.use { save(it, name, type) }, type, name)
                } finally { connection.disconnect() }
            }
            @Suppress("UNREACHABLE_CODE")
            error("Download failed.")
        }
        if (session != generation) throw CancellationException()
        return saved
    }

    private fun save(input: InputStream, filename: String, type: String): Uri {
        val name = filename.replace(Regex("[\\\\/:*?\"<>|\\p{Cntrl}]"), "_").trim().take(120).ifBlank { "download" }
        val resolver = app.contentResolver
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                put(MediaStore.MediaColumns.MIME_TYPE, type)
                put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Kachd")
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: error("Couldn’t save to Downloads.")
            try {
                resolver.openOutputStream(uri)?.use { out -> input.copyTo(out) } ?: error("Couldn’t save to Downloads.")
                resolver.update(uri, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
                return uri
            } catch (e: Exception) {
                resolver.delete(uri, null, null)
                throw e
            }
        }
        val dir = (app.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: File(app.filesDir, "downloads")).apply { mkdirs() }
        val stem = name.substringBeforeLast('.', name)
        val extension = name.substringAfterLast('.', "").let { if (it.isEmpty()) "" else ".$it" }
        var file = File(dir, name)
        var copy = 1
        while (file.exists()) file = File(dir, "$stem (${copy++})$extension")
        file.outputStream().use { input.copyTo(it) }
        return FileProvider.getUriForFile(app, "${app.packageName}.files", file)
    }

    suspend fun startOidc(base: String): Uri {
        fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val verifier = b64(ByteArray(32).also(SecureRandom()::nextBytes))
        val challenge = b64(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))
        val body = NativeAuthStartRequest("${BuildConfig.APPLICATION_ID}.auth://callback", challenge, "android")
        val attempt = rest("/api/v1/auth/native/start", "POST", wire.encodeToString(body), base).decode<NativeAuthStartResponse>()
        val browser = URI(attempt.authorizeUrl)
        require(canonical("${browser.scheme}://${browser.rawAuthority}") == base)
        handoff = Handoff(base, attempt, verifier)
        return Uri.parse(attempt.authorizeUrl)
    }

    fun cancelHandoff() { handoff = null }
    fun claim(uri: Uri) {
        val pending = handoff ?: return
        if (uri.scheme != "${BuildConfig.APPLICATION_ID}.auth" || uri.host != "callback" || !uri.path.isNullOrEmpty() ||
            uri.userInfo != null || uri.fragment != null || uri.port != -1) return
        val code = uri.getQueryParameters("code").singleOrNull()?.takeIf { it.isNotBlank() } ?: return
        handoff = null
        action {
            require(Instant.parse(pending.attempt.expiresAt).isAfter(Instant.now())) { "Sign-in attempt expired." }
            val body = NativeAuthClaimRequest(pending.attempt.attemptId, code, pending.verifier)
            val result = rest("/api/v1/auth/native/claim", "POST", wire.encodeToString(body), pending.origin).decode<AuthSessionResponse>()
            configure(pending.origin)
            val account = call(Command.RestoreSession(pending.origin, result.token)).decode<BootstrapResponse>()
            finish(pending.origin, result.token, account)
        }
    }
}
