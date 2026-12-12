package com.kachd.app.rust

import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import com.kachd.app.MainActivity
import io.livekit.android.room.Room
import io.livekit.android.room.participant.Participant
import io.livekit.android.room.track.LocalScreencastVideoTrack
import io.livekit.android.room.track.LocalVideoTrack
import io.livekit.android.room.track.Track.Source
import io.livekit.android.room.track.VideoTrack
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

internal data class VideoTile(val id: String, val track: VideoTrack, val name: String, val screen: Boolean, val local: Boolean)
internal data class VideoState(
    val tiles: List<VideoTile> = emptyList(),
    val canUseCamera: Boolean = false, val canShare: Boolean = false,
    val cameraOn: Boolean = false, val sharing: Boolean = false,
    val startingCamera: Boolean = false,
    val reconnecting: Boolean = false,
    val problem: String? = null,
) {
    val broadcasting get() = cameraOn || sharing
}

/** Main-thread owner for one connected room. Permission results must return to this exact instance. */
internal class CallVideo(
    private val app: Application,
    private val scope: CoroutineScope,
    val room: Room,
    private val current: () -> Boolean,
    private val presenceChanged: () -> Unit,
) {
    private val mutable = MutableStateFlow(VideoState())
    val state = mutable.asStateFlow()
    private val me get() = room.localParticipant
    private val tracks = mutableMapOf<Source, LocalVideoTrack>()
    private val starting = mutableMapOf<Source, Job>()
    private var closed = false
    private var problem: String? = null

    private fun allowed(source: Source): Boolean {
        val permissions = me.permissions ?: return false
        return !closed && current() && room.state == Room.State.CONNECTED && permissions.canPublish &&
            (permissions.canPublishSources.isEmpty() || source in permissions.canPublishSources)
    }

    private fun tiles(participant: Participant): List<VideoTile> {
        val local = participant === me
        val name = if (local) "You" else participant.name?.takeIf { it.isNotBlank() } ?: "Participant"
        return participant.trackPublications.values.mapNotNull { publication ->
            val track = publication.track as? VideoTrack ?: return@mapNotNull null
            val screen = publication.source == Source.SCREEN_SHARE
            if (publication.muted || (local && (screen || tracks[Source.CAMERA] !== track))) return@mapNotNull null
            VideoTile(publication.sid, track, name, screen, local)
        }
    }

    fun refresh() {
        if (closed || !current()) return
        // Stop the underlying capture on moderation/permission changes, even when the sheet is hidden.
        if (room.state == Room.State.CONNECTED) {
            for ((source, track) in tracks.toMap()) {
                val publication = me.getTrackPublication(source)
                if (!allowed(source) || (source !in starting && (publication?.track !== track || publication.muted))) {
                    release(source)
                }
            }
        }
        val before = mutable.value
        val visible = (tiles(me) + room.remoteParticipants.values.flatMap(::tiles))
            .sortedWith(compareByDescending<VideoTile> { it.screen }.thenBy { it.local }.thenBy { it.id })
        val next = VideoState(visible, allowed(Source.CAMERA), allowed(Source.SCREEN_SHARE),
            Source.CAMERA in tracks, Source.SCREEN_SHARE in tracks,
            Source.CAMERA in starting, room.state == Room.State.RECONNECTING, problem)
        mutable.value = next
        if (before.broadcasting != next.broadcasting) presenceChanged()
    }

    fun message(text: String?) { problem = text; refresh() }
    fun startCamera() = start(Source.CAMERA, null)
    fun share(grant: Intent) = start(Source.SCREEN_SHARE, grant)
    fun stopCamera() { release(Source.CAMERA); refresh() }
    fun stopSharing() { release(Source.SCREEN_SHARE); refresh() }
    fun flip() {
        if (!allowed(Source.CAMERA) || Source.CAMERA in starting) return
        try { tracks[Source.CAMERA]?.switchCamera() }
        catch (_: Exception) { message("Couldn’t switch cameras.") }
    }

    private fun start(source: Source, grant: Intent?) {
        if (!allowed(source) || source in tracks || source in starting) return
        problem = null
        val track = try {
            if (grant == null) me.createVideoTrack() else me.createScreencastTrack(mediaProjectionPermissionResultData = grant) { ended ->
                scope.launch { if (tracks[source] === ended) stopSharing() }
            }
        } catch (_: Exception) {
            message("Capture unavailable. Check device permissions and try again.")
            return
        }
        tracks[source] = track
        // Keep the handle before the first suspension: hangup must also stop a pending publication.
        val job = scope.launch(start = kotlinx.coroutines.CoroutineStart.LAZY) {
            try {
                if (track is LocalScreencastVideoTrack) track.startForegroundService(4312, notification())
                if (tracks[source] !== track || !allowed(source)) throw CancellationException()
                track.startCapture()
                check(me.publishVideoTrack(track))
                if (tracks[source] !== track || !allowed(source)) {
                    me.unpublishTrack(track)
                    throw CancellationException()
                }
            } catch (cancel: CancellationException) {
                if (tracks[source] === track) release(source)
                throw cancel
            } catch (_: Exception) {
                if (tracks[source] === track) {
                    problem = "Couldn’t publish video. Check your connection and try again."
                    release(source)
                }
            } finally {
                if (starting[source] === coroutineContext[Job]) starting.remove(source)
                refresh()
            }
        }
        starting[source] = job
        refresh()
        job.start()
    }

    private fun notification(): Notification {
        val channel = "kachd.screen"
        app.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(channel, "Screen sharing", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(app, 4312, Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(app, channel).setSmallIcon(android.R.drawable.ic_menu_share)
            .setContentTitle("Sharing your screen").setContentText("Return to Kachd to stop sharing.")
            .setOngoing(true).setContentIntent(open).build()
    }

    private fun release(source: Source) {
        val track = tracks.remove(source) ?: return
        starting.remove(source)?.cancel()
        // Capture and the projection service stop locally even if signaling has already failed.
        runCatching { track.stop() }
        runCatching { me.unpublishTrack(track, stopOnUnpublish = false) }
        runCatching { track.dispose() }
    }

    fun close() {
        closed = true
        release(Source.CAMERA)
        release(Source.SCREEN_SHARE)
        mutable.value = VideoState()
    }
}
