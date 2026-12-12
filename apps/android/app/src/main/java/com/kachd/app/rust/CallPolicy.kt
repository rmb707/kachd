package com.kachd.app.rust

import java.time.Instant

/** A group call update is sent to the whole chat, not just the people who answered it. */
internal object CallPolicy {
    private fun DmCallInfo.joined(user: String) = status == "active" && user in participantIds

    // Server expiry is lazy (on the next call list/transition), not a guaranteed socket event.
    fun ringCheckDelay(call: DmCallInfo, now: Instant = Instant.now()): Long {
        val deadline = runCatching { Instant.parse(call.startedAt).plusSeconds(61).toEpochMilli() }.getOrNull()
        return deadline?.let { (it - now.toEpochMilli()).coerceIn(1_000L, 61_000L) } ?: 61_000L
    }

    fun target(call: DmCallInfo?, user: String?): LiveKitTokenRequest? {
        if (call == null || user == null) return null
        if (!call.joined(user) && !(call.status == "ringing" && call.initiatedBy == user)) return null
        return LiveKitTokenRequest("dm_call", call.id)
    }

    // Keep an ongoing group invitation in its chat, never in the media target.
    private fun DmCallInfo.ongoingFor(user: String) = status == "active" && user !in participantIds && initiatedBy != user

    fun invitations(calls: List<DmCallInfo>, user: String): Map<String, DmCallInfo> =
        calls.filter { it.ongoingFor(user) }
            .associateBy { it.conversationId }

    fun updateInvitations(previous: Map<String, DmCallInfo>, call: DmCallInfo, user: String): Map<String, DmCallInfo> {
        if (call.ongoingFor(user)) return previous + (call.conversationId to call)
        if (call.status == "ringing" || previous[call.conversationId]?.id != call.id) return previous
        return previous - call.conversationId
    }

    fun restore(calls: List<DmCallInfo>, user: String, currentId: String?, inVoice: Boolean): DmCallInfo? {
        if (inVoice) return null
        // Prefer the current room across a reconnect. Never join a group by receiving its history.
        return calls.firstOrNull { it.id == currentId && (it.joined(user) || it.status == "ringing") }
            ?: calls.firstOrNull { it.joined(user) }
            ?: calls.firstOrNull { it.status == "ringing" }
    }

    fun onEvent(current: DmCallInfo?, update: DmCallInfo, user: String, inVoice: Boolean): DmCallInfo? {
        if (inVoice || (current != null && current.id != update.id)) return current
        if (update.status == "ringing" && current?.status == "active") return current
        return update.takeIf { it.status == "ringing" || it.joined(user) }
    }
}
