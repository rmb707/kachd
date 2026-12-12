package com.kachd.app.rust

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.Instant

class CallPolicyTest {
    private val ring = DmCallInfo("first", "chat", "caller", "ringing", true, "room", listOf("caller"), "now")
    private val joined = ring.copy(status = "active", participantIds = listOf("caller", "me"))
    private val others = joined.copy(participantIds = listOf("caller", "someone-else"))
    private val second = ring.copy(id = "second")

    @Test fun ringingIsAnInvitationNotAnAudioGrant() {
        assertEquals(ring, CallPolicy.onEvent(null, ring, "me", false))
        assertNull(CallPolicy.target(ring, "me"))
        assertEquals(LiveKitTokenRequest("dm_call", ring.id), CallPolicy.target(ring, "caller"))
        assertEquals(LiveKitTokenRequest("dm_call", joined.id), CallPolicy.target(joined, "me"))
    }

    @Test fun staleOrUnjoinedCallsCannotRequestMedia() {
        assertNull(AppState(activeCall = joined).audioTarget)
        assertNull(CallPolicy.target(others, "me"))
        assertNull(CallPolicy.target(joined.copy(status = "ended"), "caller"))
    }

    @Test fun anotherGroupMemberAnsweringDoesNotJoinMe() {
        assertNull(CallPolicy.onEvent(ring, others, "me", false))
        assertNull(CallPolicy.restore(listOf(others), "me", null, false))
        assertEquals(joined, CallPolicy.onEvent(ring, joined, "me", false))
    }

    @Test fun newInviteAndStaleEventsCannotReplaceLiveMedia() {
        for (event in listOf(second, second.copy(status = "ended"), ring)) {
            assertEquals(joined, CallPolicy.onEvent(joined, event, "me", false))
        }
        assertNull(CallPolicy.onEvent(joined, joined.copy(status = "ended"), "me", false))
    }

    @Test fun ongoingGroupCallIsOfferedOnlyInItsOwnChatUntilAnswerOrHangup() {
        val invites = CallPolicy.invitations(listOf(ring, others, joined.copy(conversationId = "mine")), "me")
        assertEquals(mapOf("chat" to others), invites)
        assertEquals(invites, CallPolicy.updateInvitations(emptyMap(), others, "me"))
        assertEquals(invites, CallPolicy.updateInvitations(invites, second.copy(status = "ended"), "me"))
        assertEquals(invites, CallPolicy.updateInvitations(invites, ring, "me"))
        assertEquals(emptyMap<String, DmCallInfo>(), CallPolicy.updateInvitations(invites, joined, "me"))
        assertEquals(emptyMap<String, DmCallInfo>(), CallPolicy.updateInvitations(invites, others.copy(status = "ended"), "me"))
        assertEquals(emptyMap<String, DmCallInfo>(), CallPolicy.invitations(listOf(others), "caller"))
        assertNull(CallPolicy.target(invites["chat"], "me"))
    }

    @Test fun ringingDeadlineUsesTheOriginalStartAndBoundsInvalidClocks() {
        val start = Instant.parse("2026-01-01T00:00:00Z")
        val invite = ring.copy(startedAt = start.toString())
        assertEquals(21_000L, CallPolicy.ringCheckDelay(invite, start.plusSeconds(40)))
        assertEquals(1_000L, CallPolicy.ringCheckDelay(invite, start.plusSeconds(120)))
        assertEquals(61_000L, CallPolicy.ringCheckDelay(invite, start.minusSeconds(180)))
        assertEquals(61_000L, CallPolicy.ringCheckDelay(ring, start))
    }

    @Test fun voiceChannelKeepsItsOwnControls() {
        assertNull(CallPolicy.onEvent(null, ring, "me", true))
        assertNull(CallPolicy.restore(listOf(joined, ring), "me", null, true))
    }

    @Test fun reconnectPrefersTheKnownRoomThenJoinedThenRinging() {
        val another = joined.copy(id = "second")
        assertEquals(joined, CallPolicy.restore(listOf(another, joined), "me", joined.id, false))
        assertEquals(joined, CallPolicy.restore(listOf(second, joined), "me", null, false))
        assertEquals(second, CallPolicy.restore(listOf(others, second), "me", null, false))
        assertNull(CallPolicy.restore(listOf(ring.copy(status = "rejected")), "me", null, false))
    }
}
