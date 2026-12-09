// Hand-written Android DTOs for authenticated kachd-server REST routes that the generated
// Protocol.kt contract does not cover yet. Field names mirror kachd-protocol (camelCase JSON).
package com.kachd.app.rust

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

/** Community permission bits (kachd-protocol `permissions.rs`). */
object Permission {
    const val MANAGE_COMMUNITY: ULong = 1uL
    const val MANAGE_CHANNELS: ULong = 2uL
    const val MANAGE_ROLES: ULong = 4uL
    const val KICK_MEMBERS: ULong = 8uL
    const val BAN_MEMBERS: ULong = 16uL
    const val DELETE_FILES: ULong = 32uL
    const val UPLOAD_FILES: ULong = 64uL
    const val DOWNLOAD_FILES: ULong = 128uL
    const val CREATE_INVITES: ULong = 256uL
    const val DELETE_MESSAGES: ULong = 512uL
    const val SELL_CONTENT: ULong = 1024uL
    const val MANAGE_SALES: ULong = 2048uL
    const val VIEW_ANALYTICS: ULong = 4096uL

    /** Toggleable bits in the role editor, in display order. */
    val editable: List<Pair<ULong, String>> = listOf(
        MANAGE_COMMUNITY to "Manage community",
        MANAGE_CHANNELS to "Manage channels",
        MANAGE_ROLES to "Manage roles",
        KICK_MEMBERS to "Remove and time out members",
        BAN_MEMBERS to "Ban members",
        DELETE_MESSAGES to "Delete messages",
        CREATE_INVITES to "Create invites",
        UPLOAD_FILES to "Upload files",
        DOWNLOAD_FILES to "Download files",
        DELETE_FILES to "Delete files",
        SELL_CONTENT to "Sell content",
        MANAGE_SALES to "Manage sales",
        VIEW_ANALYTICS to "View audit log",
    )
}

fun CommunitySummary.can(bit: ULong): Boolean = myRole == "owner" || (myPermissions and bit) != 0uL
val CommunitySummary.isOwner get() = myRole == "owner"
val CommunitySummary.isAdmin get() = myRole == "owner" || myRole == "admin"

@Serializable
data class CreateVaultFileRequest(
    val title: String,
    val filename: String,
    val contentType: String,
    val sizeBytes: Long,
    val description: String? = null,
    val priceCents: Long? = null,
    val currency: String? = null,
    val communityId: String? = null,
    val channelId: String? = null,
)

@Serializable
data class CreateVaultFileResponse(val file: VaultFileItem, val uploadUrl: String, val uploadToken: String)

@Serializable
data class PresignAttachmentRequest(
    val filename: String,
    val contentType: String,
    val sizeBytes: Long,
    val channelId: String? = null,
)

@Serializable
data class PresignAttachmentResponse(
    val attachmentId: String,
    val uploadUrl: String,
    val uploadMethod: String = "PUT",
    val uploadToken: String,
    val expiresAt: String,
)

@Serializable
data class ConfirmAttachmentRequest(val attachmentId: String)

/** REST body for plaintext DM sends that carry attachments. */
@Serializable
data class SendPlainDmRequest(
    val content: String? = null,
    val replyToId: String? = null,
    val attachmentIds: List<String>? = null,
)

@Serializable
data class EditMessageRequest(val content: String)

@Serializable
data class UpdateCommunityRequest(
    val name: String? = null,
    val description: String? = null,
    val visibility: String? = null,
    val topic: String? = null,
)

@Serializable
data class UpdateChannelRequest(
    val name: String? = null,
    val categoryName: String? = null,
    val topic: String? = null,
    val slowmodeSeconds: Int? = null,
)

@Serializable
data class CreateRoleRequest(val name: String, val permissions: ULong, val color: String? = null)

@Serializable
data class UpdateRoleRequest(val name: String? = null, val permissions: ULong? = null)

@Serializable
data class BannedMemberRecord(
    val userId: String,
    val username: String,
    val displayName: String,
    val reason: String? = null,
    val bannedBy: String? = null,
    val bannedAt: String,
)

@Serializable
data class AuditLogEntry(
    val id: String,
    val communityId: String,
    val actorId: String,
    val actorUsername: String,
    val action: String,
    val targetType: String,
    val targetId: String? = null,
    val reason: String? = null,
    val metadata: JsonElement? = null,
    val createdAt: String,
)

@Serializable
data class CustomEmoji(
    val id: String,
    val communityId: String,
    val name: String,
    val imageUrl: String,
    val createdBy: String,
    val createdAt: String,
)

@Serializable
data class CreateEmojiRequest(val name: String, val imageUrl: String)

@Serializable
data class WebhookInfo(
    val id: String,
    val communityId: String,
    val channelId: String,
    val name: String,
    val tokenPreview: String,
    val createdAt: String,
    val token: String? = null,
    val url: String? = null,
)

@Serializable
data class CreateWebhookRequest(val name: String, val channelId: String)

@Serializable
data class AutoModRule(
    val id: String,
    val communityId: String,
    val name: String,
    val pattern: String,
    val action: String,
    val enabled: Boolean,
    val createdAt: String,
)

@Serializable
data class AutomodRequest(
    val name: String? = null,
    val pattern: String? = null,
    val action: String? = null,
    val enabled: Boolean? = null,
)

@Serializable
data class ContentReport(
    val id: String,
    val communityId: String? = null,
    val reporterId: String,
    val targetType: String,
    val targetId: String,
    val reason: String,
    val details: String? = null,
    val status: String,
    val createdAt: String,
)

@Serializable
data class UpdateReportRequest(val status: String)

@Serializable
data class ChangePasswordRequest(val currentPassword: String, val newPassword: String)

@Serializable
data class SecureDeviceRecord(
    val deviceId: String,
    val userId: String,
    val platform: String,
    val deviceName: String,
    val status: String,
    val createdAt: String,
)

@Serializable
data class DeviceListView(
    val userId: String,
    val version: Long? = null,
    val signerDeviceId: String? = null,
    val createdAt: String? = null,
    val devices: List<SecureDeviceRecord> = emptyList(),
)
