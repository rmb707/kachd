package com.kachd.app.ui

import android.net.Uri
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.kachd.app.rust.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import java.math.BigDecimal
import java.text.NumberFormat
import java.util.Currency

private const val UploadToVault = "Upload to Vault"

@Composable fun VaultScreen() {
    val engine = LocalEngine.current
    val context = LocalContext.current
    val account = LocalState.current.account
    val me = account?.user?.id
    var tab by remember { mutableStateOf("Files") }
    var file by remember { mutableStateOf<VaultFileItem?>(null) }
    var report by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf<VaultFileItem?>(null) }
    var picked by remember { mutableStateOf<Uri?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) picked = uri }
    val canUpload = account?.capabilities?.vaultFiles == true
    val upload: () -> Unit = { picker.launch(arrayOf("*/*")) }
    val download: suspend (String, String, String) -> Unit = { path, name, type -> downloadAndOpen(engine, context, path, name, type) }

    Page(refresh = true) {
        if (canUpload) KachdPrimaryButton(UploadToVault, upload, Modifier.fillMaxWidth(), icon = Icons.Rounded.Upload, compact = true)
        KachdSegmentedControl(listOf("Files", "My Files", "Purchases", "Sales"), tab, { tab = it })
        when (tab) {
            "Files", "My Files" -> Loaded(tab, {
                if (tab == "My Files") engine.rest("/api/v1/vault/files?scope=mine").rows<VaultFileItem>("vaultFiles")
                else engine.call(Command.ListVaultFiles).rows<VaultFileItem>("vaultFiles")
            }, skeleton = { SkeletonList(3) }) { rows ->
                if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Inventory2, if (tab == "My Files") "No uploads yet" else "No files yet")
                rows.forEach { item ->
                    val mine = item.ownerId == me
                    VaultTile(item, mine,
                        canReport = account?.capabilities?.fileReports == true && !mine,
                        share = { report = false; file = item }, flag = { report = true; file = item },
                        download = { download("/api/v1/vault/files/${item.id}/download", item.filename, item.contentType) },
                        delete = { deleting = item })
                }
            }
            "Sales" -> Loaded(fetch = { engine.call(Command.ListVaultSales).rows<VaultSaleRecord>("vaultSales") }) { rows ->
                if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Receipt, "No sales yet")
                else Receipts(rows.map { Receipt(it.fileTitle, "@${it.buyerUsername} · ${formatRelative(it.createdAt)}", formatPrice(it.amountCents, it.currency)) })
            }
            else -> Loaded(fetch = { engine.call(Command.ListVaultPurchases).rows<VaultPurchaseRecord>("vaultPurchases") }) { rows ->
                if (rows.isEmpty()) EmptyStatePanel(Icons.Rounded.Receipt, "No purchases yet", "Files") { tab = "Files" }
                else Receipts(rows.map { purchase ->
                    Receipt(purchase.fileTitle, "@${purchase.sellerUsername} · ${formatRelative(purchase.createdAt)}",
                        formatPrice(purchase.amountCents, purchase.currency),
                        download = if (purchase.canDownload) ({
                            download("/api/v1/vault/files/${purchase.fileId}/download", purchase.fileTitle, "application/octet-stream")
                        }) else null)
                })
            }
        }
    }
    picked?.let { uri -> UploadSheet(uri) { picked = null; tab = "My Files" } }
    deleting?.let { item ->
        KachdDialog("Delete ${item.title}?", "Shared links to this file stop working.", onDismiss = { deleting = null },
            confirmLabel = "Delete File", danger = true, onConfirm = {
                deleting = null
                engine.action { engine.rest("/api/v1/vault/files/${item.id}", "DELETE"); engine.refresh() }
            })
    }
    file?.let { item ->
        var reason by remember { mutableStateOf("") }
        var community by remember { mutableStateOf("") }
        var caption by remember { mutableStateOf("") }
        Sheet(if (report) "Report File" else "Share to Channel", { file = null }) {
            Text(item.title, style = KachdType.SectionTitle, maxLines = 2, overflow = TextOverflow.Ellipsis)
            if (report) {
                Field("Reason", reason, { reason = it })
                Action("Submit Report", reason.isNotBlank(), KachdButtonStyle.Danger, Modifier.fillMaxWidth(), Icons.Rounded.Flag) {
                    val body = CreateReportRequest(item.communityId, "file", item.id, reason)
                    engine.rest("/api/v1/vault/files/${item.id}/report", "POST", wire.encodeToString(body)); file = null
                }
            } else {
                Eyebrow("Community", inset = 0.dp)
                Loaded(fetch = { engine.call(Command.ListCommunities).rows<CommunitySummary>("communities") }) { rows ->
                    val names = rows.associate { it.name to it.id }
                    Chips(rows.map { it.name }, rows.firstOrNull { it.id == community }?.name.orEmpty()) { picked ->
                        community = names[picked].orEmpty()
                    }
                }
                if (community.isNotEmpty()) {
                    Field("Caption", caption, { caption = it }, placeholder = "Optional")
                    Eyebrow("Channel", inset = 0.dp)
                    Loaded(community, { engine.call(Command.ListChannels(community)).rows<ChannelInfo>("channels") }) { rows ->
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            rows.filter { it.kind !in listOf("voice", "stage") }.forEach { channel ->
                                Action("#${channel.name}", style = KachdButtonStyle.Secondary, modifier = Modifier.fillMaxWidth(),
                                    icon = Icons.Rounded.Share, haptic = HapticFeedbackType.Confirm) {
                                    engine.mutate(Command.ShareVaultFile(item.id, channel.id, caption)); file = null
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/** Upload to Vault: title, file facts, determinate progress, inline error with Try Again. */
@Composable private fun UploadSheet(uri: Uri, done: () -> Unit) {
    val engine = LocalEngine.current
    val context = LocalContext.current
    val haptics = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    var local by remember(uri) { mutableStateOf<LocalFile?>(null) }
    var title by remember(uri) { mutableStateOf("") }
    var progress by remember(uri) { mutableFloatStateOf(0f) }
    var busy by remember(uri) { mutableStateOf(false) }
    var failure by remember(uri) { mutableStateOf<String?>(null) }
    LaunchedEffect(uri) {
        try {
            val described = engine.describe(uri)
            local = described
            title = described.name.substringBeforeLast('.', described.name)
        } catch (e: CancellationException) { throw e } catch (e: Exception) { failure = e.localizedMessage ?: "Couldn’t read this file." }
    }
    fun start() {
        val target = local ?: return
        busy = true; failure = null; progress = 0f
        scope.launch {
            try {
                engine.uploadVaultFile(target, title) { progress = it }
                haptics.performHapticFeedback(HapticFeedbackType.Confirm)
                done()
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { failure = e.localizedMessage ?: "Upload failed." }
            finally { busy = false }
        }
    }
    Sheet(UploadToVault, { if (!busy) done() }) {
        val current = local
        if (current != null) {
            val file = current
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                IconTile(fileIcon(file.contentType), size = 40.dp)
                Column(Modifier.weight(1f)) {
                    Text(file.name, style = KachdType.BodyStrong, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(Formatter.formatShortFileSize(context, file.size), style = KachdType.Mono, color = InkMuted)
                }
            }
            Field("Title", title, { title = it }, enabled = !busy)
        } else if (failure == null) SkeletonRow(avatar = true)
        if (busy) LinearProgressIndicator({ progress }, Modifier.fillMaxWidth().height(2.dp), color = Primary, trackColor = Surface3,
            drawStopIndicator = {})
        failure?.let { ErrorBanner(it, if (local != null) ({ start() }) else null) }
        KachdPrimaryButton(if (busy) "Uploading…" else UploadToVault, { start() }, Modifier.fillMaxWidth(),
            enabled = local != null && title.isNotBlank() && !busy, busy = busy, icon = Icons.Rounded.Upload)
    }
}

private fun fileIcon(contentType: String): ImageVector = when {
    contentType.startsWith("image/") -> Icons.Rounded.Image
    contentType.startsWith("video/") -> Icons.Rounded.Movie
    contentType.startsWith("audio/") -> Icons.Rounded.AudioFile
    contentType.contains("zip") || contentType.contains("compressed") -> Icons.Rounded.FolderZip
    else -> Icons.Rounded.Description
}

/** Vault file tile: one of the few structured objects that earns a surface-2 monolith card. */
@OptIn(ExperimentalLayoutApi::class)
@Composable private fun VaultTile(
    item: VaultFileItem, mine: Boolean, canReport: Boolean, share: () -> Unit, flag: () -> Unit,
    download: suspend () -> Unit, delete: () -> Unit,
) {
    val context = LocalContext.current
    MonolithCard(contentPadding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            IconTile(fileIcon(item.contentType), size = 40.dp)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(item.title, style = KachdType.SectionTitle, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(if (mine) item.filename else "@${item.ownerUsername} · ${item.filename}", style = KachdType.Mono, color = InkMuted,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Text(if (item.priceCents == 0L) "Free" else formatPrice(item.priceCents, item.currency), style = KachdType.Mono,
                color = if (item.priceCents == 0L) InkSecondary else Ink)
        }
        item.description?.takeIf { it.isNotBlank() }?.let {
            Text(it, style = KachdType.BodySm, color = InkSecondary, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            val type = item.contentType.substringAfter('/').substringBefore(';').uppercase().take(6).ifBlank { "FILE" }
            StatusPill("$type · ${Formatter.formatShortFileSize(context, item.sizeBytes)}")
            StatusPill(countLabel(item.downloadCount, "download"), Icons.Rounded.Download)
            item.channelName?.let { StatusPill("#$it") }
            if (item.status == "pending") StatusPill("Processing")
        }
        if (item.canDownload || item.canShare || canReport || mine) {
            HairlineDivider()
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (item.canDownload) Action("Download", style = KachdButtonStyle.Secondary, icon = Icons.Rounded.Download,
                    compact = true) { download() }
                if (item.canShare) KachdButton("Share", share, style = KachdButtonStyle.Secondary, icon = Icons.Rounded.Share,
                    compact = true)
                if (mine) KachdButton("Delete", delete, style = KachdButtonStyle.Ghost, icon = Icons.Rounded.Delete, compact = true)
                if (canReport) KachdButton("Report", flag, style = KachdButtonStyle.Ghost, icon = Icons.Rounded.Flag, compact = true)
            }
        }
    }
}

private class Receipt(val title: String, val detail: String, val amount: String, val download: (suspend () -> Unit)? = null)

@Composable private fun Receipts(rows: List<Receipt>) {
    MonolithCard(contentPadding = PaddingValues(0.dp), spacing = 0.dp) {
        rows.forEachIndexed { index, row ->
            GroupRow(row.title, Icons.Rounded.Receipt, row.detail, mono = true) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(row.amount, style = KachdType.Mono, color = Ink)
                    row.download?.let { work ->
                        Action("Download", style = KachdButtonStyle.Ghost, compact = true, icon = Icons.Rounded.Download) { work() }
                    }
                }
            }
            if (index < rows.lastIndex) GroupDivider()
        }
    }
}

private fun formatPrice(cents: Long, code: String): String {
    val amount = BigDecimal.valueOf(cents, 2)
    return runCatching { NumberFormat.getCurrencyInstance().apply { currency = Currency.getInstance(code.uppercase()) }.format(amount) }
        .getOrDefault("$code $amount")
}
