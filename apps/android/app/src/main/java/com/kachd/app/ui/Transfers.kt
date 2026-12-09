package com.kachd.app.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.text.format.Formatter
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AttachFile
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.kachd.app.rust.*

/** Opens a file saved by an authenticated download; falls back to a "Saved to Downloads" notice. */
fun openSaved(context: Context, file: SavedFile) {
    Toast.makeText(context, "Saved to Downloads", Toast.LENGTH_SHORT).show()
    val intent = Intent(Intent.ACTION_VIEW).setDataAndType(file.uri, file.contentType)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
    try { context.startActivity(intent) } catch (_: ActivityNotFoundException) { /* Saved; no viewer installed. */ }
}

/** Runs an authenticated download into Downloads and opens it. Errors surface in the inline banner. */
suspend fun downloadAndOpen(engine: KachdEngine, context: Context, path: String, filename: String, contentType: String) {
    val saved = engine.download(path, filename, contentType)
    openSaved(context, saved)
}

/** Pending composer attachment: uploads immediately, then its confirmed id rides on the next send. */
class PendingAttachment(val file: LocalFile) {
    var progress by mutableFloatStateOf(0f)
    var ref by mutableStateOf<AttachmentRef?>(null)
    var failed by mutableStateOf<String?>(null)
    val ready get() = ref != null
}

/** Upload rows shown inside the composer frame: filename, mono size, 2dp progress, remove. */
@Composable fun PendingAttachments(items: List<PendingAttachment>, remove: (PendingAttachment) -> Unit) {
    if (items.isEmpty()) return
    val context = LocalContext.current
    Column(Modifier.fillMaxWidth().padding(start = 12.dp, end = 4.dp, top = 6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        items.forEach { item ->
            Row(Modifier.fillMaxWidth().clip(ShapeMd).background(Surface1).border(androidx.compose.foundation.BorderStroke(1.dp, Hairline), ShapeMd)
                .padding(start = 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.AttachFile, null, Modifier.size(16.dp), tint = InkSecondary)
                Column(Modifier.weight(1f).padding(vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(item.file.name, Modifier.weight(1f, fill = false), style = KachdType.BodySm, maxLines = 1,
                            overflow = TextOverflow.Ellipsis)
                        Text(Formatter.formatShortFileSize(context, item.file.size), style = KachdType.MonoXs, color = InkMuted)
                    }
                    when {
                        item.failed != null -> Text(item.failed.orEmpty(), style = KachdType.Caption, color = StatusDanger, maxLines = 2)
                        !item.ready -> LinearProgressIndicator({ item.progress }, Modifier.fillMaxWidth().height(2.dp),
                            color = Primary, trackColor = Surface3, drawStopIndicator = {})
                    }
                }
                IconAction("Remove ${item.file.name}", Icons.Rounded.Close, tint = InkMuted) { remove(item) }
            }
        }
    }
}
