package com.kachd.app.ui

import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.kachd.app.rust.DmConversationSummary
import java.io.ByteArrayOutputStream
import java.io.InputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*

private const val MAX_HISTORY = 8 * 1024 * 1024

// A document provider need not advertise a size, or even be seekable.
private fun InputStream.historyBytes(): ByteArray {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(65536)
    while (true) {
        val n = read(buffer)
        if (n < 0) break
        require(n > 0 && out.size() + n <= MAX_HISTORY) { "Use Kachd desktop for files over 8 MiB." }
        out.write(buffer, 0, n)
    }
    require(out.size() > 0) { "The file is empty." }
    return out.toByteArray()
}

@Composable internal fun HistoryTransfer(conversation: DmConversationSummary, restored: () -> Unit, close: () -> Unit) {
    val engine = LocalEngine.current
    val scope = rememberCoroutineScope()
    val resolver = LocalContext.current.contentResolver
    // Intentionally not saveable: no phrase, export or import in saved state.
    var words by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<ByteArray?>(null) }
    var export by remember { mutableStateOf<JsonObject?>(null) }
    var failure by remember { mutableStateOf<String?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    fun run(work: suspend () -> Unit) {
        if (busy) return
        busy = true
        failure = null
        scope.launch {
            try { work() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { failure = e.localizedMessage ?: "Couldn’t transfer this history." }
            finally { busy = false }
        }
    }

    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val pending = export
        export = null
        if (uri != null && pending != null) run {
            withContext(Dispatchers.IO) {
                val bytes = Base64.decode(pending.getValue("fileB64").jsonPrimitive.content, Base64.NO_WRAP)
                val stream = resolver.openOutputStream(uri, "wt") ?: error("Can’t save to this location.")
                stream.use { it.write(bytes) }
            }
            words = pending.getValue("words").jsonPrimitive.content
            notice = "File saved. Record these words now. They won’t be shown again."
        }
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) run {
            selected = withContext(Dispatchers.IO) {
                resolver.openInputStream(uri)?.use { it.historyBytes() } ?: error("Can’t open this file.")
            }
        }
    }
    Sheet("Transfer earlier messages", close, secure = true) {
        Text(conversation.title(LocalState.current.account?.user?.id), style = KachdType.BodyStrong)
        Text("Only readable text in this chat moves. Use the same account and server, and keep the old device enrolled. This won’t approve a new device.")
        Text("Anyone with the file and its 24 words can read the export. Store them separately and delete both after checking the transfer.", color = InkSecondary)
        failure?.let { Text(it, color = StatusDanger) }
        val file = selected
        when {
            busy || export != null -> CircularProgressIndicator()
            notice != null -> {
                Text(notice.orEmpty())
                if (words.isNotEmpty()) {
                    Text(words, style = KachdType.Mono)
                    KachdButton("I’ve recorded the words", { words = ""; notice = null })
                }
            }
            file != null -> {
                Field("24 words separated by spaces", words, { words = it.take(512) },
                    visual = PasswordVisualTransformation(), keyboard = KeyboardOptions(keyboardType = KeyboardType.Password))
                val parts = words.trim().split(Regex("\\s+"))
                KachdButton("Restore messages", {
                    run {
                        val result = engine.platformCall("mls_import_history") {
                            put("conversation_id", conversation.id)
                            put("file_b64", Base64.encodeToString(file, Base64.NO_WRAP))
                            put("words", parts.joinToString(" "))
                        }.jsonObject
                        words = ""; selected = null
                        val count = result.getValue("inserted").jsonPrimitive.int
                        notice = if (count == 0) "Already restored. No duplicates added." else "Restored $count messages."
                        restored()
                    }
                }, enabled = parts.size == 24)
                KachdButton("Choose another file", { words = ""; selected = null; pick.launch(arrayOf("*/*")) },
                    style = KachdButtonStyle.Secondary)
            }
            else -> {
                KachdButton("Save encrypted file", {
                    run {
                        export = engine.platformCall("mls_export_history") { put("conversation_id", conversation.id) }.jsonObject
                        try { save.launch("conversation.kachd-history") }
                        catch (e: Exception) { export = null; throw e }
                    }
                })
                KachdButton("Restore from file", { pick.launch(arrayOf("*/*")) }, style = KachdButtonStyle.Secondary)
            }
        }
    }
}
