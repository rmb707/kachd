package com.kachd.app.rust

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecurePrefsStore(context: Context) {
    private val prefs = context.getSharedPreferences("kachd.secrets", Context.MODE_PRIVATE)
    private val alias = "com.kachd.app.local-secrets"
    private val key: SecretKey by lazy {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        store.getKey(alias, null) as? SecretKey ?: KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
            generateKey()
        }
    }

    private fun name(origin: String, kind: String) = "$kind|$origin"

    @Synchronized fun read(origin: String, kind: String): String? {
        val scope = name(origin, kind)
        val bytes = prefs.getString(scope, null)?.let { Base64.decode(it, Base64.NO_WRAP) } ?: return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, 12))
        cipher.updateAAD(scope.toByteArray())
        return cipher.doFinal(bytes, 12, bytes.size - 12).decodeToString()
    }

    @Synchronized fun write(origin: String, kind: String, value: String) {
        val scope = name(origin, kind)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(scope.toByteArray())
        val packed = cipher.iv + cipher.doFinal(value.toByteArray())
        check(prefs.edit().putString(scope, Base64.encodeToString(packed, Base64.NO_WRAP)).commit())
    }

    @Synchronized fun storageKey(origin: String): String = read(origin, "storage") ?:
        Base64.encodeToString(ByteArray(32).also(SecureRandom()::nextBytes), Base64.NO_WRAP)
            .also { write(origin, "storage", it) }

    fun removeToken(origin: String) = check(prefs.edit().remove(name(origin, "session")).commit())
}
