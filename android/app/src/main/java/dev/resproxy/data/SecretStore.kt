package dev.resproxy.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Saved secrets exist but can't be read (the Keystore is busy or lost its key, or the text is damaged). Never "there are
 * none": the next save would then replace them (F12).
 */
class SecretsUnreadableException(what: String, fix: String = DEFAULT_FIX) :
    java.io.IOException("The saved $what can't be read right now. Restart the phone; if that doesn't help, $fix.") {
    companion object {
        const val DEFAULT_FIX = "import a backup or clear the app's data"
    }
}

/** AES-GCM with a non-exportable Android Keystore key; used for proxy passwords and API keys at rest. */
open class SecretStore {

    open fun encrypt(plain: String): String {
        if (plain.isEmpty()) return ""
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return PREFIX + b64(cipher.iv) + ":" + b64(ct)
    }

    /** Throws when [stored] can't be decrypted. */
    open fun decrypt(stored: String): String {
        if (!stored.startsWith(PREFIX)) return stored
        val (iv, ct) = stored.removePrefix(PREFIX).split(":", limit = 2)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(create = false), GCMParameterSpec(128, unb64(iv)))
        return String(cipher.doFinal(unb64(ct)), Charsets.UTF_8)
    }

    /** What couldn't be read last time: logged when it starts and ends, not on every read. */
    private val unreadable = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    /**
     * [parse]d from [stored]; null when nothing is saved, [SecretsUnreadableException] when it can't be read. Only the
     * cause's class is kept: a JSON error quotes the text, i.e. the secrets.
     */
    fun <T> read(what: String, stored: String?, fix: String = SecretsUnreadableException.DEFAULT_FIX, parse: (String) -> T): T? {
        if (stored.isNullOrEmpty()) return null
        val v = try {
            parse(decrypt(stored))
        } catch (e: Exception) {
            if (unreadable.add(what)) DiagLog.log("secrets: can't read the $what (${e.javaClass.simpleName})")
            throw SecretsUnreadableException(what, fix)
        }
        if (unreadable.remove(what)) DiagLog.log("secrets: the $what can be read again")
        return v
    }

    @Synchronized
    private fun key(create: Boolean = true): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        // A key made now would replace the one that can still read what is saved.
        if (!create || ks.containsAlias(ALIAS)) throw SecretsUnreadableException("encryption key")
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun unb64(s: String) = Base64.decode(s, Base64.NO_WRAP)

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "resproxy_secrets"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val PREFIX = "v1:"
    }
}
