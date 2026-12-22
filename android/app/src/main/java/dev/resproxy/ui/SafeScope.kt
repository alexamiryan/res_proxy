package dev.resproxy.ui

import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import dev.resproxy.data.DiagLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlin.coroutines.CoroutineContext

/**
 * [rememberCoroutineScope] for what buttons start: a failure is shown and logged. In Compose's own scope it would end
 * the process, and the VPN runs in it (e.g. saving an account while the Keystore can't be read).
 */
@Composable
fun rememberSafeScope(): CoroutineScope {
    val base = rememberCoroutineScope()
    val context = LocalContext.current.applicationContext
    return remember(base) {
        safeScope(base.coroutineContext) { e ->
            DiagLog.log("ui action failed", e)
            Handler(Looper.getMainLooper()).post { Toast.makeText(context, e.message ?: "That didn't work. Try again.", Toast.LENGTH_LONG).show() }
        }
    }
}

/** A child scope of [base]: it ends with it, but a failed job reaches only [onError], not [base] or the other jobs. */
internal fun safeScope(base: CoroutineContext, onError: (Throwable) -> Unit) =
    CoroutineScope(base + SupervisorJob(base[Job]) + CoroutineExceptionHandler { _, e -> onError(e) })

/** For LaunchedEffect / produceState, which have no such handler: [block]'s value, or null when it failed (logged). */
internal suspend fun <T> orNull(what: String, block: suspend () -> T): T? = try {
    block()
} catch (e: CancellationException) {
    throw e
} catch (e: Exception) {
    DiagLog.log("$what: ${e.message ?: e.javaClass.simpleName}")
    null
}
