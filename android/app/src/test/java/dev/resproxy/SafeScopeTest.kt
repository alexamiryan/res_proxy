package dev.resproxy

import dev.resproxy.ui.safeScope
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SafeScopeTest {
    /** A button's job that throws must not take the screen's scope (and with it the process) down. */
    @Test fun aFailedActionIsReportedAndTheRestGoesOn() = runBlocking {
        val base = Job()
        val seen = CompletableDeferred<Throwable>()
        val scope = safeScope(base + Dispatchers.Default) { seen.complete(it) }
        val other = scope.launch { kotlinx.coroutines.awaitCancellation() }
        scope.launch { throw IllegalStateException("no key") }
        assertEquals("no key", withTimeout(5_000) { seen.await() }.message)
        assertTrue(base.isActive)
        assertTrue(other.isActive)
        withTimeout(5_000) { scope.launch { }.join() }
        base.cancel() // the screen is gone
        withTimeout(5_000) { other.join() }
        assertFalse(scope.launch { }.isActive)
    }
}
