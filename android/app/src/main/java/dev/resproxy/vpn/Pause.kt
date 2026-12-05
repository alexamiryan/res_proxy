package dev.resproxy.vpn

import android.content.Context
import java.io.File

/**
 * Pause (Home → Pause): the proxy off for a while, traffic direct with the real IP (the tailnet keeps working), then back
 * on by itself. The end time lives in a file, not in settings (not in backups): every connect (keep-alive, boot,
 * Always-on, a restarted process) re-enters the pause until then. As on iOS (shared/FORMAT.md has no field for it).
 */
object Pause {
    val CHOICES = listOf(5, 15, 60)

    private fun file(ctx: Context) = File(ctx.filesDir, "paused_until")

    /** When the pause ends (epoch ms), or null when there is none (or it's over). */
    fun until(ctx: Context, now: Long = System.currentTimeMillis()): Long? =
        runCatching { file(ctx).readText().trim().toLong() }.getOrNull()?.takeIf { it > now }

    /** Pauses for [minutes] (1 min … 24 h) from [now]; returns the end. */
    fun start(ctx: Context, minutes: Int, now: Long = System.currentTimeMillis()): Long {
        val until = endOf(minutes, now)
        runCatching { file(ctx).writeText(until.toString()) }
        return until
    }

    fun clear(ctx: Context) { file(ctx).delete() }

    fun endOf(minutes: Int, now: Long): Long = now + minutes.coerceIn(1, 24 * 60) * 60_000L
}
