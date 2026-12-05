package dev.resproxy.vpn

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import dev.resproxy.data.DiagLog
import java.io.File

/**
 * Pause (Home → Pause): the proxy off for a while, traffic direct with the real IP (the tailnet keeps working), then back
 * on by itself. The end time lives in a file, not in settings (not in backups): every connect (keep-alive, boot,
 * Always-on, a restarted process) re-enters the pause until then. As on iOS (shared/FORMAT.md has no field for it).
 */
object Pause {
    val CHOICES = listOf(5, 15, 60)

    private fun file(ctx: Context) = File(ctx.filesDir, "paused_until")

    /** The stored end (epoch ms), over or not; null once something ended the pause ([clear]). */
    fun stored(ctx: Context): Long? = runCatching { file(ctx).readText().trim().toLong() }.getOrNull()

    /**
     * Ends a pause whose time is up, once: true for the first caller (the service's timer or the alarm, which may
     * fire together), false when there is none or it was already ended.
     */
    @Synchronized
    fun finish(ctx: Context, now: Long = System.currentTimeMillis()): Boolean {
        val end = stored(ctx) ?: return false
        if (end > now) return false
        clear(ctx)
        return true
    }

    /** When the pause ends (epoch ms), or null when there is none (or it's over). */
    fun until(ctx: Context, now: Long = System.currentTimeMillis()): Long? =
        runCatching { file(ctx).readText().trim().toLong() }.getOrNull()?.takeIf { it > now }

    /**
     * Pauses for [minutes] (1 min … 24 h) from [now]; returns the end. An exact alarm ends it on time even in deep
     * sleep, where the service's own timer stands still (Doze).
     */
    fun start(ctx: Context, minutes: Int, now: Long = System.currentTimeMillis()): Long {
        val until = endOf(minutes, now)
        runCatching { file(ctx).writeText(until.toString()) }
        runCatching {
            val am = ctx.getSystemService(AlarmManager::class.java)
            if (Build.VERSION.SDK_INT < 31 || am.canScheduleExactAlarms()) am.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, until, alarm(ctx))
            else am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, until, alarm(ctx))
        }.onFailure { DiagLog.log("can't set the pause alarm", it) }
        return until
    }

    fun clear(ctx: Context) {
        file(ctx).delete()
        runCatching { ctx.getSystemService(AlarmManager::class.java).cancel(alarm(ctx)) }
    }

    /** Starts the service with [ProxyVpnService.ACTION_PAUSE_OVER] (exact alarms may start a foreground service). */
    private fun alarm(ctx: Context): PendingIntent {
        val i = Intent(ctx, ProxyVpnService::class.java).setAction(ProxyVpnService.ACTION_PAUSE_OVER)
        return PendingIntent.getForegroundService(ctx, 7, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun endOf(minutes: Int, now: Long): Long = now + minutes.coerceIn(1, 24 * 60) * 60_000L
}
