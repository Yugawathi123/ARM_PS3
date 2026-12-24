package yuga.app.guard

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import java.util.Calendar

/** One app's data use today against its own 7-day daily average. */
data class AppUsage(val uid: Int, val app: AppId, val todayBytes: Long, val avgBytes: Long, val unusual: Boolean)

/**
 * Prompt Level 1: per-app data use from Android's own counters (NetworkStatsManager). Optional: needs "Usage access",
 * which the user grants in Settings (PACKAGE_USAGE_STATS); without it this section is simply not shown. Reads byte
 * counts only, never content. "Unusual" = today is over 3x the app's 7-day daily average and over 50 MB; it is a
 * hint shown in the Network tab, never an alert or a verdict.
 */
class UsageMonitor(private val ctx: Context, private val names: (Int) -> AppId) {
    companion object {
        const val MIN_UNUSUAL = 50L * 1024 * 1024
        const val FACTOR = 3.0
        const val DAY = 24L * 3600 * 1000
    }

    fun hasAccess(): Boolean {
        val ops = ctx.getSystemService(AppOpsManager::class.java) ?: return false
        val mode = if (Build.VERSION.SDK_INT >= 29)
            ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        else @Suppress("DEPRECATION") ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        return mode == AppOpsManager.MODE_ALLOWED
    }

    private fun perUid(nsm: NetworkStatsManager, start: Long, end: Long): Map<Int, Long> {
        val out = HashMap<Int, Long>()
        for (type in listOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            val stats = runCatching { @Suppress("DEPRECATION") nsm.querySummary(type, null, start, end) }.getOrNull() ?: continue
            val b = NetworkStats.Bucket()
            while (stats.hasNextBucket()) {
                stats.getNextBucket(b)
                out.merge(b.uid, b.rxBytes + b.txBytes, Long::plus)
            }
            stats.close()
        }
        return out
    }

    /** Top apps by data today. Empty without usage access. */
    fun today(now: Long = System.currentTimeMillis(), top: Int = 12): List<AppUsage> {
        if (!hasAccess()) return emptyList()
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java) ?: return emptyList()
        val midnight = Calendar.getInstance().apply {
            timeInMillis = now; set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
        }.timeInMillis
        val today = perUid(nsm, midnight, now)
        val week = perUid(nsm, midnight - 7 * DAY, midnight)
        return today.entries.filter { it.key >= 0 && it.value > 0 }.sortedByDescending { it.value }.take(top).map { (uid, bytes) ->
            val avg = (week[uid] ?: 0L) / 7
            AppUsage(uid, names(uid), bytes, avg, bytes > MIN_UNUSUAL && bytes > FACTOR * avg)
        }
    }
}
