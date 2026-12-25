package yuga.app.guard

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import java.util.Calendar

/** One app's data use today against its own usual day (median of the previous 7). */
data class AppUsage(val uid: Int, val app: AppId, val todayBytes: Long, val usualBytes: Long, val unusual: Boolean)

/**
 * Per-app data use from Android's own counters (NetworkStatsManager). Optional: needs "Usage access". Reads byte
 * counts only, never content. "Unusual" follows [UsageRule]: nothing is unusual during the first 7 days after Usage
 * access is allowed.
 */
class UsageMonitor(private val ctx: Context, private val names: (Int) -> AppId) {
    companion object {
        const val DAY = 24L * 3600 * 1000
        private const val SINCE = "usage_since"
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

    /** Days of learning so far; null without Usage access. The count starts the first time access is seen. */
    fun learnedDays(now: Long = System.currentTimeMillis()): Int? {
        if (!hasAccess()) return null
        val prefs = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)
        var since = prefs.getLong(SINCE, 0)
        if (since == 0L || since > now) { since = now; prefs.edit().putLong(SINCE, since).apply() }
        return ((now - since) / DAY).toInt()
    }

    /** Every app with data use today, biggest first. Empty without Usage access. */
    fun today(now: Long = System.currentTimeMillis()): List<AppUsage> {
        val learned = learnedDays(now) ?: return emptyList()
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java) ?: return emptyList()
        val midnight = Calendar.getInstance().apply {
            timeInMillis = now; set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
        }.timeInMillis
        val today = perUid(nsm, midnight, now)
        val days = (1..UsageRule.LEARNING_DAYS).map { perUid(nsm, midnight - it * DAY, midnight - (it - 1) * DAY) }
        return today.entries.filter { it.key >= 0 && it.value > 0 }.sortedByDescending { it.value }.map { (uid, bytes) ->
            val history = days.map { it[uid] ?: 0L }
            AppUsage(uid, names(uid), bytes, UsageRule.usual(history), UsageRule.isUnusual(bytes, history, learned))
        }
    }
}
