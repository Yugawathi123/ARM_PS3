package yuga.app.guard

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import threat.dns.DnsResult
import yuga.app.MainActivity
import yuga.app.R
import java.util.Calendar

/**
 * Guard notifications. One quiet "Guard is on" notification (required for the foreground service) and alert
 * notifications: at most one per app per hour (later alerts are still in the Network tab), and silent during quiet
 * hours (22:00-07:00, on by default; Settings can turn it off).
 */
class GuardNotifier(private val ctx: Context) {
    companion object {
        const val CH_STATUS = "guard_status"
        const val CH_ALERTS = "guard_alerts"
        const val ID_STATUS = 1
        const val EXTRA_ALERT = "yuga.guard.alert_id"
        const val PER_APP_GAP_MS = 3_600_000L
    }

    private val nm = ctx.getSystemService(NotificationManager::class.java)
    private val prefs = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)
    private val lastByApp = HashMap<String, Long>()

    init {
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(NotificationChannel(CH_STATUS, "Guard status", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Shown while the DNS Guard is on"; setShowBadge(false)
            })
            nm.createNotificationChannel(NotificationChannel(CH_ALERTS, "Guard alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "An app looked up a dangerous or suspicious site"
            })
        }
    }

    private fun open(alertId: Long?): PendingIntent {
        val i = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            .putExtra(EXTRA_ALERT, alertId ?: 0L)
        return PendingIntent.getActivity(ctx, (alertId ?: 0L).toInt(), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun status(stop: PendingIntent): Notification = NotificationCompat.Builder(ctx, CH_STATUS)
        .setSmallIcon(R.drawable.ic_stat_guard).setContentTitle("DNS Guard is on")
        .setContentText("Checking the sites your apps look up. Nothing leaves this phone.")
        .setOngoing(true).setOnlyAlertOnce(true).setPriority(NotificationCompat.PRIORITY_LOW)
        .setContentIntent(open(null)).addAction(0, "Turn off", stop).build()

    fun quietNow(now: Long = System.currentTimeMillis()): Boolean {
        if (!prefs.getBoolean("guard_quiet_hours", true)) return false
        val h = Calendar.getInstance().apply { timeInMillis = now }.get(Calendar.HOUR_OF_DAY)
        return h >= 22 || h < 7
    }

    private fun allowed() = Build.VERSION.SDK_INT < 33 ||
            ctx.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    @Synchronized
    fun alert(id: Long, app: AppId, r: DnsResult) {
        if (!allowed()) return
        val now = System.currentTimeMillis()
        val last = lastByApp[app.pkg]
        if (last != null && now - last < PER_APP_GAP_MS) return
        lastByApp[app.pkg] = now
        val title = (if (r.verdict == "HIGH_RISK") "High risk: " else "Suspicious: ") + app.label
        val n = NotificationCompat.Builder(ctx, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_stat_guard).setContentTitle(title)
            .setContentText(r.template.headline)
            .setStyle(NotificationCompat.BigTextStyle().bigText(r.template.headline + "\n" + r.qname))
            .setCategory(NotificationCompat.CATEGORY_STATUS).setAutoCancel(true)
            .setSilent(quietNow(now)).setContentIntent(open(id)).build()
        runCatching { nm.notify(("alert" + app.pkg).hashCode(), n) }
    }
}
