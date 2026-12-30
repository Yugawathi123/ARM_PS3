package yuga.app.sms

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import yuga.app.Lang
import yuga.app.MainActivity
import yuga.app.R
import yuga.app.ui.Tr

/** The SMS warning: a headline, the site name written so it cannot be tapped, a short reason and a masked sender. */
class SmsAlert(private val ctx: Context) {
    companion object {
        const val CHANNEL = "sms_warnings"
        const val EXTRA = "yuga.sms.warning"
        const val TITLE_LINK = "Do not open this link"
        const val TITLE_NO_LINK = "Do not reply or share your OTP"

        fun warningFrom(i: Intent?): SmsWarning? {
            val b = i?.getBundleExtra(EXTRA) ?: return null
            return SmsWarning(b.getString("verdict") ?: return null, b.getString("domain"),
                b.getStringArrayList("ids").orEmpty(), b.getStringArrayList("facts").orEmpty(), b.getString("sender").orEmpty())
        }
    }

    private fun t(s: String) = Tr.of(Lang.wrap(ctx), s)

    fun show(w: SmsWarning) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) nm.createNotificationChannel(
            NotificationChannel(CHANNEL, t("SMS warnings"), NotificationManager.IMPORTANCE_HIGH))
        val id = (w.sender + w.domain + w.facts.firstOrNull()).hashCode()
        // the details travel inside the notification's intent, held by Android in memory: the app saves no SMS
        val open = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            .putExtra(EXTRA, android.os.Bundle().apply {
                putString("verdict", w.verdict); putString("domain", w.domain); putString("sender", w.sender)
                putStringArrayList("ids", ArrayList(w.signalIds)); putStringArrayList("facts", ArrayList(w.facts))
            })
        val title = t(if (w.domain != null) TITLE_LINK else TITLE_NO_LINK)
        val body = listOfNotNull(w.domain?.let(FlagPolicy::defang), w.facts.firstOrNull()?.let { t(it) },
            w.sender.ifEmpty { null }).joinToString("\n")
        // on a locked screen only that there is a warning
        val public = NotificationCompat.Builder(ctx, CHANNEL).setSmallIcon(R.drawable.ic_stat_guard)
            .setContentTitle(t("Expose warning")).build()
        val n = NotificationCompat.Builder(ctx, CHANNEL).setSmallIcon(R.drawable.ic_stat_guard)
            .setContentTitle(title).setContentText(body.replace("\n", " · "))
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE).setPublicVersion(public)
            .setCategory(NotificationCompat.CATEGORY_STATUS).setAutoCancel(true)
            .setContentIntent(PendingIntent.getActivity(ctx, id, open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            .build()
        runCatching { nm.notify(id, n) }
    }
}
