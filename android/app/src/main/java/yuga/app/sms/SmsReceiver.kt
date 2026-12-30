package yuga.app.sms

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import yuga.app.YugaApp

/**
 * New SMS only, and only while "Check new SMS automatically" is on. The message stays in memory; nothing about it is
 * logged, and a failure is swallowed without its details, which could quote the message.
 */
class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION || !SmsSetting.on(context)) return
        val parts = runCatching { Telephony.Sms.Intents.getMessagesFromIntent(intent) }.getOrNull() ?: return
        // a long message arrives in several parts: join them per sender before checking
        val messages = SmsParts.join(parts.filterNotNull().map { it.originatingAddress.orEmpty() to it.messageBody.orEmpty() })
        val pending = goAsync()
        val c = (context.applicationContext as YugaApp).container
        Thread {
            try {
                messages.forEach { (address, body) ->
                    runCatching { SmsCheck.check(c, address, body)?.let { SmsAlert(context.applicationContext).show(it) } }
                }
            } finally {
                pending.finish()
            }
        }.start()
    }
}
