package yuga.app.sms

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager

/** "Check new SMS automatically": off by default, and only on while Android's permission is granted. */
object SmsSetting {
    private const val KEY = "sms_auto"
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)

    fun granted(ctx: Context) = ctx.checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
    fun on(ctx: Context) = prefs(ctx).getBoolean(KEY, false) && granted(ctx)
    fun set(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean(KEY, on).apply()
}
