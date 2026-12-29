package yuga.app

import android.app.Activity
import android.app.LocaleManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import java.util.Locale

/** The app's language: Android's per-app language on 13+, a saved choice applied to the context on older versions. */
object Lang {
    /** Tag ("" = the phone's language) to the name shown in Settings, each in its own language. */
    val choices = listOf("" to "System default", "en" to "English", "hi" to "हिन्दी", "ta" to "தமிழ்")

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("language", Context.MODE_PRIVATE)

    fun current(ctx: Context): String = if (Build.VERSION.SDK_INT >= 33)
        ctx.getSystemService(LocaleManager::class.java).applicationLocales.toLanguageTags().substringBefore('-')
    else prefs(ctx).getString("tag", "") ?: ""

    fun set(activity: Activity, tag: String) {
        if (Build.VERSION.SDK_INT >= 33) {
            activity.getSystemService(LocaleManager::class.java).applicationLocales =
                if (tag.isEmpty()) LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(tag)     // Android redraws
        } else {
            prefs(activity).edit().putString("tag", tag).apply()
            activity.recreate()
        }
    }

    /** A context whose resources use the chosen language (Android 12 and older; 13+ does this itself). */
    fun wrap(ctx: Context): Context {
        if (Build.VERSION.SDK_INT >= 33) return ctx
        val tag = current(ctx)
        if (tag.isEmpty()) return ctx
        return ctx.createConfigurationContext(Configuration(ctx.resources.configuration).apply { setLocale(Locale.forLanguageTag(tag)) })
    }
}
