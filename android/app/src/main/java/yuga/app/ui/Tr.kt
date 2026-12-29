package yuga.app.ui

import android.content.Context

/**
 * Shows the app's English sentences in the chosen language. The engine and the stored alerts keep English text and IDs;
 * only what is drawn is translated, by matching the English sentence against the catalogue (strings.xml), so alerts saved
 * earlier change language too. Anything not in the catalogue (app names, sites, message text) is shown unchanged.
 */
object Tr {
    // Android's regex engine needs "}" escaped; the computer's does not, so only a phone test catches that.
    private class Pattern(val res: Int, val regex: Regex, val order: List<Int>)

    private fun key(s: String) = s.trim().removeSuffix(".").removeSuffix("।").lowercase()

    private val exact: Map<String, Int> by lazy {
        TrCatalog.entries.filter { !it.second.contains('{') }.associate { key(it.second) to it.first }
    }

    // Short templates ("last {0}") only take a number, time or site name, so ordinary words are never caught by them.
    private val patterns: List<Pattern> by lazy {
        TrCatalog.entries.filter { it.second.contains('{') }.sortedByDescending { it.second.length }.map { (res, en) ->
            val english = en.trim().removeSuffix(".")
            val fixed = english.replace(Regex("\\{\\d\\}"), "")
            val group = if (fixed.length < 18) "(\\d[\\d:., ]*(?:[aApP]\\.?[mM]\\.?)?|\\S+\\.\\S+)" else "(.+?)"
            val parts = english.split(Regex("\\{\\d\\}")).map { if (it.isEmpty()) "" else java.util.regex.Pattern.quote(it) }
            Pattern(res, Regex("^" + parts.joinToString(group) + "$", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)),
                Regex("\\{(\\d)\\}").findAll(english).map { it.groupValues[1].toInt() }.toList())
        }
    }

    private fun language(ctx: Context) = ctx.resources.configuration.locales[0].language

    /** False in Hindi and Tamil: no English is shown there, and Llama (English only) is off. */
    fun english(ctx: Context) = language(ctx) !in listOf("hi", "ta")

    /** A stored headline in the chosen language; [fixed] stands in when it is English that has no translation. */
    fun headline(ctx: Context, stored: String, fixed: String): String {
        val t = of(ctx, stored)
        return if (!english(ctx) && t == stored) of(ctx, fixed) else t
    }

    /** One sentence or label in the app's language; the English back when there is no translation. */
    fun of(ctx: Context, english: String): String {
        val lang = language(ctx)
        if (lang != "hi" && lang != "ta") return english
        val trimmed = english.trim()
        val stop = if (trimmed.endsWith(".")) (if (lang == "hi") "।" else ".") else ""
        fun finish(s: String) = if (stop.isEmpty() || s.endsWith(".") || s.endsWith("।") || s.endsWith("?")) s else s + stop
        exact[key(trimmed)]?.let { return finish(ctx.getString(it)) }
        Regex("^(\\d+)\\. (.+)$", RegexOption.DOT_MATCHES_ALL).find(trimmed)?.let { return "${it.groupValues[1]}. ${of(ctx, it.groupValues[2])}" }
        val body = trimmed.removeSuffix(".")
        for (p in patterns) {
            val m = p.regex.find(body) ?: continue
            val args = arrayOfNulls<Any>((p.order.maxOrNull() ?: 0) + 1)
            p.order.forEachIndexed { i, n -> args[n] = of(ctx, m.groupValues[i + 1]) }
            return finish(ctx.getString(p.res, *args))
        }
        return english
    }

    /** A catalogue template with values, e.g. ("Block {0}", site). Values that are catalogue words are translated too. */
    fun f(ctx: Context, template: String, vararg values: Any): String {
        val res = TrCatalog.entries.firstOrNull { it.second == template }?.first
        val shown = values.map { of(ctx, it.toString()) }
        if (res == null || language(ctx) !in listOf("hi", "ta"))
            return shown.foldIndexed(template) { i, s, v -> s.replace("{$i}", v) }
        return ctx.getString(res, *shown.toTypedArray())
    }
}
