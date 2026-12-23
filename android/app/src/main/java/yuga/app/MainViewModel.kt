package yuga.app

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import android.net.Uri
import android.provider.OpenableColumns
import threat.net.NetReport
import threat.v2.EvidenceV2
import threat.v2.llm.Explanation
import yuga.app.ui.LearnContent
import yuga.app.ui.ThemeMode

enum class Tab { Home, Network, Learn, History, Settings }

/**
 * What the Result screen shows. The template explanation is ready at once; for HIGH_RISK / SUSPICIOUS the
 * on-device Llama may replace the headline and action list afterwards, but only if the validator accepts it.
 */
data class ResultState(
    val ev: EvidenceV2,
    val shown: Explanation,
    val status: String,               // template | validated | rejected_* | error
    val llmRunning: Boolean = false,
    val llmMs: Long? = null,
    val historyId: Long? = null,
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val c = (app as YugaApp).container

    var tab by mutableStateOf(Tab.Home)
    /** Home shows the text box (true) or the hero (false). */
    var composing by mutableStateOf(false)
    var input by mutableStateOf("")
    var checking by mutableStateOf(false)
        private set
    var result by mutableStateOf<ResultState?>(null)
        private set
    var history by mutableStateOf<List<HistoryItem>>(emptyList())
        private set
    var message by mutableStateOf<String?>(null)
    var highContrast by mutableStateOf(c.prefs.getBoolean("high_contrast", false))
        private set
    var llamaEnabled by mutableStateOf(c.prefs.getBoolean("llama", true))
        private set
    var saveHistory by mutableStateOf(c.prefs.getBoolean("save_history", true))
        private set
    var llamaStatus by mutableStateOf("")
        private set
    var lastCheckMs by mutableStateOf<Double?>(null)
        private set
    var themeMode by mutableStateOf(runCatching { ThemeMode.valueOf(c.prefs.getString("theme", "System")!!) }.getOrDefault(ThemeMode.System))
        private set
    var textScale by mutableStateOf(c.prefs.getFloat("text_scale", 1f))
        private set
    var onboarded by mutableStateOf(c.prefs.getBoolean("onboarded", false))
        private set
    var quizBest by mutableStateOf(c.prefs.getInt("quiz_best", 0))
        private set

    /** Learn tab content (bundled asset, no network). */
    val learn: LearnContent by lazy { LearnContent.parse(getApplication<Application>().assets.open("learn.json").use { String(it.readBytes()) }) }

    private var llmJob: Job? = null

    // ---- network check (a capture file the user picks; read once, analysed on the phone, never uploaded or kept)
    var netChecking by mutableStateOf(false)
        private set
    var netResult by mutableStateOf<NetReport?>(null)
        private set
    var netFileName by mutableStateOf("")
        private set

    /** Captures above this are refused (a phone check is for a few minutes of traffic; the Pi Sentinel does live). */
    val netMaxBytes = 64L * 1024 * 1024

    fun checkCapture(uri: Uri) {
        if (netChecking) return
        val cr = getApplication<Application>().contentResolver
        var name = "capture"
        var size = -1L
        runCatching {
            cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cur ->
                if (cur.moveToFirst()) {
                    name = cur.getString(0) ?: name
                    if (!cur.isNull(1)) size = cur.getLong(1)
                }
            }
        }
        if (size > netMaxBytes) { message = "This capture is ${size / 1_000_000} MB. Expose checks captures up to ${netMaxBytes / 1_000_000} MB."; return }
        runCapture(name) {
            cr.openInputStream(uri)?.use { inp ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(1 shl 16)
                var total = 0L
                while (true) {
                    val n = inp.read(buf); if (n < 0) break
                    total += n
                    if (total > netMaxBytes) throw IllegalArgumentException("larger than ${netMaxBytes / 1_000_000} MB")
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            } ?: throw IllegalStateException("the file could not be opened")
        }
    }

    fun checkDemoCapture() = runCapture("Demo capture (home network with 4 attacks)") { c.demoCapture() }

    private fun runCapture(name: String, read: () -> ByteArray) {
        netChecking = true
        netFileName = name
        viewModelScope.launch {
            val r = withContext(Dispatchers.Default) {
                runCatching { c.netEngine.analyze(withContext(Dispatchers.IO) { read() }) }
            }
            r.onSuccess { netResult = it }.onFailure { message = "This capture could not be read: ${it.message}" }
            netChecking = false
        }
    }

    fun newNetCheck() { netResult = null; netFileName = "" }

    init {
        refreshLlamaStatus()
        viewModelScope.launch(Dispatchers.Default) { runCatching { c.engine } }   // load rules/lists in the background
        loadHistory()                                                              // Home's stats and recent checks
    }

    fun check(text: String = input, source: String = "paste") {
        if (text.isBlank() || checking) return
        input = text
        stopExplaining()
        checking = true
        viewModelScope.launch {
            val ev = withContext(Dispatchers.Default) { c.engine.analyze(text, source) }
            lastCheckMs = ev.latencyMs
            val id = if (saveHistory) withContext(Dispatchers.IO) {
                runCatching { c.history.save(ev, ev.template, "template") }.getOrNull()
            } else null
            result = ResultState(ev, ev.template, "template", historyId = id)
            checking = false
            if (id != null) loadHistory()
            maybeExplain(ev)
        }
    }

    private fun maybeExplain(ev: EvidenceV2) {
        val le = ev.llmEvidence()
        if (!llamaEnabled || !c.explain.llmApplicable(le)) return
        val llm = c.llm() ?: return
        result = result?.copy(llmRunning = true)
        llmJob = viewModelScope.launch {
            // The budget must hold on screen even when the native call cannot be interrupted (ExecuTorch checks
            // stop() only between tokens, not while reading the prompt; Phase 7 saw an 826 s run on a busy phone).
            // So the screen waits at most budget + 5 s; Llama is told to stop and finishes in the background.
            val work = viewModelScope.async(Dispatchers.Default) { llm.explain(le) }
            val r = withTimeoutOrNull(c.explain.deadlineMs + 5_000) { work.await() }
                ?: run { llm.cancel(); null }
            val cur = result ?: return@launch
            if (cur.ev.eventId != ev.eventId) return@launch       // a newer check replaced this one
            if (r == null) { result = cur.copy(status = "timeout", llmRunning = false); return@launch }
            result = cur.copy(shown = r.text, status = r.status, llmRunning = false, llmMs = r.elapsedMs)
            cur.historyId?.let { id -> withContext(Dispatchers.IO) { runCatching { c.history.updateExplanation(id, r.text, r.status) } } }
            refreshLlamaStatus()
        }
    }

    /** Cancelling the coroutine alone would not stop the native generate() call: stop Llama too. */
    private fun stopExplaining() { llmJob?.cancel(); c.llmIfLoaded()?.cancel() }

    fun newCheck() { stopExplaining(); result = null; input = ""; composing = false }

    override fun onCleared() { stopExplaining() }

    fun loadHistory() = viewModelScope.launch {
        history = withContext(Dispatchers.IO) { runCatching { c.history.list() }.getOrElse { message = "History could not be opened: ${it.message}"; emptyList() } }
    }

    fun deleteHistory(id: Long) = viewModelScope.launch { withContext(Dispatchers.IO) { c.history.delete(id) }; loadHistory() }
    fun clearHistory() = viewModelScope.launch { withContext(Dispatchers.IO) { c.history.clear() }; loadHistory() }

    fun setTheme(m: ThemeMode) { themeMode = m; c.prefs.edit().putString("theme", m.name).apply() }
    fun setTextSize(s: Float) { textScale = s; c.prefs.edit().putFloat("text_scale", s).apply() }
    fun replayOnboarding() { onboarded = false }
    fun finishOnboarding() { onboarded = true; c.prefs.edit().putBoolean("onboarded", true).apply() }
    fun recordQuiz(score: Int) { if (score > quizBest) { quizBest = score; c.prefs.edit().putInt("quiz_best", score).apply() } }

    /** Removes a check from the list at once; [deleteHistory] makes it final (after the Undo snackbar). */
    fun hideHistory(id: Long) { history = history.filter { it.id != id } }

    fun toggleHighContrast(on: Boolean) { highContrast = on; c.prefs.edit().putBoolean("high_contrast", on).apply() }
    fun toggleLlama(on: Boolean) { llamaEnabled = on; c.prefs.edit().putBoolean("llama", on).apply(); if (!on) c.llm()?.release(); refreshLlamaStatus() }
    fun toggleSaveHistory(on: Boolean) { saveHistory = on; c.prefs.edit().putBoolean("save_history", on).apply() }

    fun refreshLlamaStatus() {
        val m = c.llamaModel
        val t = c.llamaTokenizer
        llamaStatus = when {
            m == null || t == null -> "Not installed. Copy the model and tokenizer.model to ${c.llamaDir.absolutePath} " +
                    "(scripts/push_llama.sh). Until then Expose shows its fixed explanations."
            else -> {
                val e = c.llm()
                "${m.name} (${m.length() / 1_000_000} MB). " + when {
                    e == null -> ""
                    e.loadError != null -> "Last load failed: ${e.loadError}"
                    e.isLoaded -> "Loaded (load took ${e.lastLoadMs} ms)."
                    else -> "Loads on first use, freed when the phone needs memory."
                }
            }
        }
    }

    val container get() = c
}
