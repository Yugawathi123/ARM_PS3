package yuga.app

import android.app.Application
import android.content.Context
import org.json.JSONObject
import org.pytorch.executorch.EValue
import org.pytorch.executorch.Module
import org.pytorch.executorch.Tensor
import threat.net.FlowScorer
import threat.net.NetBundle
import threat.net.NetEngine
import threat.v2.Bloom
import threat.v2.CharModelV2
import threat.v2.CharScorer
import threat.v2.EngineAssets
import threat.v2.EngineV2
import threat.v2.RawScore
import threat.v2.llm.ExplainV2
import threat.v2.llm.LlmEngineV2
import java.io.File
import java.security.MessageDigest

class YugaApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        registerComponentCallbacks(container.llmCallbacks)
    }
}

/**
 * Builds everything once. Nothing here opens a network connection of its own. INTERNET is declared only so the
 * DNS Guard (guard/DnsVpnService) can pass other apps' DNS lookups on to the network's resolver; see
 * scripts/check_no_own_connections.sh.
 *  - the v2 engine from the shipped assets (same files the Python evaluation used; hashes in ASSET_MANIFEST.json)
 *  - the two char-CNN .pte models, loaded lazily through ExecuTorch on first use
 *  - Llama 3.2 1B (not shipped in the APK: pushed to the app's own folder, see scripts/push_llama.sh), lazy
 *  - the encrypted History store
 */
class AppContainer(private val ctx: Context) {
    private fun asset(name: String) = ctx.assets.open(name).use { it.readBytes() }
    fun assetText(name: String) = String(asset(name), Charsets.UTF_8)

    val manifest: JSONObject = runCatching { JSONObject(assetText("ASSET_MANIFEST.json")) }.getOrElse { JSONObject() }
    val explain = ExplainV2(assetText("llm_config.json"))
    /** Same explanation layer, configured for DNS Guard alerts (llm_config_dns.json). */
    val explainDns by lazy { ExplainV2(assetText("llm_config_dns.json")) }

    val assets: EngineAssets by lazy {
        EngineAssets(assetText("engine_v2.json"), assetText("psl_v2.txt"), assetText("allowlist_v2.txt"),
            assetText("confusables_v2.tsv"), assetText("scripts_v2.tsv"),
            runCatching { Bloom(asset("feed.bloom")) }.getOrNull())      // missing feed = no feed signal, never a crash
    }

    /** ExecuTorch needs a file path: copy the .pte out of the APK once (name includes its hash, so updates re-copy). */
    fun modelFile(name: String): File {
        val bytes = asset(name)
        val sha = MessageDigest.getInstance("SHA-256").digest(bytes).take(8).joinToString("") { "%02x".format(it) }
        val dir = File(ctx.filesDir, "models").apply { mkdirs() }
        val f = File(dir, "${name.removeSuffix(".pte")}-$sha.pte")
        if (!f.exists() || f.length() != bytes.size.toLong()) {
            dir.listFiles()?.filter { it.name.startsWith(name.removeSuffix(".pte") + "-") && it != f }?.forEach { it.delete() }
            val tmp = File(dir, f.name + ".tmp")
            tmp.writeBytes(bytes)
            tmp.renameTo(f)
        }
        return f
    }

    private fun pteModel(name: String, mlKey: String): CharModelV2 {
        val scorer = PteScorer(modelFile("$name.pte").absolutePath)
        val ece = assets.cfg.getJSONObject("ml").getJSONObject(mlKey).let { if (it.isNull("ece")) null else it.getDouble("ece") }
        return CharModelV2(assetText("$name.json"), scorer, ece)
    }

    private val messageModel by lazy { pteModel("message_v2", "message") }
    private val urlModel by lazy { pteModel("url_v2", "url") }

    val engine: EngineV2 by lazy {
        EngineV2(assets, { messageModel }, { urlModel }, explain, { Keys.hmac() })
    }

    // ---- network checker (a .pcap picked by the user; same rules, model and policy as the Pi Sentinel)
    val netBundle: NetBundle by lazy { NetBundle(assetText("net_v1.json")) }
    private val flowScorer by lazy { PteFlowScorer(modelFile("flow_v1.pte").absolutePath) }
    /** A missing or broken flow model means "no ML evidence" + INCONCLUSIVE floor (NetEngine guard), never a crash. */
    val netEngine: NetEngine by lazy { NetEngine(netBundle) { runCatching { flowScorer }.getOrNull() } }
    fun demoCapture(): ByteArray = asset("net_demo.pcap")

    // ---- Llama (optional; the template explanation is always there)
    // scripts/push_llama.sh copies the files into the app's own folder; /data/local/tmp/llama is the ExecuTorch demo
    // location, used only if the first folder has no model (some phones block adb from writing Android/data).
    private val appLlamaDir: File get() = File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "llama")
    private val dirs get() = listOf(appLlamaDir, File("/data/local/tmp/llama"))
    private fun pteIn(d: File) = runCatching { d.listFiles()?.filter { it.name.endsWith(".pte") && it.canRead() }?.maxByOrNull { it.length() } }.getOrNull()
    val llamaDir: File get() = dirs.firstOrNull { pteIn(it) != null } ?: appLlamaDir
    val llamaModel: File? get() = pteIn(llamaDir)
    val llamaTokenizer: File? get() = File(llamaDir, "tokenizer.model").takeIf { it.canRead() }

    @Volatile private var llm: LlmEngineV2? = null
    fun llm(): LlmEngineV2? {
        // Llama writes English only: in Hindi or Tamil the translated fixed wording is used instead.
        if (!yuga.app.ui.Tr.english(Lang.wrap(ctx))) return null
        llm?.let { return it }
        val m = llamaModel ?: return null
        val t = llamaTokenizer ?: return null
        return LlmEngineV2(m.absolutePath, t.absolutePath, explain, ::aroundLlamaLoad).also { llm = it }
    }

    /**
     * Phase 7 crash on the phone (SIGBUS in Module.forward of the char-CNN, right after Llama had loaded): loading
     * Llama resets ExecuTorch's process-wide thread pool, and .pte programs loaded before keep a pointer to the old
     * one. So: no char-CNN runs while Llama loads (same lock), and every char-CNN is reloaded after a Llama load.
     */
    private fun aroundLlamaLoad(load: () -> Unit) = synchronized(NativeLock) {
        try { load() } finally { PteScorer.invalidateAll() }
    }

    /** The Llama engine only if it was already created (never loads the model). */
    fun llmIfLoaded(): LlmEngineV2? = llm

    /** Forwards memory warnings to the Llama engine (it frees its ~1 GB on TRIM_MEMORY_RUNNING_LOW and above). */
    val llmCallbacks = object : android.content.ComponentCallbacks2 {
        override fun onTrimMemory(level: Int) { llm?.onTrimMemory(level) }
        override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {}
        @Deprecated("Deprecated in Java") override fun onLowMemory() { llm?.release() }
    }

    val history: HistoryStore by lazy { HistoryStore(ctx) }
    /** Site names from warned messages, for the Guard to watch for. */
    val flagged by lazy { yuga.app.sms.FlaggedStore(ctx) }

    // ---- DNS Guard (off by default; the Network tab switch starts guard/DnsVpnService)
    val guard: yuga.app.guard.GuardRuntime by lazy { yuga.app.guard.GuardRuntime(ctx, this) }
    val usage by lazy { yuga.app.guard.UsageMonitor(ctx) { guard.appFor(it) } }
    val prefs = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)
}

/** One lock for every ExecuTorch call that touches the shared thread pool's lifetime (see aroundLlamaLoad). */
object NativeLock

/**
 * Loads a small .pte without touching ExecuTorch's shared thread pool. With the default (0 threads) every load resized
 * the pool, which destroyed the one Llama's XNNPACK runtime still pointed to: Llama's next explanation then crashed the
 * app. ExecuTorch 1.4.0 (jni_layer.cpp) resizes only for a positive count, so -1 leaves the pool alone. This is not
 * documented behaviour: check it again when ExecuTorch is upgraded.
 */
private fun loadSmallModel(path: String): Module = Module.load(path, Module.LOAD_MODE_FILE, -1)

/** Runs a char-CNN .pte: ids int64 (1, max_len) -> (logit (1,), attribution (1, max_len)). */
class PteScorer(private val path: String) : CharScorer {
    companion object {
        @Volatile private var generation = 0
        /** After a Llama load: every char-CNN loads its program again before its next run. */
        fun invalidateAll() { generation++ }
        fun generationNow() = generation
    }

    private var module: Module? = null
    private var loadedAt = -1

    override fun run(ids: LongArray, input: String): RawScore = synchronized(NativeLock) {
        if (module == null || loadedAt != generation) {
            module?.let { runCatching { it.destroy() } }
            module = loadSmallModel(path)
            loadedAt = generation
        }
        val out = module!!.forward(EValue.from(Tensor.fromBlob(ids, longArrayOf(1, ids.size.toLong()))))
        RawScore(out[0].toTensor().dataAsFloatArray[0], out[1].toTensor().dataAsFloatArray)
    }
}

/** Runs flow_v1.pte: 46 raw flow features float32 (1, 46) -> 8 logits (1, 8). Same lock and reload rule as PteScorer. */
class PteFlowScorer(private val path: String) : FlowScorer {
    private var module: Module? = null
    private var loadedAt = -1
    private val shape = longArrayOf(1, 46)

    override fun logits(features: FloatArray): FloatArray = synchronized(NativeLock) {
        if (module == null || loadedAt != PteScorer.generationNow()) {
            module?.let { runCatching { it.destroy() } }
            module = loadSmallModel(path)
            loadedAt = PteScorer.generationNow()
        }
        module!!.forward(EValue.from(Tensor.fromBlob(features, shape)))[0].toTensor().dataAsFloatArray
    }
}
