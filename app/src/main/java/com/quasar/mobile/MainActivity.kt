package com.quasar.mobile

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.KeyEvent
import android.content.ClipData
import android.content.ClipboardManager
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import org.json.JSONObject
import kotlin.concurrent.thread

/** Окно Квазара: тот же интерфейс, что на ПК, в WebView. Квазар (Node) работает внутри приложения. */
class MainActivity : Activity() {
    private lateinit var web: WebView
    @Volatile private var loaded = false

    override fun onCreate(s: Bundle?) {
        super.onCreate(s)
        web = WebView(this)
        web.settings.apply {
            javaScriptEnabled = true; domStorageEnabled = true
            useWideViewPort = true; loadWithOverviewMode = true
            setSupportZoom(true); builtInZoomControls = true; displayZoomControls = false
        }
        web.webViewClient = object : WebViewClient() {
            // Windows-функции, которых на Android нет, прячем: «Раздача» и «Системный прокси»
            override fun onPageFinished(v: WebView, url: String?) {
                v.evaluateJavascript(HIDE_JS, null)
                v.evaluateJavascript(CLIP_JS, null)
            }
            // Если Node в этот момент перезапускается (порт отказал) — не показываем системную страницу,
            // а ждём, пока Квазар снова поднимется, и перезагружаем окно.
            override fun onReceivedError(v: WebView, req: android.webkit.WebResourceRequest?, err: android.webkit.WebResourceError?) {
                if (req != null && req.isForMainFrame && req.url?.toString()?.contains(":" + NodeHost.PORT) == true) {
                    showStatus("Квазар перезапускается…"); recover()
                }
            }
        }
        web.webChromeClient = WebChromeClient()
        web.addJavascriptInterface(Clip(), "QuasarClip")   // «+ Из буфера» и «Скопировать»: буфер Android вместо браузерного
        setContentView(web)
        web.loadData("<html><body style='background:#111;color:#ddd;font:18px sans-serif;padding:24px'>Квазар запускается…</body></html>", "text/html", "utf-8")

        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        val i = VpnService.prepare(this)   // разрешение на VPN нужно один раз
        if (i != null) startActivityForResult(i, 1)
        startForegroundService(Intent(this, CoreService::class.java))
        waitForQuasar()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(rc: Int, res: Int, d: Intent?) { /* разрешение сохраняется системой */ }

    @Volatile private var recovering = false

    /** Ждём, пока Квазар реально начнёт отвечать на порту, и грузим окно. Повторно безопасно (при отказе). */
    private fun waitForQuasar() {
        if (recovering) return
        recovering = true
        thread(name = "wait-quasar") {
            try {
                val f = NodeHost.instanceFile(this)
                for (n in 0 until 240) {
                    try {
                        // instance.json мог остаться от упавшего процесса — грузим, только если порт реально отвечает
                        if (f.exists() && portAlive()) {
                            val url = JSONObject(f.readText()).getString("url")
                            runOnUiThread { loaded = true; web.loadUrl(url) }
                            return@thread
                        }
                    } catch (_: Throwable) {}
                    // если Node умер и не поднимается сам — просим сервис поднять заново
                    if (n == 20 || n == 80) try { startForegroundService(Intent(this, CoreService::class.java)) } catch (_: Throwable) {}
                    Thread.sleep(250)
                }
                val err = try { java.io.File(NodeHost.dataDir(this), "node-exit.txt").readText() } catch (_: Throwable) { "Квазар не ответил за минуту" }
                runOnUiThread { showStatus(err, "#f88") }
            } finally { recovering = false }
        }
    }

    /** Порт интерфейса действительно принимает соединения? */
    private fun portAlive(): Boolean = try {
        java.net.Socket().use { it.connect(java.net.InetSocketAddress("127.0.0.1", NodeHost.PORT), 400); true }
    } catch (_: Throwable) { false }

    /** После отказа загрузки: подождать и перезагрузить окно (не системная страница ошибки). */
    private fun recover() { waitForQuasar() }

    private fun showStatus(text: String, color: String = "#ddd") {
        runOnUiThread { web.loadData("<html><body style='background:#111;color:$color;font:16px sans-serif;padding:24px'>$text</body></html>", "text/html", "utf-8") }
    }

    override fun onKeyDown(code: Int, e: KeyEvent?): Boolean {
        if (code == KeyEvent.KEYCODE_BACK) { if (web.canGoBack()) web.goBack() else moveTaskToBack(true); return true }
        return super.onKeyDown(code, e)
    }

    /** Буфер обмена Android для страницы Квазара (в WebView navigator.clipboard не даёт читать буфер) */
    inner class Clip {
        private val cm get() = getSystemService(ClipboardManager::class.java)
        @JavascriptInterface fun read(): String = try {
            var t = ""
            val latch = java.util.concurrent.CountDownLatch(1)
            runOnUiThread { t = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this@MainActivity)?.toString() ?: ""; latch.countDown() }
            latch.await(2, java.util.concurrent.TimeUnit.SECONDS); t
        } catch (_: Throwable) { "" }
        @JavascriptInterface fun write(t: String) { runOnUiThread { cm.setPrimaryClip(ClipData.newPlainText("Квазар", t)) } }
    }

    private val CLIP_JS = """
(function(){ if (window.__qc || !window.QuasarClip) return; window.__qc = 1;
  var c = { readText: function(){ return Promise.resolve(QuasarClip.read()); }, writeText: function(t){ QuasarClip.write(String(t)); return Promise.resolve(); } };
  try { Object.defineProperty(navigator, 'clipboard', { value: c, configurable: true }); } catch (e) { try { navigator.clipboard.readText = c.readText; navigator.clipboard.writeText = c.writeText; } catch (e2) {} }
})();"""

    private val HIDE_JS = """
(function(){ if (window.__qh) return; window.__qh = 1;
  function hide(){
    document.querySelectorAll('#nav button').forEach(function(b){ if (b.textContent.trim()==='Раздача') b.style.display='none'; });
    document.querySelectorAll('label, .check, .tick').forEach(function(l){ if (/Системный прокси/.test(l.textContent) && l.textContent.length<40) l.style.display='none'; });
  }
  new MutationObserver(hide).observe(document.body,{childList:true,subtree:true}); hide();
})();"""
}
