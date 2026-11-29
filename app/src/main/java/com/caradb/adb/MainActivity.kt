package com.caradb.adb

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.method.ScrollingMovementMethod
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import java.io.IOException
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.security.KeyPair
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class MainActivity : Activity() {

    data class AppInfo(val pkg: String, val system: Boolean, val suspended: Boolean)

    private lateinit var status: TextView
    private lateinit var hostEdit: EditText
    private lateinit var portEdit: EditText
    private lateinit var cmdEdit: EditText
    private lateinit var list: ListView

    private var conn: AdbConnection? = null
    private var key: KeyPair? = null
    private var apps = ArrayList<AppInfo>()
    private var visibleApps = ArrayList<AppInfo>()
    private var filter = "user"
    private val io = Executors.newSingleThreadExecutor()
    private val pickApkRequest = 101

    private val protectedExact = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.phone",
        "com.android.providers.media",
        "com.android.providers.media.module",
        "com.android.providers.downloads",
        "com.android.bluetooth",
        "com.android.server.telecom",
        "com.android.networkstack",
        "com.android.shell",
        "com.android.launcher3",
        "com.android.launcher",
        "com.android.permissioncontroller",
        "com.google.android.packageinstaller"
    )

    private val protectedPrefixes = listOf(
        "com.chery", "com.omoda", "com.exeed", "com.mcsmb", "com.jac"
    )

    private val unprotected = HashSet<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        status.movementMethod = ScrollingMovementMethod()
        hostEdit = findViewById(R.id.host)
        portEdit = findViewById(R.id.port)
        portEdit.setText("5555")
        cmdEdit = findViewById(R.id.cmdEdit)
        list = findViewById(R.id.list)

        key = AdbKey.load(this)

        findViewById<Button>(R.id.btnConnect).setOnClickListener { connect() }

        findViewById<Button>(R.id.btnWifiPanel).setOnClickListener {
            try {
                startActivity(Intent(Settings.Panel.ACTION_INTERNET_CONNECTIVITY))
            } catch (e: Exception) {
                startActivity(Intent(Settings.ACTION_WIFI_SETTINGS))
            }
        }

        findViewById<Button>(R.id.btnHotspot).setOnClickListener {
            try {
                startActivity(Intent("android.settings.TETHER_SETTINGS"))
            } catch (e: Exception) {
                startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
            }
        }

        findViewById<Button>(R.id.btnScan).setOnClickListener { scan() }
        findViewById<Button>(R.id.btnUser).setOnClickListener { refresh("user") }
        findViewById<Button>(R.id.btnSystem).setOnClickListener { refresh("system") }
        findViewById<Button>(R.id.btnProtected).setOnClickListener { refresh("protected") }
        findViewById<Button>(R.id.btnHideAll).setOnClickListener { hideAll(true) }
        findViewById<Button>(R.id.btnUnhideAll).setOnClickListener { hideAll(false) }
        findViewById<Button>(R.id.btnInstall).setOnClickListener { pickApkFile() }
        findViewById<Button>(R.id.btnRun).setOnClickListener { runCustom() }

        list.onItemClickListener = AdapterView.OnItemClickListener { _, _, pos, _ -> onAppTap(pos) }
    }

    // ---------- Сеть ----------

    private fun connect() {
        val host = hostEdit.text.toString().trim()
        if (host.isEmpty()) {
            log("Введите адрес головного устройства или нажмите Найти ГУ")
            return
        }
        val port = portEdit.text.toString().trim().toIntOrNull() ?: 5555
        val k = key ?: return
        io.execute {
            try {
                conn?.close()
                val c = AdbConnection(host, port, k)
                c.connect()
                conn = c
                log("Подключено к $host:$port")
                runOnUiThread { refresh("user") }
            } catch (e: Exception) {
                conn = null
                log("Ошибка подключения: ${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    private fun currentPrefix(): String? {
        try {
            val nets = NetworkInterface.getNetworkInterfaces()
            while (nets.hasMoreElements()) {
                val nif = nets.nextElement()
                if (nif.isLoopback || !nif.isUp) continue
                for (ia in nif.inetAddresses) {
                    val a = ia.hostAddress ?: continue
                    if (a.contains(':')) continue
                    val parts = a.split(".")
                    if (parts.size == 4 && parts[3] != "0") {
                        return parts[0] + "." + parts[1] + "." + parts[2] + "."
                    }
                }
            }
        } catch (_: Exception) {
        }
        return null
    }

    private fun scan() {
        var prefix = currentPrefix()
        if (prefix == null) {
            log("Активная сеть не найдена, пробую подсеть точки доступа 192.168.43.x")
            prefix = "192.168.43."
        }
        log("Поиск ГУ в подсети $prefix* (порт 5555)")
        val result = AtomicReference<String?>(null)
        val latch = CountDownLatch(254)
        val pool = Executors.newFixedThreadPool(64)
        for (i in 1..254) {
            val host = prefix + i
            pool.execute {
                try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress(host, 5555), 150)
                        result.compareAndSet(null, host)
                    }
                } catch (_: Exception) {
                }
                latch.countDown()
            }
        }
        pool.shutdown()
        Thread {
            try {
                latch.await(30, TimeUnit.SECONDS)
            } catch (_: Exception) {
            }
            val found = result.get()
            runOnUiThread {
                if (found == null) {
                    log("Не найдено. Убедитесь, что на ГУ включена отладка по сети (ADB) и телефон в той же сети")
                } else {
                    log("Найдено головное устройство: $found")
                    hostEdit.setText(found)
                    connect()
                }
            }
        }.start()
    }

    // ---------- Приложения ----------

    private fun shell(cmd: String): String {
        val c = conn ?: throw IOException("Нет подключения к ГУ")
        return c.runCommand(cmd)
    }

    private fun refresh(which: String) {
        filter = which
        io.execute {
            try {
                val base =
                    if (which == "system") shell("pm list packages -s")
                    else shell("pm list packages -3")
                val suspendedLines = try {
                    shell("pm list packages -d").split("\n")
                } catch (e: Exception) {
                    emptyList<String>()
                }
                val result = ArrayList<AppInfo>()
                for (line in base.split("\n")) {
                    if (!line.startsWith("package:")) continue
                    val pkg = line.substring(8).trim()
                    if (pkg.isEmpty()) continue
                    val susp = suspendedLines.any { it.trim() == "package:" + pkg }
                    result.add(AppInfo(pkg, which == "system", susp))
                }
                apps = result
                showApps()
            } catch (e: Exception) {
                log("Ошибка: ${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    private fun showApps() {
        runOnUiThread {
            visibleApps = ArrayList()
            for (a in apps) {
                when (filter) {
                    "protected" -> if (isProtected(a.pkg)) visibleApps.add(a)
                    "user" -> if (!a.system) visibleApps.add(a)
                    else -> visibleApps.add(a)
                }
            }
            val rows = ArrayList<String>()
            for (a in visibleApps) {
                val tag = StringBuilder()
                if (a.system) tag.append("[системное] ")
                if (a.suspended) tag.append("[скрыто] ")
                if (isProtected(a.pkg)) tag.append("[защищено] ")
                rows.add(tag.toString() + a.pkg)
            }
            list.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, rows)
        }
    }

    private fun isProtected(pkg: String): Boolean {
        if (unprotected.contains(pkg)) return false
        for (e in protectedExact) if (pkg == e) return true
        for (p in protectedPrefixes) if (pkg.startsWith(p)) return true
        if (pkg.endsWith(".systemui") || pkg.endsWith(".launcher")) return true
        return false
    }

    private fun onAppTap(pos: Int) {
        val a = visibleApps.getOrNull(pos) ?: return
        val protected = isProtected(a.pkg)
        val items = ArrayList<String>()
        if (!protected) {
            items.add(
                if (a.system) "Удалить (с восстановлением после перезагрузки)" else "Удалить"
            )
            items.add(if (a.suspended) "Вернуть из скрытых" else "Скрыть (приостановить)")
        } else {
            items.add("Снять защиту (осторожно)")
        }
        AlertDialog.Builder(this)
            .setTitle(a.pkg)
            .setItems(items.toTypedArray()) { _, i ->
                val w = items[i]
                when {
                    w.startsWith("Удалить") -> doAction(
                        if (a.system) "pm uninstall -k --user 0 " else "pm uninstall ",
                        a.pkg, false
                    )
                    w.startsWith("Вернуть") -> doAction("pm unsuspend ", a.pkg, false)
                    w.startsWith("Скрыть") -> doAction("pm suspend ", a.pkg, true)
                    else -> askUnprotect(a.pkg)
                }
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun doAction(cmd: String, pkg: String, fallbackDisable: Boolean) {
        io.execute {
            try {
                val out = shell(cmd + pkg).trim()
                var res = if (out.isEmpty()) "готово" else out
                if (fallbackDisable && (res.contains("error", true) || res.contains("unknown", true))) {
                    val out2 = shell("pm disable-user --user 0 " + pkg).trim()
                    if (out2.isNotEmpty()) res = out2
                }
                log("$pkg: $res")
                refresh(filter)
            } catch (e: Exception) {
                log("Ошибка: ${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    private fun hideAll(hide: Boolean) {
        io.execute {
            try {
                val all = shell("pm list packages -3") + "\n" + shell("pm list packages -s")
                var done = 0
                var skipped = 0
                for (line in all.split("\n")) {
                    if (!line.startsWith("package:")) continue
                    val pkg = line.substring(8).trim()
                    if (pkg.isEmpty() || isProtected(pkg)) {
                        skipped++
                        continue
                    }
                    try {
                        shell((if (hide) "pm suspend " else "pm unsuspend ") + pkg)
                        done++
                    } catch (e: Exception) {
                        if (hide) {
                            try {
                                shell("pm disable-user --user 0 " + pkg)
                                done++
                            } catch (_: Exception) {
                                skipped++
                            }
                        } else {
                            skipped++
                        }
                    }
                }
                log(
                    if (hide) "Скрыто: $done, пропущено защищённых: $skipped"
                    else "Возвращено: $done, ошибок: $skipped"
                )
            } catch (e: Exception) {
                log("Ошибка: ${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    private fun askUnprotect(pkg: String) {
        AlertDialog.Builder(this)
            .setTitle("Снять защиту?")
            .setMessage(
                "Пакет $pkg больше не будет защищён от скрытия и удаления. " +
                    "Системные службы мультимедиа, звука и оболочку ГУ снимать не советую."
            )
            .setPositiveButton("Снять") { _, _ ->
                unprotected.add(pkg)
                log("Защита снята: $pkg")
                showApps()
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    // ---------- Установка APK ----------

    private fun pickApkFile() {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT)
        i.addCategory(Intent.CATEGORY_OPENABLE)
        i.type = "*/*"
        i.putExtra(
            Intent.EXTRA_MIME_TYPES,
            arrayOf("application/vnd.android.package-archive", "application/octet-stream")
        )
        startActivityForResult(i, pickApkRequest)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == pickApkRequest && resultCode == RESULT_OK) {
            val uri: Uri = data?.data ?: return
            install(uri)
        }
    }

    private fun install(uri: Uri) {
        io.execute {
            try {
                conn ?: throw IOException("Нет подключения к ГУ")
                log("Передача APK в ГУ…")
                contentResolver.openInputStream(uri)?.use { ins ->
                    conn!!.push("/data/local/tmp/caradb_install.apk", ins)
                } ?: throw IOException("Не удалось открыть выбранный файл")
                val out = shell("pm install -r /data/local/tmp/caradb_install.apk").trim()
                log(if (out.contains("Success")) "Установлено: Success" else out)
                try {
                    shell("rm /data/local/tmp/caradb_install.apk")
                } catch (_: Exception) {
                }
            } catch (e: Exception) {
                log("Ошибка установки: ${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    // ---------- Прочее ----------

    private fun runCustom() {
        val c = cmdEdit.text.toString().trim()
        if (c.isEmpty()) return
        io.execute {
            try {
                val out = shell(c).trim()
                log("> $c\n$out")
            } catch (e: Exception) {
                log("Ошибка: ${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    private fun log(s: String) {
        runOnUiThread {
            status.append(s + "\n")
            (status.parent as? ScrollView)?.post {
                (status.parent as ScrollView).fullScroll(View.FOCUS_DOWN)
            }
        }
    }
}
