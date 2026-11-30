package com.mr.apkmaster

import androidx.activity.ComponentActivity
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.zip.ZipFile
import org.json.JSONArray
import org.json.JSONObject

data class ScanReport(
    val fileName: String, val sizeBytes: Long, val sha256: String,
    val packageName: String, val versionName: String, val entryCount: Int,
    val dexFiles: List<String>, val nativeLibraries: List<String>,
    val indicators: List<String>, val cryptoFindings: List<String>,
    val keyAnalysis: List<String>, val notes: List<String>
) {
    fun json(): String = JSONObject().apply {
        put("tool", "MR APK MASTER")
        put("fileName", fileName); put("sizeBytes", sizeBytes); put("sha256", sha256)
        put("packageName", packageName); put("versionName", versionName)
        put("zipEntries", entryCount); put("dexFiles", JSONArray(dexFiles))
        put("nativeLibraries", JSONArray(nativeLibraries))
        put("possibleIndicators", JSONArray(indicators)); put("cryptoFindings", JSONArray(cryptoFindings))
        put("keyCandidateAnalysis", JSONArray(keyAnalysis)); put("notes", JSONArray(notes))
        put("rootEnvironment", "PRoot-style user-space isolation is not installed by this starter build")
    }.toString(2)
}


private data class EntryScanResult(
    val oversized: Boolean, val bytesRead: Long,
    val algorithms: Set<String>, val apiFindings: Set<String>,
    val hasCrypto: Boolean, val hasKeyApi: Boolean,
    val hexCount: Int, val base64Count: Int, val contextualCount: Int,
    val hasPrivateKey: Boolean
)

class MainActivity : ComponentActivity() {
    private val worker = Executors.newSingleThreadExecutor()
    private var chosen: Uri? = null
    private var chosenName = "No APK selected"
    private lateinit var output: TextView
    private lateinit var scanButton: Button
    private var lastReport: ScanReport? = null

    private val picker = registerForActivityResult(androidx.activity.result.contract.ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            chosen = uri
            chosenName = displayName(uri) ?: "selected.apk"
            output.text = "Selected: $chosenName\nPress START SCAN."
            lastReport = null
            scanButton.isEnabled = true
        }
    }

    private val reportSaver = registerForActivityResult(androidx.activity.result.contract.ActivityResultContracts.CreateDocument("application/json")) { uri ->
        val report = lastReport ?: return@registerForActivityResult
        if (uri != null) {
            contentResolver.openOutputStream(uri)?.bufferedWriter()?.use { it.write(report.json()) }
            Toast.makeText(this, "JSON report saved", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(22, 28, 22, 24)
            setBackgroundColor(Color.rgb(11, 15, 20))
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(content)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))

        content.addView(label("MR APK MASTER", 28, Color.rgb(29,185,84), true))
        content.addView(label("V2.2 • LOW-MEMORY APK & KEY-SOURCE SCAN", 13, Color.LTGRAY, true))
        content.addView(label("Virtual Root Lab • Local static inspection", 14, Color.WHITE, false))
        content.addView(spacer(22))

        val pick = Button(this).apply {
            text = "CHOOSE APK"
            setOnClickListener { picker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) }
        }
        content.addView(pick)
        scanButton = Button(this).apply {
            text = "START SCAN"
            isEnabled = false
            setOnClickListener { startScan() }
        }
        content.addView(scanButton)
        val export = Button(this).apply {
            text = "EXPORT JSON REPORT"
            isEnabled = false
            setOnClickListener { reportSaver.launch("MR-APK-MASTER-report.json") }
        }
        content.addView(export)
        output = label("No APK selected", 14, Color.WHITE, false)
        content.addView(spacer(12))
        content.addView(output)
        content.addView(spacer(20))
        content.addView(label(
            "IMPORTANT\nThis build does not grant Android root. The included Virtual Root Lab is an app-private workspace concept; real PRoot requires a compatible PRoot executable and a Linux root filesystem. The analyzer works without root and does not access other apps' private data.",
            13, Color.LTGRAY, false
        ))
        setContentView(root)
        exportButton = export
    }

    private lateinit var exportButton: Button

    private fun startScan() {
        val uri = chosen ?: return
        scanButton.isEnabled = false
        exportButton.isEnabled = false
        output.text = "Scanning $chosenName ...\nAnalysis runs locally."
        worker.execute {
            try {
                val report = analyze(uri)
                runOnUiThread {
                    lastReport = report
                    output.text = render(report)
                    scanButton.isEnabled = true
                    exportButton.isEnabled = true
                }
            } catch (e: Exception) {
                runOnUiThread {
                    output.text = "Scan failed: ${e.message ?: "unknown error"}"
                    scanButton.isEnabled = true
                }
            }
        }
    }

    private fun analyze(uri: Uri): ScanReport {
        val tmp = File(cacheDir, "input-${System.currentTimeMillis()}.apk")
        contentResolver.openInputStream(uri)?.use { input -> tmp.outputStream().use { input.copyTo(it) } }
            ?: error("Unable to read selected file")
        val digest = MessageDigest.getInstance("SHA-256")
        tmp.inputStream().buffered().use { stream ->
            val buf = ByteArray(8192)
            while (true) { val n = stream.read(buf); if (n < 0) break; digest.update(buf, 0, n) }
        }
        val sha = digest.digest().joinToString("") { "%02x".format(it) }
        val archive = ZipFile(tmp)
        val dex = mutableListOf<String>()
        val libs = mutableListOf<String>()
        val flags = linkedSetOf<String>()
        val crypto = linkedSetOf<String>()
        val keyAnalysis = linkedSetOf<String>()
        var hexCandidates = 0
        var base64Candidates = 0
        var contextMatchedCandidates = 0
        var count = 0
        // Candidate patterns are indicators only; the raw values are deliberately never exported.
        val hexSecret = Regex("(?i)(?<![0-9a-f])(?:[0-9a-f]{32}|[0-9a-f]{48}|[0-9a-f]{64})(?![0-9a-f])")
        val b64Secret = Regex("(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,128}={0,2}(?![A-Za-z0-9+/])")
        val keyContext = Regex("(?i)(key|secret|aes|cipher|decrypt|encrypt|iv|nonce|salt|seed|hmac|crypto|keystore)")
        archive.use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement(); count++
                if (entry.isDirectory) continue
                if (entry.name.matches(Regex("classes(?:[0-9]+)?\\.dex"))) dex.add(entry.name)
                if (entry.name.startsWith("lib/") && entry.name.endsWith(".so")) libs.add(entry.name)
                val lowerName = entry.name.lowercase()
                val eligible = lowerName.endsWith(".xml") || lowerName.endsWith(".json") ||
                    lowerName.endsWith(".txt") || lowerName.endsWith(".properties") ||
                    lowerName.endsWith(".dex") || lowerName.endsWith(".so") ||
                    lowerName.startsWith("assets/")
                // DEX and native libraries can be larger than 6 MiB. Bound reads to avoid ZIP bombs.
                val maxEntryBytes = 32L * 1024 * 1024
                if (!eligible || entry.size <= 0 || entry.size > maxEntryBytes) {
                    if (eligible && entry.size > maxEntryBytes) keyAnalysis.add("Skipped oversized entry ${entry.name} (${entry.size} bytes; limit ${maxEntryBytes} bytes)")
                    continue
                }
                val scan = zip.getInputStream(entry).use { input -> scanEntry(input, maxEntryBytes) }
                if (scan.oversized) {
                    keyAnalysis.add("Stopped scanning oversized entry ${entry.name} after ${scan.bytesRead} bytes (limit ${maxEntryBytes} bytes)")
                    continue
                }
                scan.algorithms.forEach { crypto.add("Algorithm reference: $it (${entry.name})") }
                scan.apiFindings.forEach { crypto.add("$it reference (${entry.name})") }
                if (scan.hasCrypto) flags.add("Cryptography implementation reference in ${entry.name}")
                if (scan.hasKeyApi) flags.add("Key creation or access API reference in ${entry.name}")
                hexCandidates += scan.hexCount
                base64Candidates += scan.base64Count
                contextMatchedCandidates += scan.contextualCount
                if (scan.hexCount > 0) flags.add("${scan.hexCount} hex-shaped candidate(s) in ${entry.name}; values withheld")
                if (scan.base64Count > 0) flags.add("${scan.base64Count} Base64-shaped candidate(s) in ${entry.name}; values withheld")
                if (scan.contextualCount > 0) keyAnalysis.add("${scan.contextualCount} candidate(s) near crypto/key-related identifiers in ${entry.name}; context match is not proof of key usage")
                if (scan.hasPrivateKey) flags.add("Private key PEM marker in ${entry.name}; key material withheld")
            }
        }
        val info = packageManager.getPackageArchiveInfo(tmp.absolutePath, 0)
        val report = ScanReport(
            chosenName, tmp.length(), sha, info?.packageName ?: "Unknown",
            info?.versionName ?: "Unknown", count, dex, libs, flags.toList(), crypto.toList(), keyAnalysis.toList(),
            listOf(
                "Static scan found $hexCandidates hex-shaped and $base64Candidates Base64-shaped candidates; raw candidate values are not exported.",
                "$contextMatchedCandidates candidate(s) were near key/crypto-related identifiers. Proximity is a weak signal, not proof that a value is a key.",
                "DEX and native/resource entries are scanned in 64 KiB chunks with bounded memory; entries above 32 MiB are stopped and listed in keyCandidateAnalysis.",
                "API references indicate code presence, not proof that the algorithm or key is used on an executed path.",
                "Heuristic matches are not proof that a usable AES key was found.",
                "Runtime-derived, server-held, Keystore-protected, encrypted or obfuscated keys may not be visible statically.",
                "No third-party app is modified; no premium checks are bypassed.",
                "Root privileges are not created by this application."
            )
        )
        tmp.delete()
        return report
    }

    // Stream ZIP entries in small chunks. Never load an entire DEX/SO entry into RAM.
    private fun scanEntry(input: InputStream, maxBytes: Long): EntryScanResult {
        val hex = Regex("(?i)(?<![0-9a-f])(?:[0-9a-f]{32}|[0-9a-f]{48}|[0-9a-f]{64})(?![0-9a-f])")
        val b64 = Regex("(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,128}={0,2}(?![A-Za-z0-9+/])")
        val context = Regex("(?i)(key|secret|aes|cipher|decrypt|encrypt|iv|nonce|salt|seed|hmac|crypto|keystore)")
        val algorithms = listOf("AES/GCM", "AES/CBC", "AES/CTR", "AES/ECB", "ChaCha20-Poly1305", "DESede", "RSA/ECB", "HmacSHA256", "HmacSHA1")
        val apis = listOf(
            "javax/crypto/Cipher" to "Cipher API", "SecretKeySpec" to "SecretKeySpec key constructor",
            "SecretKeyFactory" to "SecretKeyFactory", "PBKDF2WithHmacSHA" to "PBKDF2 key derivation",
            "KeyGenParameterSpec" to "Android Keystore key generation", "AndroidKeyStore" to "Android Keystore provider",
            "KeyStore" to "Keystore API", "IvParameterSpec" to "IV parameter API",
            "GCMParameterSpec" to "GCM nonce/tag API", "SecureRandom" to "Secure random generator",
            "MessageDigest" to "Digest API", "Mac.getInstance" to "HMAC API",
            "Base64.decode" to "Base64 decoding", "Base64\$Decoder" to "Java Base64 decoder"
        )
        val foundAlgorithms = linkedSetOf<String>()
        val foundApis = linkedSetOf<String>()
        var hasCrypto = false
        var hasKeyApi = false
        var hasPem = false
        var hexCount = 0
        var b64Count = 0
        var contextual = 0
        var total = 0L
        var tail = ""
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            total += n
            if (total > maxBytes) return EntryScanResult(true, total, foundAlgorithms, foundApis, hasCrypto, hasKeyApi, hexCount, b64Count, contextual, hasPem)
            val chunk = String(buffer, 0, n, Charsets.ISO_8859_1)
            val combined = tail + chunk
            val newStart = tail.length
            fun contains(value: String): Boolean = combined.contains(value, ignoreCase = true)
            algorithms.filterTo(foundAlgorithms) { contains(it) }
            apis.filter { contains(it.first) }.forEach { foundApis.add(it.second) }
            if (Regex("AES/GCM|AES/CBC|AES/CTR|AES/ECB|javax/crypto/Cipher", RegexOption.IGNORE_CASE).containsMatchIn(combined)) hasCrypto = true
            if (Regex("SecretKeySpec|SecretKeyFactory|KeyGenParameterSpec", RegexOption.IGNORE_CASE).containsMatchIn(combined)) hasKeyApi = true
            if (contains("BEGIN PRIVATE KEY")) hasPem = true
            for (match in hex.findAll(combined)) {
                if (match.range.last >= newStart) {
                    hexCount++
                    val a = (match.range.first - 160).coerceAtLeast(0)
                    val b = (match.range.last + 161).coerceAtMost(combined.length)
                    if (context.containsMatchIn(combined.substring(a, b))) contextual++
                }
            }
            for (match in b64.findAll(combined)) {
                if (match.range.last >= newStart) {
                    b64Count++
                    val a = (match.range.first - 160).coerceAtLeast(0)
                    val b = (match.range.last + 161).coerceAtMost(combined.length)
                    if (context.containsMatchIn(combined.substring(a, b))) contextual++
                }
            }
            tail = combined.takeLast(256)
        }
        return EntryScanResult(false, total, foundAlgorithms, foundApis, hasCrypto, hasKeyApi, hexCount, b64Count, contextual, hasPem)
    }

    private fun render(r: ScanReport): String = buildString {
        appendLine("SCAN COMPLETE")
        appendLine("File: ${r.fileName}")
        appendLine("Size: ${r.sizeBytes} bytes")
        appendLine("SHA-256: ${r.sha256}")
        appendLine("Package: ${r.packageName}")
        appendLine("Version: ${r.versionName}")
        appendLine("ZIP entries: ${r.entryCount}")
        appendLine("\nDEX FILES")
        r.dexFiles.forEach { appendLine(" • $it") }
        appendLine("\nNATIVE LIBRARIES")
        r.nativeLibraries.forEach { appendLine(" • $it") }
        appendLine("\nCRYPTOGRAPHY / KEY-SOURCE REFERENCES")
        if (r.cryptoFindings.isEmpty()) appendLine("No recognizable crypto API references found.")
        r.cryptoFindings.forEach { appendLine(" • $it") }
        appendLine("\nPOSSIBLE INDICATORS")
        if (r.indicators.isEmpty()) appendLine("No obvious indicators detected.")
        r.indicators.forEach { appendLine(" • $it") }
        appendLine("\nKEY CANDIDATE CONTEXT")
        if (r.keyAnalysis.isEmpty()) appendLine("No contextual key-candidate signals found.")
        r.keyAnalysis.forEach { appendLine(" • $it") }
        appendLine("\nLIMITATIONS")
        r.notes.forEach { appendLine(" • $it") }
    }

    private fun displayName(uri: Uri): String? =
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        }

    private fun label(text: String, size: Int, color: Int, bold: Boolean) = TextView(this).apply {
        this.text = text; textSize = size.toFloat(); setTextColor(color)
        if (bold) setTypeface(typeface, android.graphics.Typeface.BOLD)
        setPadding(0, 8, 0, 8)
    }
    private fun spacer(h: Int) = View(this).apply { layoutParams = LinearLayout.LayoutParams(1, h) }
}
