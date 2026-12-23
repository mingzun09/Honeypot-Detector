package com.scdetector.app

import android.os.Build
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection

data class UpdateInfo(
    val version: String,
    val versionCode: Int,
    val tag: String,
    val releaseDate: String,
    val apkName: String,
    val apkUrl: String,
    val releaseUrl: String,
    val sha256: String,
    val minSdk: Int = 28,
    val abi: String = "arm64-v8a",
    val compatible: Boolean = true,
    val changelogZh: List<String>,
    val changelogEn: List<String>,
)

sealed interface UpdateCheckState {
    data object Idle : UpdateCheckState
    data object Checking : UpdateCheckState
    data class UpToDate(val info: UpdateInfo) : UpdateCheckState
    data class UpdateAvailable(val info: UpdateInfo) : UpdateCheckState
    data class Error(val httpCode: Int, val detail: String) : UpdateCheckState
}

/**
 * Lightweight, zero-dependency, strictly manual update checker against repository update.json.
 * Never runs automatically in the background so detection probes remain 100% offline.
 */
object UpdateChecker {
    const val UPDATE_JSON_URL =
        "https://raw.githubusercontent.com/mingzun09/Honeypot-Detector/main/update.json"
    const val RELEASES_URL =
        "https://github.com/mingzun09/Honeypot-Detector/releases"

    private const val MAX_RESPONSE_BYTES = 65_536
    private val ALLOWED_HOSTS = setOf(
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    )

    fun isTrustedHttpsUrl(rawUrl: String): Boolean = runCatching {
        val u = URL(rawUrl)
        u.protocol.equals("https", ignoreCase = true) &&
            u.host.lowercase() in ALLOWED_HOSTS
    }.getOrDefault(false)

    suspend fun check(currentVersionCode: Int = BuildConfig.VERSION_CODE): UpdateCheckState =
        withContext(Dispatchers.IO) {
            var conn: HttpsURLConnection? = null
            try {
                val url = URL(UPDATE_JSON_URL)
                if (!isTrustedHttpsUrl(UPDATE_JSON_URL)) {
                    return@withContext UpdateCheckState.Error(-2, "Untrusted update endpoint")
                }
                conn = (url.openConnection() as? HttpsURLConnection)
                    ?: return@withContext UpdateCheckState.Error(-2, "HTTPS required")
                conn.apply {
                    requestMethod = "GET"
                    connectTimeout = 8_000
                    readTimeout = 8_000
                    instanceFollowRedirects = false
                    useCaches = false
                    setRequestProperty("Accept", "application/json")
                    setRequestProperty("User-Agent", "HoneypotDetector/${BuildConfig.VERSION_NAME}")
                }
                val code = conn.responseCode
                if (code != HttpURLConnection.HTTP_OK) {
                    return@withContext UpdateCheckState.Error(code, "HTTP $code")
                }
                val body = conn.inputStream.use { input ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(4096)
                    var total = 0
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > MAX_RESPONSE_BYTES) {
                            return@withContext UpdateCheckState.Error(-3, "Update metadata exceeds 64KB limit")
                        }
                        out.write(buf, 0, n)
                    }
                    out.toString(Charsets.UTF_8.name())
                }
                val json = JSONObject(body)
                val info = parseUpdateJson(json)
                if (info.versionCode <= 0) {
                    return@withContext UpdateCheckState.Error(-4, "Invalid update metadata (versionCode<=0)")
                }
                if (info.versionCode > currentVersionCode && info.compatible) {
                    UpdateCheckState.UpdateAvailable(info)
                } else {
                    UpdateCheckState.UpToDate(info)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                UpdateCheckState.Error(-1, t.message ?: t.javaClass.simpleName)
            } finally {
                conn?.disconnect()
            }
        }

    private fun JSONObject.optCleanString(key: String, fallback: String = ""): String =
        if (!has(key) || isNull(key)) fallback else optString(key, fallback).trim()

    private fun parseUpdateJson(j: JSONObject): UpdateInfo {
        val cl = j.optJSONObject("changelog")
        fun parseList(arr: JSONArray?): List<String> {
            if (arr == null) return emptyList()
            return buildList {
                for (i in 0 until arr.length()) {
                    if (!arr.isNull(i)) {
                        val s = arr.optString(i).trim()
                        if (s.isNotEmpty()) add(s)
                    }
                }
            }
        }
        val version = j.optCleanString("version", "0.0.0")
        val tag = j.optCleanString("tag").ifBlank { "v$version" }
        val rawApkUrl = j.optCleanString("apkUrl", RELEASES_URL)
        val rawReleaseUrl = j.optCleanString("releaseUrl", RELEASES_URL)
        val minSdk = j.optInt("minSdk", 28)
        val abi = j.optCleanString("abi", "arm64-v8a")
        val compatible = (Build.VERSION.SDK_INT >= minSdk) &&
            (abi.isEmpty() || Build.SUPPORTED_ABIS.any { it.equals(abi, ignoreCase = true) })

        return UpdateInfo(
            version = version,
            versionCode = j.optInt("versionCode", 0),
            tag = tag,
            releaseDate = j.optCleanString("releaseDate"),
            apkName = j.optCleanString("apkName"),
            apkUrl = if (isTrustedHttpsUrl(rawApkUrl)) rawApkUrl else RELEASES_URL,
            releaseUrl = if (isTrustedHttpsUrl(rawReleaseUrl)) rawReleaseUrl else RELEASES_URL,
            sha256 = j.optCleanString("sha256"),
            minSdk = minSdk,
            abi = abi,
            compatible = compatible,
            changelogZh = parseList(cl?.optJSONArray("zh")),
            changelogEn = parseList(cl?.optJSONArray("en")),
        )
    }
}
