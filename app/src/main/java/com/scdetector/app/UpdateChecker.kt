package com.scdetector.app

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class UpdateInfo(
    val version: String,
    val versionCode: Int,
    val tag: String,
    val releaseDate: String,
    val apkName: String,
    val apkUrl: String,
    val releaseUrl: String,
    val sha256: String,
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

    suspend fun check(currentVersionCode: Int = BuildConfig.VERSION_CODE): UpdateCheckState =
        withContext(Dispatchers.IO) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(UPDATE_JSON_URL).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 8_000
                    readTimeout = 8_000
                    instanceFollowRedirects = true
                    useCaches = false
                    setRequestProperty("Accept", "application/json")
                    setRequestProperty("User-Agent", "HoneypotDetector/${BuildConfig.VERSION_NAME}")
                }
                val code = conn.responseCode
                if (code != HttpURLConnection.HTTP_OK) {
                    return@withContext UpdateCheckState.Error(code, "HTTP $code")
                }
                val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                val json = JSONObject(body)
                val info = parseUpdateJson(json)
                if (info.versionCode > currentVersionCode) {
                    UpdateCheckState.UpdateAvailable(info)
                } else {
                    UpdateCheckState.UpToDate(info)
                }
            } catch (t: Throwable) {
                UpdateCheckState.Error(-1, t.message ?: t.javaClass.simpleName)
            } finally {
                conn?.disconnect()
            }
        }

    private fun parseUpdateJson(j: JSONObject): UpdateInfo {
        val cl = j.optJSONObject("changelog")
        fun parseList(arr: JSONArray?): List<String> {
            if (arr == null) return emptyList()
            return buildList {
                for (i in 0 until arr.length()) {
                    val s = arr.optString(i).trim()
                    if (s.isNotEmpty()) add(s)
                }
            }
        }
        val tag = j.optString("tag").ifBlank { "v${j.optString("version")}" }
        return UpdateInfo(
            version = j.optString("version", "0.0.0"),
            versionCode = j.optInt("versionCode", 0),
            tag = tag,
            releaseDate = j.optString("releaseDate", ""),
            apkName = j.optString("apkName", ""),
            apkUrl = j.optString("apkUrl", RELEASES_URL),
            releaseUrl = j.optString("releaseUrl", RELEASES_URL),
            sha256 = j.optString("sha256", ""),
            changelogZh = parseList(cl?.optJSONArray("zh")),
            changelogEn = parseList(cl?.optJSONArray("en")),
        )
    }
}
