package org.sloptrap

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.HexFormat
import java.util.Properties

/**
 * Cryptographically verified SlopTrap matched-list policy and persistent local exceptions
 * for Kotlin/JVM 17+ and Android applications.
 */
class SlopTrapPolicy(private val preferencesFile: Path) {
    data class Entry(val count: Int, val classification: String, val tag: String)
    data class Decision(val action: String, val classification: String, val tag: String, val source: String)

    private val entries = mutableMapOf<String, Entry>()
    private val exceptions = Properties()

    init {
        if (Files.exists(preferencesFile)) {
            Files.newBufferedReader(preferencesFile, StandardCharsets.UTF_8).use(exceptions::load)
        }
    }

    companion object {
        const val ATTRIBUTION_TEXT = "Powered by SlopTrap"
        const val ATTRIBUTION_URL = "https://sloptrap.github.io/"
        const val OFFICIAL_LIST_PUBLIC_KEY = "303607bb2fc5bdebbb50021d3480d59da127d5c40122785ff4b6e228be54b3e1"

        private val ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100")
        private val SITES = setOf("youtube", "tiktok", "pinterest")
        private val TAG_CLASSIFICATIONS = mapOf(
            "creative-content" to "creative_ai",
            "creative-animation" to "creative_ai",
            "ai-assisted-creator" to "creative_ai",
            "slop-documentary" to "slop",
            "slop-info-channel" to "slop",
            "slop-news-chyron" to "slop",
            "slop-hijacked-necro" to "slop",
            "slop-clone-farm" to "slop",
            "slop-clip-mill" to "slop",
            "slop-image-mill" to "slop",
            "slop-funnel-spam" to "slop",
            "slop-deceptive-fake" to "slop",
            "slop-general" to "slop",
            "human-creator" to "clean",
        )

        fun normalizeAccount(raw: String?): String {
            val value = raw?.trim().orEmpty()
            if (value.isEmpty() || value.length > 101 || '/' in value) return ""
            if (value.startsWith("UC") && value.length >= 20) return value
            val handle = (if (value.startsWith("@")) value else "@$value").lowercase()
            return if (handle.length <= 101) handle else ""
        }

        private fun parseEntries(body: String): Map<String, Entry> {
            require(body.toByteArray(StandardCharsets.UTF_8).size <= 8 * 1024 * 1024) { "list too large" }
            val parsed = linkedMapOf<String, Entry>()
            for (line in body.lineSequence()) {
                val value = line.trim()
                if (value.isEmpty() || value.startsWith('!') || value.startsWith('#')) continue
                val cols = value.split(Regex("\\s+"))
                val key = normalizeAccount(cols[0])
                if (key.isEmpty()) continue
                val count = if (cols.size > 1) cols[1].toIntOrNull() ?: continue else 1
                if (count < 1) continue
                val classification = if (cols.getOrNull(2) == "creative_ai") "creative_ai" else "slop"
                val fallback = if (classification == "creative_ai") "creative-content" else "slop-general"
                val candidateTag = cols.getOrNull(3).orEmpty()
                val tag = if (TAG_CLASSIFICATIONS[candidateTag] == classification) candidateTag else fallback
                val prev = parsed[key]
                if (prev == null || count > prev.count) parsed[key] = Entry(count, classification, tag)
                if (parsed.size >= 200_000) break
            }
            return parsed
        }
    }

    /** Verifies the Ed25519 `sloptrap-list-item-v2` signature and SHA-256 digest before loading entries. */
    fun loadVerifiedList(
        site: String,
        ruleId: String,
        generatedAt: String,
        signatureB64: String,
        body: String,
        publicKeyHex: String = OFFICIAL_LIST_PUBLIC_KEY,
    ): Int {
        if (site !in SITES || !ruleId.matches(Regex("[a-z0-9][a-z0-9_-]{1,63}")) || !publicKeyHex.matches(Regex("[0-9a-f]{64}"))) {
            throw SecurityException("invalid list metadata or public key")
        }
        val parsed = parseEntries(body)
        val bodyBytes = body.toByteArray(StandardCharsets.UTF_8)
        val ok = runCatching {
            val shaHex = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bodyBytes))
            val path = "lists/$site/$ruleId.txt"
            val msg = "sloptrap-list-item-v2\n$site\t$ruleId\t$path\t${parsed.size}\t$shaHex\t$generatedAt"
            val rawPub = HexFormat.of().parseHex(publicKeyHex)
            val spki = ED25519_SPKI_PREFIX + rawPub
            val pubKey = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
            val sig = Base64.getDecoder().decode(signatureB64)
            if (sig.size != 64) return@runCatching false
            Signature.getInstance("Ed25519").apply {
                initVerify(pubKey)
                update(msg.toByteArray(StandardCharsets.UTF_8))
            }.verify(sig)
        }.getOrDefault(false)
        if (!ok) throw SecurityException("Ed25519 list signature or SHA-256 digest verification failed")
        return mergeEntries(parsed)
    }

    /** Loads a pre-authenticated local list body (prefer [loadVerifiedList] for network updates). */
    fun loadList(body: String): Int = mergeEntries(parseEntries(body))

    private fun mergeEntries(parsed: Map<String, Entry>): Int {
        var added = 0
        for ((key, entry) in parsed) {
            val prev = entries[key]
            if (prev == null || entry.count > prev.count) {
                entries[key] = entry
                added++
            }
            if (entries.size >= 200_000) break
        }
        return added
    }

    fun decide(account: String): Decision {
        val key = normalizeAccount(account)
        when (exceptions.getProperty(key)) {
            "allow" -> return Decision("allow", "clean", "human-creator", "local_exception")
            "block" -> return Decision("block", "slop", "slop-general", "local_exception")
        }
        val hit = entries[key] ?: return Decision("allow", "clean", "human-creator", "none")
        return Decision(if (hit.classification == "creative_ai") "allow" else "block", hit.classification, hit.tag, "list")
    }

    fun setException(account: String, choice: String) {
        val key = normalizeAccount(account)
        require(key.isNotEmpty() && choice in setOf("allow", "block", "inherit")) { "invalid exception" }
        if (choice == "inherit") exceptions.remove(key) else exceptions.setProperty(key, choice)
        val directory = preferencesFile.toAbsolutePath().parent
        Files.createDirectories(directory)
        val temp = Files.createTempFile(directory, ".sloptrap-", ".tmp")
        try {
            Files.newBufferedWriter(temp, StandardCharsets.UTF_8).use { exceptions.store(it, "SlopTrap local exceptions") }
            try {
                Files.move(temp, preferencesFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
                Files.move(temp, preferencesFile, StandardCopyOption.REPLACE_EXISTING)
            }
        } finally {
            Files.deleteIfExists(temp)
        }
    }
}
