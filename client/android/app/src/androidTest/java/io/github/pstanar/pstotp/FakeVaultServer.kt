package io.github.pstanar.pstotp

import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.json.JSONArray
import org.json.JSONObject

/**
 * Keeps a vault and an icon library for each of two accounts, and checks versions as the real server does. An account's
 * access token is its name.
 */
internal class FakeVaultServer : Dispatcher() {

    class Stored(val payload: String, val version: Int, val deleted: Boolean = false)

    class Account(val name: String) {
        val key: ByteArray = KeyDerivation.generateVaultKey()
        val vault = ConcurrentHashMap<String, Stored>()
        @Volatile var icons = Stored("", 0)
    }

    val first = Account("first")
    val second = Account("second")
    val pushedIds = CopyOnWriteArrayList<String>()

    /** The status that writing an entry is answered with, by entry ID. */
    val refused = ConcurrentHashMap<String, Int>()

    /** Runs before a request is answered, on the server's thread. */
    @Volatile var beforeAnswer: (RecordedRequest) -> Unit = {}

    /** Answers what isn't about the vault. */
    @Volatile var other: (RecordedRequest) -> MockResponse = { ok(JSONObject()) }

    override fun dispatch(request: RecordedRequest): MockResponse {
        beforeAnswer(request)
        if (!request.target.startsWith("/api/vault")) return other(request)
        val account = listOf(first, second).find { request.headers["Authorization"] == "Bearer ${it.name}" } ?: return status(401)
        val id = request.target.substringAfterLast('/')
        return when {
            id == "icon-library" -> iconLibrary(account, request)
            id == "reorder" -> ok(JSONObject())
            request.method == "GET" -> vault(account)
            request.method == "PUT" -> put(account, id, JSONObject(request.body!!.utf8()))
            else -> delete(account, id)
        }
    }

    private fun vault(account: Account): MockResponse {
        val entries = account.vault.map { (id, entry) ->
            JSONObject().put("id", id).put("entryPayload", entry.payload).put("entryVersion", entry.version)
                .put("sortOrder", 0).put("updatedAt", TIME).put("deletedAt", if (entry.deleted) TIME else JSONObject.NULL)
        }
        return ok(JSONObject().put("serverTime", TIME).put("entries", JSONArray(entries)))
    }

    private fun put(account: Account, id: String, body: JSONObject): MockResponse {
        pushedIds += id
        refused[id]?.let { return status(it) }
        val stored = account.vault[id]
        if (stored != null && (stored.deleted || stored.version != body.getInt("entryVersion"))) return conflict(stored.version)
        val version = (stored?.version ?: 0) + 1
        account.vault[id] = Stored(body.getString("entryPayload"), version)
        return ok(JSONObject().put("id", id).put("entryVersion", version).put("updatedAt", TIME))
    }

    private fun delete(account: Account, id: String): MockResponse {
        refused[id]?.let { return status(it) }
        val stored = account.vault[id] ?: return status(404)
        account.vault[id] = Stored(stored.payload, stored.version + 1, deleted = true)
        return ok(JSONObject())
    }

    private fun iconLibrary(account: Account, request: RecordedRequest): MockResponse {
        if (request.method == "PUT") {
            val body = JSONObject(request.body!!.utf8())
            if (body.getInt("expectedVersion") != account.icons.version) return conflict(account.icons.version)
            account.icons = Stored(body.getString("encryptedPayload"), account.icons.version + 1)
        }
        return ok(JSONObject().put("encryptedPayload", account.icons.payload).put("version", account.icons.version).put("updatedAt", TIME))
    }

    private fun conflict(version: Int): MockResponse =
        MockResponse.Builder().code(409).addHeader("Content-Type", "application/json")
            .body(JSONObject().put("error", "Version conflict").put("currentVersion", version).toString()).build()

    private fun status(code: Int): MockResponse = MockResponse.Builder().code(code).build()

    companion object {
        const val TIME = "2026-01-01T00:00:00Z"
    }
}
