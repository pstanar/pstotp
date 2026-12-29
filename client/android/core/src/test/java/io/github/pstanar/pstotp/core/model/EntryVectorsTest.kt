package io.github.pstanar.pstotp.core.model

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

/** The rules for an account, however it arrives. The web client's `EntryVectors.test.ts` runs the same file. */
class EntryVectorsTest {

    private val cases: List<JSONObject> = javaClass.classLoader!!.getResourceAsStream("entry-vectors.json")!!
        .bufferedReader().use { JSONArray(it.readText()) }
        .let { array -> (0 until array.length()).map(array::getJSONObject) }

    private fun outcome(entry: JSONObject): String =
        try {
            val result = EntryValidation.validated(EntryValidation.fromJson(entry))
            "${result.secret} ${result.algorithm} ${result.digits} ${result.period}"
        } catch (e: IllegalArgumentException) {
            e.message!!
        }

    @Test
    fun `every vector has its outcome`() {
        for (case in cases) {
            val expected = case.optJSONObject("valid")?.let {
                "${it.getString("secret")} ${it.getString("algorithm")} ${it.getInt("digits")} ${it.getInt("period")}"
            } ?: case.getString("error")

            assertEquals(case.getString("name"), expected, outcome(case.getJSONObject("entry")))
        }
    }
}
