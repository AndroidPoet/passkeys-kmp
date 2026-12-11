package io.github.androidpoet.passkeys.internal

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals

class ClientExtensionResultsTest {
    @Test
    fun test_withClientExtensionResults_addsMissingKeys_keepsOsReportedOnes() {
        val response = """{"id":"a","clientExtensionResults":{"credProps":{"rk":false}}}"""
        val ours =
            buildJsonObject {
                put("credProps", buildJsonObject { put("rk", JsonPrimitive(true)) })
                put("prf", buildJsonObject { put("enabled", JsonPrimitive(true)) })
            }

        val merged = Json.parseToJsonElement(withClientExtensionResults(response, ours)).jsonObject

        val results = merged.getValue("clientExtensionResults").jsonObject
        assertEquals("false", results.getValue("credProps").jsonObject["rk"].toString())
        assertEquals("true", results.getValue("prf").jsonObject["enabled"].toString())
        assertEquals("\"a\"", merged["id"].toString())
    }

    @Test
    fun test_withClientExtensionResults_noResults_returnsInputUnchanged() {
        val response = """{"id":"a"}"""

        assertEquals(response, withClientExtensionResults(response, JsonObject(emptyMap())))
    }
}
