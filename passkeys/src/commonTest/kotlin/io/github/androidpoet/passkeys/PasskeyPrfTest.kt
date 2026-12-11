package io.github.androidpoet.passkeys

import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PasskeyPrfTest {
    private val salt = "app-salt".encodeToByteArray()

    private fun JsonObject.path(vararg keys: String): JsonObject = keys.fold(this) { node, key -> node.getValue(key).jsonObject }

    private fun assertion(clientExtensionResults: String?): PasskeyAuthenticationResponse {
        val raw =
            buildString {
                append("""{"id":"Y3JlZA","rawId":"Y3JlZA","type":"public-key","response":{},""")
                append(""""clientExtensionResults":${clientExtensionResults ?: "{}"}}""")
            }
        return PasskeyAuthenticationResponse(
            id = "Y3JlZA",
            rawId = "Y3JlZA",
            type = "public-key",
            authenticatorAttachment = null,
            clientDataJson = "",
            authenticatorData = "",
            signature = "",
            userHandle = null,
            rawJson = raw,
            clientExtensionResultsJson = clientExtensionResults,
        )
    }

    @Test
    fun test_authenticationWithPrf_insideEnvelope_addsEvalAndKeepsOtherExtensions() {
        val options =
            PasskeyAuthenticationOptions(
                """{"publicKey":{"challenge":"YQ","rpId":"example.com","extensions":{"largeBlob":{"read":true}}}}""",
            )

        val updated = options.withPrf(salt, byteArrayOf(9))

        val extensions = Json.parseToJsonElement(updated.requestJson).jsonObject.path("publicKey", "extensions")
        assertEquals("YXBwLXNhbHQ", extensions.path("prf", "eval")["first"]?.jsonPrimitive?.content)
        assertEquals("CQ", extensions.path("prf", "eval")["second"]?.jsonPrimitive?.content)
        assertTrue("largeBlob" in extensions)
    }

    @Test
    fun test_creationWithPrf_withoutInputs_requestsSupportCheckOnly() {
        val options =
            PasskeyCreationOptions(
                """{"challenge":"YQ","rp":{"id":"example.com"},"user":{"id":"dQ","name":"u"}}""",
                isConditionalCreateRequest = true,
            )

        val updated = options.withPrf()

        val prf = Json.parseToJsonElement(updated.requestJson).jsonObject.path("extensions", "prf")
        assertEquals(JsonObject(emptyMap()), prf)
        assertTrue(updated.isConditionalCreateRequest)
    }

    @Test
    fun test_creationWithPrf_secondWithoutFirst_throws() {
        assertFailsWith<IllegalArgumentException> { PasskeyCreationOptions("{}").withPrf(second = salt) }
    }

    @Test
    fun test_withPrf_notJsonObject_throws() {
        assertFailsWith<IllegalArgumentException> { PasskeyAuthenticationOptions("[1]").withPrf(salt) }
        assertFailsWith<IllegalArgumentException> { PasskeyAuthenticationOptions("not json").withPrf(salt) }
    }

    @Test
    fun test_prfOutput_withResults_decodesBothValues() {
        val response = assertion("""{"prf":{"results":{"first":"AQID","second":"BAU"}}}""")

        val output = response.prfOutput

        assertContentEquals(byteArrayOf(1, 2, 3), output?.first)
        assertContentEquals(byteArrayOf(4, 5), output?.second)
    }

    @Test
    fun test_prfOutput_withoutPrf_isNull() {
        assertNull(assertion(null).prfOutput)
        assertNull(assertion("""{"prf":{"enabled":true}}""").prfOutput)
        assertNull(assertion("not json").prfOutput)
    }

    @Test
    fun test_prfEnabled_readsCreationResult() {
        val response =
            PasskeyCreationResponse(
                id = "a",
                rawId = "a",
                type = "public-key",
                authenticatorAttachment = null,
                attestationObject = "",
                clientDataJson = "",
                transports = emptyList(),
                rawJson = "{}",
                clientExtensionResultsJson = """{"prf":{"enabled":false}}""",
            )

        assertEquals(false, response.prfEnabled)
        assertNull(response.copy(clientExtensionResultsJson = null).prfEnabled)
    }

    @Test
    fun test_withoutPrfOutput_removesResultsButKeepsEnabledAndOtherFields() {
        val response = assertion("""{"prf":{"enabled":true,"results":{"first":"AQID"}},"credProps":{"rk":true}}""")

        val stripped = response.withoutPrfOutput()

        assertFalse("AQID" in stripped.rawJson)
        assertFalse("AQID" in stripped.clientExtensionResultsJson.orEmpty())
        val results = Json.parseToJsonElement(stripped.rawJson).jsonObject.path("clientExtensionResults")
        assertEquals("true", results.path("prf")["enabled"]?.jsonPrimitive?.content)
        assertTrue("credProps" in results)
        assertEquals(
            "Y3JlZA",
            Json
                .parseToJsonElement(stripped.rawJson)
                .jsonObject["id"]
                ?.jsonPrimitive
                ?.content,
        )
        assertNull(stripped.prfOutput)
    }

    @Test
    fun test_withoutPrfOutput_withoutResults_returnsSameJson() {
        val response = assertion("""{"credProps":{"rk":true}}""")

        assertEquals(response.rawJson, response.withoutPrfOutput().rawJson)
    }

    @Test
    fun test_prfOutput_toStringAndCopies_doNotExposeKeyMaterial() {
        val bytes = byteArrayOf(7, 7)
        val output = PasskeyPrfOutput(bytes)

        bytes[0] = 0
        output.first[1] = 0

        assertContentEquals(byteArrayOf(7, 7), output.first)
        assertEquals("PasskeyPrfOutput(first=2 bytes, second=none)", output.toString())
        assertEquals(PasskeyPrfOutput(byteArrayOf(7, 7)), output)
    }
}
