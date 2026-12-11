package io.github.androidpoet.passkeys.testing

import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Builds ceremony responses shaped like real ones for a given request — what
 * [FakePasskeyClient] returns by default, also usable to script your own.
 *
 * The JSON has every member a WebAuthn response has, and `clientDataJSON`
 * carries the request's challenge and type, but the authenticator data and
 * signature are placeholders: no server can verify them.
 */
public object FakePasskeyResponses {
    /** The credential id every fake response uses, base64url. */
    public const val CREDENTIAL_ID: String = "ZmFrZS1wYXNza2V5"

    private val json = Json { ignoreUnknownKeys = true }

    /** A registration response for the creation options in [requestJson]. */
    public fun registration(requestJson: String): PasskeyCreationResponse {
        val options = publicKey(requestJson)
        val origin = "https://" + ((options["rp"] as? JsonObject)?.string("id") ?: "example.com")
        val clientData = clientDataJson("webauthn.create", options.string("challenge").orEmpty(), origin)
        val extensions = options["extensions"] as? JsonObject
        val results =
            buildJsonObject {
                if (extensions?.get("credProps") == JsonPrimitive(true)) putJsonObject("credProps") { put("rk", true) }
                (extensions?.get("prf") as? JsonObject)?.let { prf ->
                    putJsonObject("prf") {
                        put("enabled", true)
                        (prf["eval"] as? JsonObject)?.let { put("results", prfResults(it)) }
                    }
                }
            }
        val raw =
            buildJsonObject {
                put("id", CREDENTIAL_ID)
                put("rawId", CREDENTIAL_ID)
                put("type", "public-key")
                put("authenticatorAttachment", "platform")
                putJsonObject("response") {
                    put("clientDataJSON", clientData)
                    put("attestationObject", PLACEHOLDER)
                    putJsonArray("transports") { add(JsonPrimitive("internal")) }
                }
                put("clientExtensionResults", results)
            }
        return PasskeyCreationResponse(
            id = CREDENTIAL_ID,
            rawId = CREDENTIAL_ID,
            type = "public-key",
            authenticatorAttachment = "platform",
            attestationObject = PLACEHOLDER,
            clientDataJson = clientData,
            transports = listOf("internal"),
            rawJson = raw.toString(),
            clientExtensionResultsJson = results.toString(),
        )
    }

    /** An assertion response for the request options in [requestJson]. */
    public fun assertion(
        requestJson: String,
        userHandle: String = "ZmFrZS11c2Vy",
    ): PasskeyAuthenticationResponse {
        val options = publicKey(requestJson)
        val origin = "https://" + (options.string("rpId") ?: "example.com")
        val clientData = clientDataJson("webauthn.get", options.string("challenge").orEmpty(), origin)
        val prf = (options["extensions"] as? JsonObject)?.get("prf") as? JsonObject
        val results =
            buildJsonObject {
                (prf?.get("eval") as? JsonObject)?.let { putJsonObject("prf") { put("results", prfResults(it)) } }
            }
        val raw =
            buildJsonObject {
                put("id", CREDENTIAL_ID)
                put("rawId", CREDENTIAL_ID)
                put("type", "public-key")
                put("authenticatorAttachment", "platform")
                putJsonObject("response") {
                    put("clientDataJSON", clientData)
                    put("authenticatorData", PLACEHOLDER)
                    put("signature", PLACEHOLDER)
                    put("userHandle", userHandle)
                }
                put("clientExtensionResults", results)
            }
        return PasskeyAuthenticationResponse(
            id = CREDENTIAL_ID,
            rawId = CREDENTIAL_ID,
            type = "public-key",
            authenticatorAttachment = "platform",
            clientDataJson = clientData,
            authenticatorData = PLACEHOLDER,
            signature = PLACEHOLDER,
            userHandle = userHandle,
            rawJson = raw.toString(),
            clientExtensionResultsJson = results.toString(),
        )
    }

    /**
     * The fake PRF output for [input]: 32 bytes that depend only on it, so the
     * same input always gives the same "key" — as with a real passkey.
     */
    public fun prfOutput(input: ByteArray): ByteArray =
        ByteArray(PRF_OUTPUT_BYTES) { index ->
            val byte = if (input.isEmpty()) 0 else input[index % input.size].toInt()
            (byte xor (index * PRF_MIX)).toByte()
        }

    private fun prfResults(eval: JsonObject): JsonObject =
        buildJsonObject {
            eval.string("first")?.let { put("first", prfOutput(decode(it)).encode()) }
            eval.string("second")?.let { put("second", prfOutput(decode(it)).encode()) }
        }

    private fun publicKey(requestJson: String): JsonObject {
        val root = runCatching { json.parseToJsonElement(requestJson) as? JsonObject }.getOrNull() ?: JsonObject(emptyMap())
        return root["publicKey"] as? JsonObject ?: root
    }

    private fun clientDataJson(type: String, challenge: String, origin: String): String =
        buildJsonObject {
            put("type", type)
            put("challenge", challenge)
            put("origin", origin)
            put("crossOrigin", false)
        }.toString().encodeToByteArray().encode()

    private fun JsonObject.string(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

    @OptIn(ExperimentalEncodingApi::class)
    private fun ByteArray.encode(): String = Base64.UrlSafe.encode(this).trimEnd('=')

    @OptIn(ExperimentalEncodingApi::class)
    private fun decode(value: String): ByteArray =
        Base64.UrlSafe.decode(
            value
                .replace('+', '-')
                .replace('/', '_')
                .trimEnd('=')
                .let { it + "=".repeat((4 - it.length % 4) % 4) },
        )

    private const val PRF_OUTPUT_BYTES = 32
    private const val PRF_MIX = 0x5B
    private const val PLACEHOLDER = "ZmFrZQ"
}
