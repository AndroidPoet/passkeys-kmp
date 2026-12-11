package io.github.androidpoet.passkeys

import io.github.androidpoet.passkeys.internal.decodeBase64Url
import io.github.androidpoet.passkeys.internal.encodeBase64Url
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

// Typed helpers for the WebAuthn PRF extension: derive stable secrets from a
// passkey (for example an encryption key for end-to-end encrypted data)
// without hand-editing the request JSON or parsing clientExtensionResults.

/**
 * The output of the WebAuthn PRF extension: one or two 32-byte secrets the
 * authenticator derives from the passkey and the inputs you passed to
 * `withPrf`. The same passkey and inputs always give the same output, so it can
 * be used as (or to derive) an encryption key.
 *
 * Treat it as key material: keep it on the device, never log it, and send the
 * server `withoutPrfOutput()` responses. [toString] does not print the bytes.
 */
public class PasskeyPrfOutput(
    first: ByteArray,
    second: ByteArray? = null,
) {
    private val firstBytes = first.copyOf()
    private val secondBytes = second?.copyOf()

    /** The output for the first input. A copy: changing it changes nothing here. */
    public val first: ByteArray get() = firstBytes.copyOf()

    /** The output for the second input, when one was passed. A copy. */
    public val second: ByteArray? get() = secondBytes?.copyOf()

    override fun equals(other: Any?): Boolean =
        other is PasskeyPrfOutput &&
            firstBytes.contentEquals(other.firstBytes) &&
            (secondBytes?.contentEquals(other.secondBytes) ?: (other.secondBytes == null))

    override fun hashCode(): Int = 31 * firstBytes.contentHashCode() + (secondBytes?.contentHashCode() ?: 0)

    override fun toString(): String =
        "PasskeyPrfOutput(first=${firstBytes.size} bytes, second=${secondBytes?.let { "${it.size} bytes" } ?: "none"})"
}

/**
 * Asks for the PRF extension when registering a passkey.
 *
 * Without inputs this only checks support: read [prfEnabled] on the response.
 * With a [first] (and optional [second]) input, authenticators that can also
 * evaluate PRF at creation return [prfOutput] straight away; others return
 * nothing until the user signs in with the new passkey.
 *
 * @throws IllegalArgumentException if [PasskeyCreationOptions.requestJson] is
 *   not a JSON object, or [second] is given without [first].
 */
public fun PasskeyCreationOptions.withPrf(
    first: ByteArray? = null,
    second: ByteArray? = null,
): PasskeyCreationOptions {
    require(first != null || second == null) { "a second PRF input needs a first one" }
    val prf = buildJsonObject { if (first != null) put("eval", prfValues(first, second)) }
    return copy(requestJson = withExtension(requestJson, "prf", prf))
}

/**
 * Asks the authenticator to evaluate PRF over [first] (and optionally
 * [second]) during sign-in; read the result from [prfOutput].
 *
 * Inputs are arbitrary bytes, such as a fixed per-app salt. The client hashes
 * them with the WebAuthn PRF context before they reach the authenticator, so
 * they never collide with other uses of the same passkey.
 *
 * @throws IllegalArgumentException if [PasskeyAuthenticationOptions.requestJson]
 *   is not a JSON object.
 */
public fun PasskeyAuthenticationOptions.withPrf(
    first: ByteArray,
    second: ByteArray? = null,
): PasskeyAuthenticationOptions {
    val prf = buildJsonObject { put("eval", prfValues(first, second)) }
    return copy(requestJson = withExtension(requestJson, "prf", prf))
}

/**
 * Whether the new passkey supports PRF (`prf.enabled`), or `null` when PRF
 * was not requested or the client did not report it.
 */
public val PasskeyCreationResponse.prfEnabled: Boolean?
    get() = (prfResult(clientExtensionResultsJson)?.get("enabled") as? JsonPrimitive)?.booleanOrNull

/** The PRF output evaluated at creation, when the authenticator could. */
public val PasskeyCreationResponse.prfOutput: PasskeyPrfOutput?
    get() = prfOutput(clientExtensionResultsJson)

/** The PRF output of this sign-in, or `null` when PRF was not requested or not supported. */
public val PasskeyAuthenticationResponse.prfOutput: PasskeyPrfOutput?
    get() = prfOutput(clientExtensionResultsJson)

/**
 * This response without the PRF output (`prf.results`), for sending to a
 * server: the verifier does not need it and it is key material.
 */
public fun PasskeyCreationResponse.withoutPrfOutput(): PasskeyCreationResponse =
    copy(
        rawJson = withoutPrfResults(rawJson, nested = true),
        clientExtensionResultsJson = clientExtensionResultsJson?.let { withoutPrfResults(it, nested = false) },
    )

/**
 * This response without the PRF output (`prf.results`), for sending to a
 * server: the verifier does not need it and it is key material.
 */
public fun PasskeyAuthenticationResponse.withoutPrfOutput(): PasskeyAuthenticationResponse =
    copy(
        rawJson = withoutPrfResults(rawJson, nested = true),
        clientExtensionResultsJson = clientExtensionResultsJson?.let { withoutPrfResults(it, nested = false) },
    )

private val prfJson = Json { ignoreUnknownKeys = true }

private fun prfValues(first: ByteArray, second: ByteArray?): JsonObject =
    buildJsonObject {
        put("first", first.encodeBase64Url())
        if (second != null) put("second", second.encodeBase64Url())
    }

// Adds extensions.<name> to the options, inside the `publicKey` envelope when
// the server sent one, replacing any value already there.
private fun withExtension(requestJson: String, name: String, value: JsonObject): String {
    val root = parseObject(requestJson)
    val envelope = root["publicKey"] as? JsonObject
    val options = envelope ?: root
    val extensions = (options["extensions"] as? JsonObject).orEmpty() + (name to value)
    val updated = JsonObject(options + ("extensions" to JsonObject(extensions)))
    val result = if (envelope != null) JsonObject(root + ("publicKey" to updated)) else updated
    return prfJson.encodeToString(JsonObject.serializer(), result)
}

private fun parseObject(json: String): JsonObject =
    try {
        prfJson.parseToJsonElement(json).jsonObject
    } catch (e: IllegalArgumentException) {
        throw IllegalArgumentException("passkey options are not a JSON object", e)
    }

private fun prfResult(clientExtensionResultsJson: String?): JsonObject? {
    val results = clientExtensionResultsJson?.let { runCatching { prfJson.parseToJsonElement(it) }.getOrNull() }
    return ((results as? JsonObject)?.get("prf")) as? JsonObject
}

private fun prfOutput(clientExtensionResultsJson: String?): PasskeyPrfOutput? {
    val results = prfResult(clientExtensionResultsJson)?.get("results") as? JsonObject ?: return null
    val first = results["first"].bytesOrNull() ?: return null
    return PasskeyPrfOutput(first, results["second"].bytesOrNull())
}

private fun JsonElement?.bytesOrNull(): ByteArray? =
    (this as? JsonPrimitive)?.contentOrNull?.let { value -> runCatching { value.decodeBase64Url() }.getOrNull() }

// Removes prf.results from a response (`nested`: under clientExtensionResults)
// or from a bare clientExtensionResults object. Anything unparsable is
// returned unchanged: it cannot contain a readable PRF output either.
private fun withoutPrfResults(json: String, nested: Boolean): String {
    val root = runCatching { prfJson.parseToJsonElement(json) as? JsonObject }.getOrNull() ?: return json
    val results = (if (nested) root["clientExtensionResults"] as? JsonObject else root) ?: return json
    val prf = results["prf"] as? JsonObject ?: return json
    if ("results" !in prf) return json
    val strippedResults = JsonObject(results + ("prf" to JsonObject(prf - "results")))
    val stripped = if (nested) JsonObject(root + ("clientExtensionResults" to strippedResults)) else strippedResults
    return prfJson.encodeToString(JsonObject.serializer(), stripped)
}
