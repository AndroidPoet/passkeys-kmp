package io.github.androidpoet.passkeys.internal

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

private val extensionJson = Json { ignoreUnknownKeys = true }

/**
 * Adds [results] to the `clientExtensionResults` of a WebAuthn response JSON,
 * for native clients that compute extension outputs themselves. A key the
 * response already carries (the OS reported it) is kept as is.
 */
internal fun withClientExtensionResults(responseJson: String, results: JsonObject): String {
    if (results.isEmpty()) return responseJson
    val root = extensionJson.parseToJsonElement(responseJson) as? JsonObject ?: return responseJson
    val existing = root["clientExtensionResults"] as? JsonObject ?: JsonObject(emptyMap())
    val merged = JsonObject(results + existing)
    return extensionJson.encodeToString(JsonObject.serializer(), JsonObject(root + ("clientExtensionResults" to merged)))
}
