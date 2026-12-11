package io.github.androidpoet.passkeys.ktor

import io.github.androidpoet.passkeys.PasskeyClient
import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import io.github.androidpoet.passkeys.withoutPrfOutput
import io.ktor.client.HttpClient
import io.ktor.client.plugins.ResponseException
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.content.TextContent
import io.ktor.http.encodeURLPathPart
import io.ktor.http.isSuccess
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/**
 * Runs passkey ceremonies against a server that mounts `passkeys-server`'s
 * routes (`passkeyRoutes` and, for [passkeys]/[rename]/[delete],
 * `passkeyManagementRoutes`) — or any server speaking the same JSON.
 *
 * ```kotlin
 * val server = PasskeyServer(httpClient, "https://example.com/passkeys")
 * when (val result = server.signIn(passkeyClient)) {
 *     is PasskeyServerResult.Success -> showHome(result.value.username)
 *     is PasskeyServerResult.CeremonyFailure -> if (result.error !is PasskeyException.UserCanceled) showError()
 *     is PasskeyServerResult.ServerFailure -> showError(result.message)
 * }
 * ```
 *
 * [httpClient] is yours: install the engine, cookies or auth headers your
 * server's session needs (the management routes require a signed-in user).
 * PRF outputs never leave the device: they are removed from a response before
 * it is sent.
 *
 * @param baseUrl where the routes are mounted, e.g. `https://example.com/passkeys`.
 */
public class PasskeyServer(
    private val httpClient: HttpClient,
    baseUrl: String,
) {
    private val baseUrl = baseUrl.trimEnd('/')

    /**
     * Registers a new passkey for [username]: begins on the server, runs the
     * ceremony on [client], and finishes on the server.
     *
     * Which account the passkey is added to is the server's decision (its
     * enrollment policy); [username] and [displayName] are what the user sees
     * in their passkey manager.
     *
     * @param passkeyName an optional label for this passkey, e.g. "Work laptop".
     */
    public suspend fun register(
        client: PasskeyClient,
        username: String,
        displayName: String? = null,
        passkeyName: String? = null,
    ): PasskeyServerResult<RegisteredPasskey> =
        beginRegistration(username, displayName).then { pending ->
            when (val ceremony = client.create(pending.options)) {
                is PasskeyResult.Success -> finishRegistration(pending, ceremony.value, passkeyName)
                is PasskeyResult.Failure -> PasskeyServerResult.CeremonyFailure(ceremony.error)
            }
        }

    /**
     * Signs in with a passkey: begins on the server, runs the ceremony on
     * [client], and finishes on the server.
     *
     * @param username limits the ceremony to that account's passkeys; `null`
     *   (the default) lets the user pick any passkey for this site.
     */
    public suspend fun signIn(
        client: PasskeyClient,
        username: String? = null,
    ): PasskeyServerResult<PasskeySignIn> =
        beginSignIn(username).then { pending ->
            when (val ceremony = client.authenticate(pending.options)) {
                is PasskeyResult.Success -> finishSignIn(pending, ceremony.value)
                is PasskeyResult.Failure -> PasskeyServerResult.CeremonyFailure(ceremony.error)
            }
        }

    /** The first half of [register], for running the ceremony yourself. */
    public suspend fun beginRegistration(
        username: String,
        displayName: String? = null,
    ): PasskeyServerResult<PendingPasskeyRegistration> =
        post(
            "/register/begin",
            buildJsonObject {
                put("name", username)
                displayName?.let { put("displayName", it) }
            },
        ) { body ->
            PendingPasskeyRegistration(body.string("ceremonyId"), PasskeyCreationOptions(body.publicKeyEnvelope()))
        }

    /**
     * The second half of [register]: sends [response] (without its PRF
     * outputs) for verification.
     *
     * @param passkeyName an optional label for this passkey.
     */
    public suspend fun finishRegistration(
        pending: PendingPasskeyRegistration,
        response: PasskeyCreationResponse,
        passkeyName: String? = null,
    ): PasskeyServerResult<RegisteredPasskey> =
        post(
            "/register/finish",
            buildJsonObject {
                put("ceremonyId", pending.ceremonyId)
                put("response", json.parseToJsonElement(response.withoutPrfOutput().rawJson))
                passkeyName?.let { put("name", it) }
            },
        ) { body ->
            RegisteredPasskey(
                credentialId = body.string("credentialId"),
                userHandle = body.string("userHandle"),
                username = body.string("username"),
                name = body.optString("name"),
                aaguid = body.optString("aaguid"),
                backupEligible = body.flag("backupEligible"),
                backedUp = body.flag("backedUp"),
                rawJson = body.toString(),
            )
        }

    /** The first half of [signIn], for running the ceremony yourself (e.g. with AutoFill). */
    public suspend fun beginSignIn(username: String? = null): PasskeyServerResult<PendingPasskeySignIn> =
        post("/login/begin", buildJsonObject { username?.let { put("username", it) } }) { body ->
            PendingPasskeySignIn(body.string("ceremonyId"), PasskeyAuthenticationOptions(body.publicKeyEnvelope()))
        }

    /** The second half of [signIn]: sends [response] (without its PRF outputs) for verification. */
    public suspend fun finishSignIn(
        pending: PendingPasskeySignIn,
        response: PasskeyAuthenticationResponse,
    ): PasskeyServerResult<PasskeySignIn> =
        post(
            "/login/finish",
            buildJsonObject {
                put("ceremonyId", pending.ceremonyId)
                put("response", json.parseToJsonElement(response.withoutPrfOutput().rawJson))
            },
        ) { body ->
            PasskeySignIn(
                username = body.string("username"),
                userHandle = body.string("userHandle"),
                credentialId = body.string("credentialId"),
                userVerified = body.flag("userVerified"),
                backupEligible = body.flag("backupEligible"),
                backedUp = body.flag("backedUp"),
                rawJson = body.toString(),
            )
        }

    /** The signed-in user's passkeys. */
    public suspend fun passkeys(): PasskeyServerResult<List<ServerPasskey>> =
        call(HttpMethod.Get, "/credentials", body = null) { body ->
            body.getValue("passkeys").jsonArray.map { it.jsonObject.toServerPasskey() }
        }

    /**
     * Renames one of the signed-in user's passkeys and returns it as stored;
     * `null` or a blank [name] clears the label.
     */
    public suspend fun rename(
        credentialId: String,
        name: String?,
    ): PasskeyServerResult<ServerPasskey> =
        call(HttpMethod.Patch, credentialPath(credentialId), buildJsonObject { put("name", name) }) { body ->
            body.toServerPasskey()
        }

    /** Deletes one of the signed-in user's passkeys from the server. */
    public suspend fun delete(credentialId: String): PasskeyServerResult<Unit> =
        call(HttpMethod.Delete, credentialPath(credentialId), body = null, expectBody = false) { }

    private fun credentialPath(credentialId: String) = "/credentials/" + credentialId.encodeURLPathPart()

    private suspend fun <T> post(
        path: String,
        body: JsonObject,
        parse: (JsonObject) -> T,
    ): PasskeyServerResult<T> = call(HttpMethod.Post, path, body, parse = parse)

    @Suppress("TooGenericExceptionCaught")
    private suspend fun <T> call(
        method: HttpMethod,
        path: String,
        body: JsonObject?,
        expectBody: Boolean = true,
        parse: (JsonObject) -> T,
    ): PasskeyServerResult<T> {
        val response =
            try {
                httpClient.request(baseUrl + path) {
                    this.method = method
                    body?.let { setJsonBody(it) }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: ResponseException) {
                // An HttpClient configured with expectSuccess throws instead of returning.
                return failure(e.response)
            } catch (e: Exception) {
                return PasskeyServerResult.ServerFailure(null, "could not reach the passkey server: ${e.message ?: e}", e)
            }
        if (!response.status.isSuccess()) return failure(response)
        return try {
            val parsed = if (expectBody) json.parseToJsonElement(response.bodyAsText()).jsonObject else EMPTY
            PasskeyServerResult.Success(parse(parsed))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            PasskeyServerResult.ServerFailure(null, "unexpected response from the passkey server: ${e.message ?: e}", e)
        }
    }

    private suspend fun failure(response: HttpResponse): PasskeyServerResult.ServerFailure {
        val text = runCatching { response.bodyAsText() }.getOrDefault("")
        val message =
            runCatching { json.parseToJsonElement(text).jsonObject.optString("error") }.getOrNull()
                ?: text.take(MAX_ERROR_TEXT).ifBlank { response.status.description }
        return PasskeyServerResult.ServerFailure(response.status.value, message)
    }

    private fun HttpRequestBuilder.setJsonBody(body: JsonObject) {
        setBody(TextContent(body.toString(), ContentType.Application.Json))
    }

    // The begin routes answer {"ceremonyId","publicKey":{...}}; the clients take the envelope.
    private fun JsonObject.publicKeyEnvelope(): String = buildJsonObject { put("publicKey", getValue("publicKey")) }.toString()

    private fun JsonObject.toServerPasskey() =
        ServerPasskey(
            credentialId = string("credentialId"),
            name = optString("name"),
            aaguid = optString("aaguid"),
            createdAt = optString("createdAt"),
            lastUsedAt = optString("lastUsedAt"),
            backupEligible = flag("backupEligible"),
            backedUp = flag("backedUp"),
            transports = (this["transports"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty(),
        )

    private fun JsonObject.string(key: String): String = getValue(key).jsonPrimitive.content

    private fun JsonObject.optString(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

    private fun JsonObject.flag(key: String): Boolean = (this[key] as? JsonPrimitive)?.booleanOrNull ?: false

    private inline fun <T, R> PasskeyServerResult<T>.then(next: (T) -> PasskeyServerResult<R>): PasskeyServerResult<R> =
        when (this) {
            is PasskeyServerResult.Success -> next(value)
            is PasskeyServerResult.CeremonyFailure -> this
            is PasskeyServerResult.ServerFailure -> this
        }

    private companion object {
        val json = Json { ignoreUnknownKeys = true }
        val EMPTY = JsonObject(emptyMap<String, JsonElement>())
        const val MAX_ERROR_TEXT = 200
    }
}
