package io.github.androidpoet.passkeys.server

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.call
import io.ktor.server.request.contentLength
import io.ktor.server.request.receiveText
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.patch
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.security.SecureRandom
import java.util.Base64

/** The identity a client asked to register under; see [PasskeyEnrollmentPolicy]. */
public class PasskeyEnrollmentRequest(
    public val name: String,
    public val displayName: String?,
)

/**
 * Decides which account a `register/begin` call may enroll a passkey for.
 *
 * A WebAuthn registration proves possession of an authenticator, not ownership
 * of an account, so the server — never the request body — must choose the
 * [PasskeyUser]. Typical implementations:
 *
 * - **Add a passkey to the signed-in account:** read the session from [call]
 *   and return that account's stable handle + name, ignoring the request.
 * - **Passkey-first sign-up:** create the account for a new [request] name and
 *   return a freshly generated handle; refuse names that already exist (see
 *   [newAccountsOnlyEnrollment]).
 *
 * Return `null` to refuse; the route answers `403`.
 */
public fun interface PasskeyEnrollmentPolicy {
    public suspend fun resolve(call: ApplicationCall, request: PasskeyEnrollmentRequest): PasskeyUser?
}

/**
 * A [PasskeyEnrollmentPolicy] for passkey-first sign-up demos: enrolls unknown
 * names as new accounts with a random 32-byte handle, and refuses names already
 * present in [credentials] — adding a second passkey to an existing account
 * must go through your own authenticated flow.
 */
public fun newAccountsOnlyEnrollment(credentials: PasskeyCredentialStore): PasskeyEnrollmentPolicy {
    val random = SecureRandom()
    return PasskeyEnrollmentPolicy { _, request ->
        if (credentials.userHandleForUsername(request.name) != null) return@PasskeyEnrollmentPolicy null
        val handle = ByteArray(NEW_HANDLE_BYTES).also(random::nextBytes)
        PasskeyUser(
            handle = Base64.getUrlEncoder().withoutPadding().encodeToString(handle),
            name = request.name,
            displayName = request.displayName ?: request.name,
        )
    }
}

private const val NEW_HANDLE_BYTES = 32

/**
 * Mounts the four passkey ceremony endpoints under [basePath], delegating to
 * [relyingParty]:
 *
 * - `POST {basePath}/register/begin` — body `{"name","displayName"?}`; the
 *   account is resolved by [enrollment] (never from the body), returns
 *   `{"ceremonyId","publicKey":{...}}` or `403` when enrollment is refused.
 * - `POST {basePath}/register/finish` — body
 *   `{"ceremonyId","response":{...},"name"?}` (`name`: the user's label for
 *   the passkey, a string or `null`), returns the registered credential
 *   summary, including `name`, `aaguid` and `createdAt` as in
 *   [passkeyManagementRoutes].
 * - `POST {basePath}/login/begin` — body `{"username"?}`, returns
 *   `{"ceremonyId","publicKey":{...}}`.
 * - `POST {basePath}/login/finish` — body `{"ceremonyId","response":{...}}`,
 *   returns the authentication outcome.
 *
 * The `publicKey` envelopes are the `navigator.credentials` request JSON this
 * project's clients accept directly. Verification failures and malformed
 * requests respond `400` with a JSON `{"error": ...}` body; bodies over
 * [maxBodyBytes] respond `413`. This helper is intentionally thin: add your own
 * session handling, CSRF protection and rate limiting around it, and establish
 * the signed-in session yourself from a successful `login/finish`.
 */
public fun Route.passkeyRoutes(
    relyingParty: PasskeyRelyingParty,
    enrollment: PasskeyEnrollmentPolicy,
    basePath: String = "/passkeys",
    maxBodyBytes: Long = DEFAULT_MAX_BODY_BYTES,
) {
    val json = Json { ignoreUnknownKeys = true }

    route(basePath) {
        post("/register/begin") {
            call.handle(json, maxBodyBytes) { body ->
                val request = PasskeyEnrollmentRequest(name = body.string("name"), displayName = body.optString("displayName"))
                val user =
                    enrollment.resolve(call, request)
                        ?: throw RouteRejection(HttpStatusCode.Forbidden, "registration is not permitted for this account")
                relyingParty.beginRegistration(user).withCeremonyId(json)
            }
        }

        post("/register/finish") {
            call.handle(json, maxBodyBytes) { body ->
                val stored =
                    relyingParty.finishRegistration(
                        ceremonyId = body.string("ceremonyId"),
                        responseJson = body.getValue("response").toString(),
                        name = body.optNullableString("name"),
                    )
                buildJsonObject {
                    put("credentialId", stored.credentialId)
                    put("userHandle", stored.userHandle)
                    put("username", stored.username)
                    put("signatureCount", stored.signatureCount)
                    put("backupEligible", stored.backupEligible)
                    put("backedUp", stored.backedUp)
                    putDisplayFields(stored)
                }
            }
        }

        post("/login/begin") {
            call.handle(json, maxBodyBytes) { body ->
                relyingParty.beginAuthentication(body.optString("username")).withCeremonyId(json)
            }
        }

        post("/login/finish") {
            call.handle(json, maxBodyBytes) { body ->
                val outcome =
                    relyingParty.finishAuthentication(
                        ceremonyId = body.string("ceremonyId"),
                        responseJson = body.getValue("response").toString(),
                    )
                buildJsonObject {
                    put("username", outcome.username)
                    put("userHandle", outcome.userHandle)
                    put("credentialId", outcome.credentialId)
                    put("signatureCount", outcome.signatureCount)
                    put("userVerified", outcome.userVerified)
                    put("backupEligible", outcome.backupEligible)
                    put("backedUp", outcome.backedUp)
                }
            }
        }
    }
}

/**
 * Mounts the "your passkeys" management endpoints under [basePath] for the
 * signed-in account, delegating to [relyingParty]. Kept apart from
 * [passkeyRoutes] so you can mount it behind your own authentication:
 * [currentUserHandle] returns the signed-in account's base64url user handle,
 * or `null` when there is no session.
 *
 * - `GET {basePath}/credentials` — returns `{"passkeys": <array of items>}`,
 *   oldest first.
 * - `PATCH {basePath}/credentials/{credentialId}` — body
 *   `{"name": string|null}` (`name` is required; `null` or blank clears it),
 *   returns the updated item.
 * - `DELETE {basePath}/credentials/{credentialId}` — returns `204` with no
 *   body.
 *
 * An item is a JSON object with `credentialId`, `name`, `aaguid`, `createdAt`,
 * `lastUsedAt`, `backupEligible`, `backedUp` and `transports` (an array of
 * strings). Nullable fields are present as JSON `null`, and instants are
 * ISO-8601 strings. `aaguid` identifies the passkey provider's model; map it
 * to a display name (e.g. "iCloud Keychain") from a source you trust.
 *
 * Every route answers `401` `{"error":"not signed in"}` without a session, and
 * `404` when the credential is unknown or belongs to another account — the two
 * are deliberately indistinguishable. Invalid names and malformed bodies
 * answer `400`; bodies over [maxBodyBytes] answer `413`. Errors carry a JSON
 * `{"error": ...}` body. Add CSRF protection for cookie sessions, as for any
 * state-changing route.
 */
public fun Route.passkeyManagementRoutes(
    relyingParty: PasskeyRelyingParty,
    currentUserHandle: suspend (ApplicationCall) -> String?,
    basePath: String = "/passkeys",
    maxBodyBytes: Long = DEFAULT_MAX_BODY_BYTES,
) {
    val json = Json { ignoreUnknownKeys = true }

    route(basePath) {
        get("/credentials") {
            call.respondResult(json) {
                val userHandle = call.requireSignedIn(currentUserHandle)
                buildJsonObject {
                    putJsonArray("passkeys") { relyingParty.listPasskeys(userHandle).forEach { add(it.toManagementItem()) } }
                }
            }
        }

        patch("/credentials/{credentialId}") {
            call.respondResult(json) {
                val userHandle = call.requireSignedIn(currentUserHandle)
                val credentialId = call.credentialIdParameter()
                val name = call.receiveBody(json, maxBodyBytes).nullableString("name")
                requireFound(relyingParty.renamePasskey(userHandle, credentialId, name))
                // Read back through the owner's list so the item shows what the store now holds.
                requireFound(relyingParty.listPasskeys(userHandle).firstOrNull { it.credentialId == credentialId }).toManagementItem()
            }
        }

        delete("/credentials/{credentialId}") {
            call.respondResult(json) {
                val userHandle = call.requireSignedIn(currentUserHandle)
                requireFound(relyingParty.deletePasskey(userHandle, call.credentialIdParameter()))
                null
            }
        }
    }
}

private const val DEFAULT_MAX_BODY_BYTES = 64L * 1024

/** Thrown inside a route to answer [status] with a JSON `{"error": message}` body. */
private class RouteRejection(
    val status: HttpStatusCode,
    message: String,
) : RuntimeException(message)

/**
 * Runs [block] with the parsed request body and writes its result; see
 * [receiveBody] and [respondResult].
 */
private suspend fun ApplicationCall.handle(
    json: Json,
    maxBodyBytes: Long,
    block: suspend (RequestBody) -> JsonObject,
) = respondResult(json) { block(receiveBody(json, maxBodyBytes)) }

/**
 * Runs [block] and writes its JSON result, or an empty `204` when it returns
 * `null`. Maps a [RouteRejection] to its status (`401`/`403`/`404`/`413`), and
 * verification failures and malformed/missing input to a `400` JSON error.
 */
private suspend fun ApplicationCall.respondResult(
    json: Json,
    block: suspend () -> JsonObject?,
) {
    val result =
        try {
            block()
        } catch (e: RouteRejection) {
            return respondError(json, e.message, e.status)
        } catch (e: PasskeyVerificationException) {
            return respondError(json, e.message)
        } catch (e: IllegalArgumentException) {
            return respondError(json, e.message)
        } catch (e: SerializationException) {
            return respondError(json, "malformed request body: ${e.message}")
        }
    if (result == null) {
        respond(HttpStatusCode.NoContent)
    } else {
        respondText(json.encodeToString(JsonObject.serializer(), result), ContentType.Application.Json)
    }
}

/** Reads the JSON object request body, refusing one over [maxBodyBytes] with `413`. */
private suspend fun ApplicationCall.receiveBody(
    json: Json,
    maxBodyBytes: Long,
): RequestBody {
    val declared = request.contentLength()
    if (declared != null && declared > maxBodyBytes) throw RouteRejection(HttpStatusCode.PayloadTooLarge, BODY_TOO_LARGE)
    val text = receiveText()
    if (text.length > maxBodyBytes) throw RouteRejection(HttpStatusCode.PayloadTooLarge, BODY_TOO_LARGE)
    return RequestBody(json.parseToJsonElement(text).jsonObject)
}

private const val BODY_TOO_LARGE = "request body too large"

/** The signed-in account's user handle; refuses the request with `401` when there is none. */
private suspend fun ApplicationCall.requireSignedIn(currentUserHandle: suspend (ApplicationCall) -> String?): String =
    currentUserHandle(this) ?: throw RouteRejection(HttpStatusCode.Unauthorized, "not signed in")

/** Refuses the request with `404` unless [found]. */
private fun requireFound(found: Boolean) {
    if (!found) throw RouteRejection(HttpStatusCode.NotFound, PASSKEY_NOT_FOUND)
}

/** [passkey], refusing the request with `404` when it is `null`. */
private fun requireFound(passkey: StoredPasskey?): StoredPasskey =
    passkey ?: throw RouteRejection(HttpStatusCode.NotFound, PASSKEY_NOT_FOUND)

private const val PASSKEY_NOT_FOUND = "passkey not found"

// The route pattern guarantees the segment; an empty id simply matches no passkey.
private fun ApplicationCall.credentialIdParameter(): String = parameters["credentialId"].orEmpty()

/** A management-screen item; see [passkeyManagementRoutes]. */
private fun StoredPasskey.toManagementItem(): JsonObject =
    buildJsonObject {
        put("credentialId", credentialId)
        putDisplayFields(this@toManagementItem)
        put("lastUsedAt", lastUsedAt?.toString())
        put("backupEligible", backupEligible)
        put("backedUp", backedUp)
        putJsonArray("transports") { transports.sorted().forEach { add(it) } }
    }

/** The fields `register/finish` shares with a management item. */
private fun JsonObjectBuilder.putDisplayFields(passkey: StoredPasskey) {
    put("name", passkey.name)
    put("aaguid", passkey.aaguid)
    put("createdAt", passkey.createdAt?.toString())
}

private suspend fun ApplicationCall.respondError(
    json: Json,
    message: String?,
    status: HttpStatusCode = HttpStatusCode.BadRequest,
) {
    val body = buildJsonObject { put("error", message ?: "bad request") }
    respondText(json.encodeToString(JsonObject.serializer(), body), ContentType.Application.Json, status)
}

/** A thin view over a parsed JSON request object with typed field access. */
private class RequestBody(
    private val obj: JsonObject,
) {
    fun string(key: String): String =
        optString(key) ?: throw IllegalArgumentException("missing required field '$key'")

    /** The string at [key], `null` when absent; a present non-string value is an error, not "absent". */
    fun optString(key: String): String? {
        val element = obj[key] ?: return null
        val primitive = element as? JsonPrimitive
        require(primitive != null && primitive.isString) { "field '$key' must be a string" }
        return primitive.content
    }

    /** Like [optString], but an explicit JSON `null` also reads as `null`. */
    fun optNullableString(key: String): String? = if (obj[key] is JsonNull) null else optString(key)

    /** The string or JSON `null` at [key], which must be present: an absent field is not an explicit `null`. */
    fun nullableString(key: String): String? {
        getValue(key)
        return optNullableString(key)
    }

    fun getValue(key: String) = obj[key] ?: throw IllegalArgumentException("missing required field '$key'")
}

private fun PasskeyCeremonyRequest.withCeremonyId(json: Json): JsonObject {
    val options = json.parseToJsonElement(optionsJson).jsonObject
    return buildJsonObject {
        put("ceremonyId", ceremonyId)
        options["publicKey"]?.let { put("publicKey", it) }
    }
}
