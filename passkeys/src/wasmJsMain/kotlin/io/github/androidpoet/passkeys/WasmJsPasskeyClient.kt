package io.github.androidpoet.passkeys

import io.github.androidpoet.passkeys.internal.PasskeyPayloadMapper
import io.github.androidpoet.passkeys.internal.passkeyResult
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import kotlinx.coroutines.await
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlin.coroutines.cancellation.CancellationException
import kotlin.js.Promise

/**
 * [PasskeyClient] for the browser (Kotlin/Wasm), backed by the WebAuthn
 * `navigator.credentials` API.
 *
 * Options and responses are marshalled as JSON across the JS boundary using the
 * browser's own `PublicKeyCredential.parseCreationOptionsFromJSON` /
 * `parseRequestOptionsFromJSON` and `PublicKeyCredential.toJSON()` (Baseline
 * March 2025), so the library never has to hand-convert base64url to
 * `ArrayBuffer` and back.
 *
 * Requires a secure context (HTTPS or `localhost`) and a browser that supports
 * the WebAuthn JSON serialization methods; older browsers fail with
 * [PasskeyException.Unsupported]. Cancelling the calling coroutine aborts the
 * in-flight browser ceremony.
 */
public class WasmJsPasskeyClient : PasskeyClient {
    override suspend fun create(options: PasskeyCreationOptions): PasskeyResult<PasskeyCreationResponse> =
        passkeyResult {
            val requestJson = PasskeyPayloadMapper.creationRequestJson(options.requestJson)
            PasskeyPayloadMapper.creationResponse(runCeremony(CREATE, requestJson))
        }

    override suspend fun authenticate(
        options: PasskeyAuthenticationOptions,
    ): PasskeyResult<PasskeyAuthenticationResponse> =
        passkeyResult {
            val requestJson = PasskeyPayloadMapper.authenticationRequestJson(options.requestJson)
            PasskeyPayloadMapper.authenticationResponse(runCeremony(GET, requestJson))
        }

    /**
     * Offers the user's passkeys in the browser's autofill suggestions instead
     * of a modal dialog (`mediation: "conditional"`). They appear on an
     * `<input autocomplete="username webauthn">` field.
     *
     * Suspends until the user picks a passkey there, so launch it when the
     * sign-in page loads and cancel the coroutine (which aborts the request)
     * before starting a modal [authenticate]. Browsers without conditional
     * mediation fail with [PasskeyException.Unsupported]; check
     * [PasskeyCapabilities.conditionalGet] first.
     */
    public suspend fun authenticateWithAutofill(
        options: PasskeyAuthenticationOptions,
    ): PasskeyResult<PasskeyAuthenticationResponse> =
        passkeyResult {
            val requestJson = PasskeyPayloadMapper.authenticationRequestJson(options.requestJson)
            PasskeyPayloadMapper.authenticationResponse(runCeremony(GET, requestJson, mediation = CONDITIONAL))
        }

    /**
     * Reads the browser's `PublicKeyCredential.getClientCapabilities()`, or
     * the older availability checks where that is missing. A browser without
     * the WebAuthn JSON methods this client needs reports
     * [PasskeyCapabilities.None].
     */
    override suspend fun capabilities(): PasskeyCapabilities {
        val raw = clientCapabilitiesJs().await<JsString>().toString()
        val reported = runCatching { json.parseToJsonElement(raw) as? JsonObject }.getOrNull() ?: return PasskeyCapabilities.None
        if (reported.flag(SUPPORTED) != true) return PasskeyCapabilities.None
        return PasskeyCapabilities(
            passkeyPlatformAuthenticator = reported.flag("passkeyPlatformAuthenticator") == true,
            userVerifyingPlatformAuthenticator = reported.flag("userVerifyingPlatformAuthenticator") == true,
            conditionalGet = reported.flag("conditionalGet") == true,
            // This client never sends mediation "conditional" on create.
            conditionalCreate = false,
            hybridTransport = reported.flag("hybridTransport") == true,
            securityKeys = true,
            extensions =
                EXTENSIONS.filterTo(mutableSetOf()) { reported.flag("extension:$it") == true },
        )
    }

    private fun JsonObject.flag(key: String): Boolean? = (this[key] as? JsonPrimitive)?.booleanOrNull

    // Drives the ceremony in JS and returns the WebAuthn response JSON, or
    // throws a typed PasskeyException. The JS side never rejects: it resolves
    // an {ok,...} wrapper so DOMException names survive the boundary
    // (Kotlin/Wasm can't read them off a thrown JS value directly).
    private suspend fun runCeremony(
        type: String,
        requestJson: String,
        mediation: String = OPTIONAL,
    ): String {
        val controller = newAbortController()
        val raw =
            try {
                runCeremonyJs(requestJson, type, mediation, controller).await<JsString>().toString()
            } catch (e: CancellationException) {
                abort(controller)
                throw e
            }
        val outcome = json.decodeFromString<CeremonyOutcome>(raw)
        if (outcome.ok && outcome.json != null) return outcome.json
        throw domException(type, outcome.name, outcome.message)
    }

    private companion object {
        const val CREATE = "create"
        const val GET = "get"
        const val OPTIONAL = "optional"
        const val CONDITIONAL = "conditional"
        const val SUPPORTED = "__supported"
        val EXTENSIONS =
            listOf(
                PasskeyCapabilities.EXTENSION_PRF,
                PasskeyCapabilities.EXTENSION_LARGE_BLOB,
                PasskeyCapabilities.EXTENSION_CRED_PROPS,
            )
        val json = Json { ignoreUnknownKeys = true }
    }
}

@Serializable
private data class CeremonyOutcome(
    val ok: Boolean,
    val json: String? = null,
    val name: String = "Error",
    val message: String = "",
)

// Maps WebAuthn DOMException names to the shared PasskeyException hierarchy,
// matching the distinctions the Android/iOS clients already surface.
private fun domException(type: String, name: String, message: String): PasskeyException {
    val cause = IllegalStateException("$name: $message")
    return when (name) {
        "NotAllowedError" -> PasskeyException.UserCanceled(cause)
        "AbortError" -> PasskeyException.Interrupted(cause)
        "NotSupportedError" -> PasskeyException.Unsupported(cause)
        // On create, InvalidStateError means an excludeCredentials entry matched.
        "InvalidStateError" -> if (type == "create") PasskeyException.CredentialExcluded(cause) else PasskeyException.DomError(message, cause)
        "SecurityError" -> PasskeyException.DomError(message, cause)
        else -> PasskeyException.Unexpected(cause)
    }
}

private fun newAbortController(): JsAny = js("new AbortController()")

@Suppress("UnusedPrivateMember")
private fun abort(controller: JsAny): Unit = js("controller.abort()")

// Runs the WebAuthn ceremony entirely in JS and resolves a JSON wrapper string.
// Uses the browser's JSON (de)serialization so base64url <-> ArrayBuffer
// conversion is handled natively; the AbortController signal lets Kotlin
// cancellation dismiss the browser's passkey UI.
@Suppress("UnusedPrivateMember")
private fun runCeremonyJs(requestJson: String, type: String, mediation: String, controller: JsAny): Promise<JsString> =
    js(
        """
        (async () => {
          try {
            if (typeof PublicKeyCredential === 'undefined' ||
                !PublicKeyCredential.parseCreationOptionsFromJSON) {
              return JSON.stringify({ ok: false, name: 'NotSupportedError', message: 'WebAuthn JSON API unavailable' });
            }
            let cred;
            if (type === 'create') {
              const options = PublicKeyCredential.parseCreationOptionsFromJSON(JSON.parse(requestJson));
              cred = await navigator.credentials.create({ publicKey: options, signal: controller.signal });
            } else {
              if (mediation === 'conditional' &&
                  !(PublicKeyCredential.isConditionalMediationAvailable &&
                    await PublicKeyCredential.isConditionalMediationAvailable())) {
                return JSON.stringify({ ok: false, name: 'NotSupportedError', message: 'conditional mediation is unavailable' });
              }
              const options = PublicKeyCredential.parseRequestOptionsFromJSON(JSON.parse(requestJson));
              cred = await navigator.credentials.get({ publicKey: options, mediation: mediation, signal: controller.signal });
            }
            return JSON.stringify({ ok: true, json: JSON.stringify(cred.toJSON()) });
          } catch (e) {
            return JSON.stringify({ ok: false, name: (e && e.name) || 'Error', message: (e && e.message) || String(e) });
          }
        })()
        """,
    )

// Resolves the browser's client capabilities as a JSON object of booleans,
// plus "__supported" when this client's WebAuthn JSON methods exist. Never
// rejects: a failure resolves "{}", reported as no capabilities.
private fun clientCapabilitiesJs(): Promise<JsString> =
    js(
        """
        (async () => {
          try {
            if (typeof PublicKeyCredential === 'undefined' ||
                !PublicKeyCredential.parseCreationOptionsFromJSON) {
              return '{}';
            }
            let caps = {};
            if (PublicKeyCredential.getClientCapabilities) {
              caps = await PublicKeyCredential.getClientCapabilities();
            } else {
              if (PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) {
                const uv = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
                caps = { userVerifyingPlatformAuthenticator: uv, passkeyPlatformAuthenticator: uv };
              }
              if (PublicKeyCredential.isConditionalMediationAvailable) {
                caps.conditionalGet = await PublicKeyCredential.isConditionalMediationAvailable();
              }
            }
            return JSON.stringify(Object.assign({}, caps, { __supported: true }));
          } catch (e) {
            return '{}';
          }
        })()
        """,
    )
