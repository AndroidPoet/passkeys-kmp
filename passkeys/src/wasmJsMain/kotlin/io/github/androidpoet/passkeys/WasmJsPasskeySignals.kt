package io.github.androidpoet.passkeys

import io.github.androidpoet.passkeys.internal.PasskeySignalPayloads
import kotlinx.coroutines.await
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlin.js.Promise

/**
 * [PasskeySignals] for the browser, backed by the WebAuthn Signal API
 * (`PublicKeyCredential.signalUnknownCredential` and friends).
 *
 * The page must be on the Relying Party's own origin: browsers only accept
 * signals for an `rpId` the page could use for a ceremony. Browsers without
 * the Signal API fail with [PasskeyException.Unsupported], which is safe to
 * ignore — signals are hints.
 */
public class WasmJsPasskeySignals : PasskeySignals {
    override suspend fun unknownCredential(
        rpId: String,
        credentialId: String,
    ): PasskeyResult<Unit> = signal("signalUnknownCredential", PasskeySignalPayloads.unknownCredential(rpId, credentialId))

    override suspend fun allAcceptedCredentials(
        rpId: String,
        userId: String,
        acceptedCredentialIds: List<String>,
    ): PasskeyResult<Unit> =
        signal(
            "signalAllAcceptedCredentials",
            PasskeySignalPayloads.allAcceptedCredentials(rpId, userId, acceptedCredentialIds),
        )

    override suspend fun currentUserDetails(
        rpId: String,
        userId: String,
        name: String,
        displayName: String,
    ): PasskeyResult<Unit> =
        signal(
            "signalCurrentUserDetails",
            PasskeySignalPayloads.currentUserDetails(rpId, userId, name, displayName),
        )

    private suspend fun signal(method: String, payload: String): PasskeyResult<Unit> {
        val raw = signalJs(method, payload).await<JsString>().toString()
        val outcome = json.decodeFromString<SignalOutcome>(raw)
        if (outcome.ok) return PasskeyResult.Success(Unit)
        val cause = IllegalStateException("${outcome.name}: ${outcome.message}")
        val error =
            when (outcome.name) {
                "NotSupportedError" -> PasskeyException.Unsupported(cause)
                "TypeError" -> PasskeyException.InvalidPayload(cause)
                "SecurityError" -> PasskeyException.DomError(outcome.message, cause)
                else -> PasskeyException.Unexpected(cause)
            }
        return PasskeyResult.Failure(error)
    }

    private companion object {
        val json = Json { ignoreUnknownKeys = true }
    }
}

@Serializable
private data class SignalOutcome(
    val ok: Boolean,
    val name: String = "Error",
    val message: String = "",
)

// Calls PublicKeyCredential[method](payload) and resolves an {ok,...} wrapper
// so DOMException names survive the JS boundary, as in the ceremonies.
@Suppress("UnusedPrivateMember")
private fun signalJs(method: String, payload: String): Promise<JsString> =
    js(
        """
        (async () => {
          try {
            if (typeof PublicKeyCredential === 'undefined' || !PublicKeyCredential[method]) {
              return JSON.stringify({ ok: false, name: 'NotSupportedError', message: method + ' is unavailable' });
            }
            await PublicKeyCredential[method](JSON.parse(payload));
            return JSON.stringify({ ok: true });
          } catch (e) {
            return JSON.stringify({ ok: false, name: (e && e.name) || 'Error', message: (e && e.message) || String(e) });
          }
        })()
        """,
    )
