package io.github.androidpoet.passkeys

import io.github.androidpoet.passkeys.internal.ApplePasskeyNativeBridge
import io.github.androidpoet.passkeys.internal.PasskeyPayloadMapper
import io.github.androidpoet.passkeys.internal.WindowsPasskeyNativeBridge
import io.github.androidpoet.passkeys.internal.passkeyResult
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

private const val COSE_ES256 = -7L

/**
 * [PasskeyClient] for JVM desktop (Compose Desktop).
 *
 * - **macOS** drives the real platform authenticator (Touch ID / saved
 *   passkeys) through a bundled native backend — `libPasskeysNative.dylib`, a
 *   Swift + JNI shim over `AuthenticationServices` (see `jvmMain/native/macos`).
 *   The `prf` extension works on macOS 15+; `largeBlob` is not supported.
 * - **Windows** (x64) drives Windows Hello and security keys through a bundled
 *   `PasskeysWindows.dll`: the Kotlin/Native [WindowsPasskeyClient] built as a
 *   JNI library, so it behaves exactly like a native Windows app.
 *
 * Pass a Compose `windowHandle` (`ComposeWindow.windowHandle`: the `NSWindow`
 * on macOS, the `HWND` on Windows) via [windowHandle] so the system sheet
 * anchors to your window; otherwise the native side falls back to the key /
 * foreground window. Cancelling the calling coroutine does not close a sheet
 * that is already showing; the call returns when the user dismisses it.
 *
 * On **Linux**, or when the native backend could not load, both ceremonies
 * return [PasskeyException.Unsupported] — use [PasskeyBrowserHandoff] to
 * complete the ceremony in the system browser there.
 *
 * > macOS note: a passkey ceremony requires the host process to be a signed
 * > `.app` bundle carrying the `associated-domains` (`webcredentials:<rpId>`)
 * > entitlement. A bare `java` process from the terminal will be rejected by the
 * > system; package + sign the Compose Desktop app to test.
 */
public class JvmPasskeyClient(
    private val windowHandle: () -> Long = { 0L },
) : PasskeyClient {
    override suspend fun create(options: PasskeyCreationOptions): PasskeyResult<PasskeyCreationResponse> =
        when {
            ApplePasskeyNativeBridge.available -> passkeyResult { PasskeyPayloadMapper.creationResponse(createOnMac(options)) }
            WindowsPasskeyNativeBridge.available ->
                passkeyResult {
                    val raw = withContext(Dispatchers.IO) { WindowsPasskeyNativeBridge.create(options.requestJson, windowHandle()) }
                    nativeError(raw)?.let { throw it }
                    PasskeyPayloadMapper.creationResponse(raw)
                }
            else -> unsupported()
        }

    override suspend fun authenticate(
        options: PasskeyAuthenticationOptions,
    ): PasskeyResult<PasskeyAuthenticationResponse> =
        when {
            ApplePasskeyNativeBridge.available ->
                passkeyResult {
                    val nativeOptions = PasskeyPayloadMapper.nativeAuthenticationOptions(options.requestJson)
                    requireSupported(nativeOptions.extensions?.largeBlob.let { it == null || (!it.read && it.write == null) }) {
                        "largeBlob is not supported by the macOS desktop client"
                    }
                    val requestJson = PasskeyPayloadMapper.authenticationRequestJson(options.requestJson)
                    val raw = withContext(Dispatchers.IO) { ApplePasskeyNativeBridge.authenticate(requestJson, windowHandle()) }
                    nativeError(raw)?.let { throw it }
                    PasskeyPayloadMapper.authenticationResponse(raw)
                }
            WindowsPasskeyNativeBridge.available ->
                passkeyResult {
                    val raw = withContext(Dispatchers.IO) { WindowsPasskeyNativeBridge.authenticate(options.requestJson, windowHandle()) }
                    nativeError(raw)?.let { throw it }
                    PasskeyPayloadMapper.authenticationResponse(raw)
                }
            else -> unsupported()
        }

    override suspend fun capabilities(): PasskeyCapabilities =
        when {
            ApplePasskeyNativeBridge.available -> macCapabilities()
            WindowsPasskeyNativeBridge.available -> windowsCapabilities()
            else -> PasskeyCapabilities.None
        }

    private suspend fun createOnMac(options: PasskeyCreationOptions): String {
        // Same normalization as every other platform: unwrap `{"publicKey":…}`
        // and canonicalize base64url before the Swift side parses it.
        val nativeOptions = PasskeyPayloadMapper.nativeCreationOptions(options.requestJson)
        requireSupported(nativeOptions.authenticatorSelection?.authenticatorAttachment != "cross-platform") {
            "only platform passkeys are supported on macOS; cross-platform (security key) requests are not"
        }
        requireSupported(nativeOptions.algorithms.isEmpty() || COSE_ES256 in nativeOptions.algorithms) {
            "macOS passkeys are ES256 only, but pubKeyCredParams does not allow alg -7"
        }
        requireSupported(nativeOptions.extensions?.largeBlob == null) {
            "largeBlob is not supported by the macOS desktop client"
        }
        val requestJson = PasskeyPayloadMapper.creationRequestJson(options.requestJson)
        val raw = withContext(Dispatchers.IO) { ApplePasskeyNativeBridge.create(requestJson, windowHandle()) }
        nativeError(raw)?.let { throw it }
        return raw
    }

    // The Swift backend mirrors the Kotlin/Native Apple client minus AutoFill,
    // conditional create and largeBlob; prf needs macOS 15.
    private suspend fun macCapabilities(): PasskeyCapabilities {
        val major =
            System
                .getProperty("os.version")
                .orEmpty()
                .substringBefore('.')
                .toIntOrNull() ?: 0
        val passkeys = major >= MACOS_PASSKEYS
        val userVerifying = withContext(Dispatchers.IO) { ApplePasskeyNativeBridge.userVerifyingAvailable() }
        return PasskeyCapabilities(
            passkeyPlatformAuthenticator = passkeys && userVerifying,
            userVerifyingPlatformAuthenticator = userVerifying,
            conditionalGet = false,
            conditionalCreate = false,
            hybridTransport = passkeys,
            securityKeys = false,
            extensions = if (major >= MACOS_PRF) setOf(PasskeyCapabilities.EXTENSION_PRF) else emptySet(),
        )
    }

    private suspend fun windowsCapabilities(): PasskeyCapabilities {
        val raw = withContext(Dispatchers.IO) { WindowsPasskeyNativeBridge.capabilities() }
        val fields = runCatching { json.parseToJsonElement(raw).jsonObject }.getOrNull() ?: return PasskeyCapabilities.None

        fun flag(name: String) = (fields[name] as? JsonPrimitive)?.booleanOrNull == true
        return PasskeyCapabilities(
            passkeyPlatformAuthenticator = flag("passkeyPlatformAuthenticator"),
            userVerifyingPlatformAuthenticator = flag("userVerifyingPlatformAuthenticator"),
            conditionalGet = flag("conditionalGet"),
            conditionalCreate = flag("conditionalCreate"),
            hybridTransport = flag("hybridTransport"),
            securityKeys = flag("securityKeys"),
            extensions =
                (fields["extensions"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                    ?.toSet()
                    .orEmpty(),
        )
    }

    /**
     * Detects a native backend's `{"__error__":{"code","message"}}` sentinel
     * and maps it. The Windows backend reports `passkey:<PasskeyException.code>`;
     * the macOS one its own codes (`parse`, `credential`, `unsupported`,
     * `serialize`, `unknown`) or `<NSError domain>:<code>`.
     */
    private fun nativeError(raw: String): PasskeyException? {
        val error =
            runCatching { json.parseToJsonElement(raw).jsonObject["__error__"]?.jsonObject }.getOrNull()
                ?: return null
        val code = error["code"]?.jsonPrimitive?.content.orEmpty()
        val message = error["message"]?.jsonPrimitive?.content ?: "passkey ceremony failed"
        val cause = IllegalStateException(if (code.isBlank()) message else "$message ($code)")
        return when {
            code.startsWith(PASSKEY_CODE_PREFIX) -> passkeyException(code.removePrefix(PASSKEY_CODE_PREFIX).toIntOrNull(), message, cause)
            code == "parse" -> PasskeyException.InvalidPayload(cause)
            code == "unsupported" -> PasskeyException.Unsupported(cause)
            code.startsWith(AUTHORIZATION_ERROR_DOMAIN) ->
                when (code.substringAfter(':').toIntOrNull()) {
                    AS_ERROR_CANCELED -> PasskeyException.UserCanceled(cause)
                    AS_ERROR_INVALID_RESPONSE -> PasskeyException.DomError(DOM_MESSAGE, cause)
                    AS_ERROR_MATCHED_EXCLUDED_CREDENTIAL -> PasskeyException.CredentialExcluded(cause)
                    else -> PasskeyException.Unexpected(cause)
                }
            else -> PasskeyException.Unexpected(cause)
        }
    }

    // Rebuilds the PasskeyException the Windows backend reported, by its stable
    // code (documented on each PasskeyException subtype).
    @Suppress("MagicNumber")
    private fun passkeyException(code: Int?, message: String, cause: Throwable): PasskeyException =
        when (code) {
            1001 -> PasskeyException.DomError(message, cause)
            1002 -> PasskeyException.UserCanceled(cause)
            1003 -> PasskeyException.Interrupted(cause)
            1004 -> PasskeyException.Unsupported(cause)
            1005 -> PasskeyException.NoCredential(cause)
            1006 -> PasskeyException.InvalidPayload(cause)
            1008 -> PasskeyException.CredentialExcluded(cause)
            else -> PasskeyException.Unexpected(cause)
        }

    private fun <T> unsupported(): PasskeyResult<T> =
        PasskeyResult.Failure(
            PasskeyException.Unsupported(
                IllegalStateException(
                    "No in-process passkey authenticator on this desktop OS. " +
                        "Use browser handoff (PasskeyBrowserHandoff) to complete the ceremony in the system browser.",
                ),
            ),
        )

    private inline fun requireSupported(condition: Boolean, message: () -> String) {
        if (!condition) throw PasskeyException.Unsupported(IllegalStateException(message()))
    }

    private companion object {
        private val json = Json { ignoreUnknownKeys = true }
        private const val PASSKEY_CODE_PREFIX = "passkey:"
        private const val MACOS_PASSKEYS = 13
        private const val MACOS_PRF = 15
        private const val AUTHORIZATION_ERROR_DOMAIN = "com.apple.AuthenticationServices.AuthorizationError:"
        private const val AS_ERROR_CANCELED = 1001
        private const val AS_ERROR_INVALID_RESPONSE = 1002
        private const val AS_ERROR_MATCHED_EXCLUDED_CREDENTIAL = 1006
        private const val DOM_MESSAGE =
            "DOM error from WebAuthn. Check your apple-app-site-association file and the app's associated-domains entitlement."
    }
}
