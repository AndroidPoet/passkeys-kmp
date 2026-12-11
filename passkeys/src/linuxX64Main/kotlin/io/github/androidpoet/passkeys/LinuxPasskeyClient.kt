@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.github.androidpoet.passkeys

import fido2.COSE_EDDSA
import fido2.COSE_ES256
import fido2.COSE_RS256
import fido2.FIDO_ERR_CREDENTIAL_EXCLUDED
import fido2.FIDO_ERR_NO_CREDENTIALS
import fido2.FIDO_ERR_PIN_AUTH_BLOCKED
import fido2.FIDO_ERR_PIN_BLOCKED
import fido2.FIDO_ERR_PIN_INVALID
import fido2.FIDO_ERR_PIN_REQUIRED
import fido2.FIDO_ERR_UV_BLOCKED
import fido2.FIDO_EXT_HMAC_SECRET
import fido2.FIDO_OK
import fido2.FIDO_OPT_FALSE
import fido2.FIDO_OPT_OMIT
import fido2.FIDO_OPT_TRUE
import fido2.fido_assert_allow_cred
import fido2.fido_assert_authdata_len
import fido2.fido_assert_authdata_ptr
import fido2.fido_assert_count
import fido2.fido_assert_free
import fido2.fido_assert_hmac_secret_len
import fido2.fido_assert_hmac_secret_ptr
import fido2.fido_assert_id_len
import fido2.fido_assert_id_ptr
import fido2.fido_assert_new
import fido2.fido_assert_set_clientdata
import fido2.fido_assert_set_extensions
import fido2.fido_assert_set_hmac_salt
import fido2.fido_assert_set_rp
import fido2.fido_assert_set_uv
import fido2.fido_assert_sig_len
import fido2.fido_assert_sig_ptr
import fido2.fido_assert_t
import fido2.fido_assert_user_id_len
import fido2.fido_assert_user_id_ptr
import fido2.fido_cbor_info_extensions_len
import fido2.fido_cbor_info_extensions_ptr
import fido2.fido_cbor_info_free
import fido2.fido_cbor_info_new
import fido2.fido_cbor_info_t
import fido2.fido_cred_authdata_raw_len
import fido2.fido_cred_authdata_raw_ptr
import fido2.fido_cred_exclude
import fido2.fido_cred_fmt
import fido2.fido_cred_free
import fido2.fido_cred_id_len
import fido2.fido_cred_id_ptr
import fido2.fido_cred_new
import fido2.fido_cred_set_clientdata
import fido2.fido_cred_set_extensions
import fido2.fido_cred_set_rk
import fido2.fido_cred_set_rp
import fido2.fido_cred_set_type
import fido2.fido_cred_set_user
import fido2.fido_cred_set_uv
import fido2.fido_cred_sig_len
import fido2.fido_cred_sig_ptr
import fido2.fido_cred_t
import fido2.fido_cred_x5c_len
import fido2.fido_cred_x5c_ptr
import fido2.fido_dev_close
import fido2.fido_dev_free
import fido2.fido_dev_get_assert
import fido2.fido_dev_get_cbor_info
import fido2.fido_dev_get_retry_count
import fido2.fido_dev_has_pin
import fido2.fido_dev_has_uv
import fido2.fido_dev_info_free
import fido2.fido_dev_info_manifest
import fido2.fido_dev_info_manufacturer_string
import fido2.fido_dev_info_new
import fido2.fido_dev_info_path
import fido2.fido_dev_info_product_string
import fido2.fido_dev_info_ptr
import fido2.fido_dev_info_t
import fido2.fido_dev_make_cred
import fido2.fido_dev_new
import fido2.fido_dev_open
import fido2.fido_dev_set_timeout
import fido2.fido_dev_t
import fido2.fido_init
import io.github.androidpoet.passkeys.internal.CborWriter
import io.github.androidpoet.passkeys.internal.NativeAuthenticationOptions
import io.github.androidpoet.passkeys.internal.NativeCreationOptions
import io.github.androidpoet.passkeys.internal.NativePrfValues
import io.github.androidpoet.passkeys.internal.PasskeyPayloadMapper
import io.github.androidpoet.passkeys.internal.decodeBase64Url
import io.github.androidpoet.passkeys.internal.encodeBase64Url
import io.github.androidpoet.passkeys.internal.normalizedBase64Url
import io.github.androidpoet.passkeys.internal.passkeyResult
import io.github.androidpoet.passkeys.internal.prfSalt
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocPointerTo
import kotlinx.cinterop.convert
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * A FIDO2 security key attached to this machine, offered to a
 * [SecurityKeySelector].
 *
 * @property path the libfido2 device path (e.g. `/dev/hidraw3`).
 * @property manufacturer the USB manufacturer string, when the key reports one.
 * @property product the USB product string (e.g. `YubiKey OTP+FIDO+CCID`).
 */
public data class SecurityKey(
    public val path: String,
    public val manufacturer: String?,
    public val product: String?,
)

/** Chooses which attached security key [LinuxPasskeyClient] uses. */
public fun interface SecurityKeySelector {
    /**
     * Picks one of [keys] (never empty), or returns `null` to cancel the
     * ceremony with [PasskeyException.UserCanceled].
     */
    public suspend fun select(keys: List<SecurityKey>): SecurityKey?
}

/** Asks the user for their security key's PIN, for [LinuxPasskeyClient]. */
public fun interface SecurityKeyPinPrompt {
    /**
     * @param attemptsRemaining PIN attempts left before the key locks, when the
     *   key reports it.
     * @param retry `true` when the previous PIN was wrong.
     * @return the PIN, or `null` to cancel the ceremony with
     *   [PasskeyException.UserCanceled].
     */
    public suspend fun requestPin(attemptsRemaining: Int?, retry: Boolean): String?
}

/**
 * [PasskeyClient] for Linux desktop, backed by **libfido2**.
 *
 * Linux has no OS platform authenticator (no Touch-ID / Windows-Hello
 * equivalent and no system passkey provider), so this client drives **roaming
 * authenticators only** — USB/NFC FIDO2 security keys. Requests that require a
 * platform/biometric authenticator fail with [PasskeyException.Unsupported]
 * before touching a device, and a missing key fails with
 * [PasskeyException.NoCredential]. See [capabilities].
 *
 * The server's `pubKeyCredParams` (first of ES256 / EdDSA / RS256 the server
 * accepts), resident-key and user-verification requirements,
 * `excludeCredentials` and `timeout` are forwarded to the key. The `prf`
 * extension maps to the key's `hmac-secret` and `credProps` is reported;
 * `largeBlob` is not supported (a required one fails with
 * [PasskeyException.Unsupported]). For discoverable logins the key's first
 * matching account is used. The blocking libfido2 calls run on
 * [Dispatchers.IO].
 *
 * A native client has no browser to establish the origin: `clientDataJSON.origin`
 * is `https://<rpId>` unless [origin] is given. Your server must list that
 * origin, and it is your app's job to only run options for your own RP.
 *
 * Requires the libfido2 shared library at runtime (`libfido2-dev` /
 * `libfido2`) and, on Linux, udev rules granting non-root access to the key.
 *
 * @param origin the `clientDataJSON` origin; `https://<rpId>` when `null`.
 * @param pinPrompt asks for the key's PIN when it has one and the request
 *   needs user verification or a discoverable credential. Without it, a key
 *   that insists on its PIN fails with [PasskeyException.DomError].
 * @param keySelector picks a key when several are attached; the first by
 *   default.
 */
public class LinuxPasskeyClient(
    private val origin: String? = null,
    private val pinPrompt: SecurityKeyPinPrompt? = null,
    private val keySelector: SecurityKeySelector = SecurityKeySelector { keys -> keys.first() },
) : PasskeyClient {
    override suspend fun create(options: PasskeyCreationOptions): PasskeyResult<PasskeyCreationResponse> =
        passkeyResult {
            val opts = PasskeyPayloadMapper.nativeCreationOptions(options.requestJson)
            if (opts.authenticatorSelection?.authenticatorAttachment == "platform") {
                throw PasskeyException.Unsupported(
                    IllegalStateException("Linux has no platform authenticator; this request requires one (authenticatorAttachment=platform)"),
                )
            }
            if (opts.extensions?.largeBlob?.support == "required") {
                throw PasskeyException.Unsupported(IllegalStateException("largeBlob is not supported by the Linux client"))
            }
            val algorithm = chooseAlgorithm(opts.algorithms)
            val clientData = clientDataJson("webauthn.create", opts.challenge, originFor(opts.rp.id))
            val raw =
                withPin(
                    needsPin = { info ->
                        info.needsPin(opts.authenticatorSelection?.userVerification, discoverable = opts.requiresDiscoverableCredential)
                    },
                ) { key, info, pin -> makeCredential(opts, algorithm, clientData, key, info, pin) }
            PasskeyPayloadMapper.creationResponse(raw)
        }

    override suspend fun authenticate(
        options: PasskeyAuthenticationOptions,
    ): PasskeyResult<PasskeyAuthenticationResponse> =
        passkeyResult {
            val opts = PasskeyPayloadMapper.nativeAuthenticationOptions(options.requestJson)
            val largeBlob = opts.extensions?.largeBlob
            if (largeBlob != null && (largeBlob.read || largeBlob.write != null)) {
                throw PasskeyException.Unsupported(IllegalStateException("largeBlob is not supported by the Linux client"))
            }
            val prfInput = prfInputFor(opts)
            val clientData = clientDataJson("webauthn.get", opts.challenge, originFor(opts.rpId))
            val raw =
                withPin(
                    needsPin = { info -> info.needsPin(opts.userVerification, discoverable = false) },
                ) { key, info, pin -> getAssertion(opts, clientData, key, info, pin, prfInput) }
            PasskeyPayloadMapper.authenticationResponse(raw)
        }

    /**
     * Security keys only: no platform authenticator, autofill or hybrid
     * transport on Linux. `prf` (through the key's `hmac-secret`) and
     * `credProps` are supported.
     */
    override suspend fun capabilities(): PasskeyCapabilities =
        PasskeyCapabilities(
            passkeyPlatformAuthenticator = false,
            userVerifyingPlatformAuthenticator = false,
            conditionalGet = false,
            conditionalCreate = false,
            hybridTransport = false,
            securityKeys = true,
            extensions = setOf(PasskeyCapabilities.EXTENSION_PRF, PasskeyCapabilities.EXTENSION_CRED_PROPS),
        )

    private fun originFor(rpId: String): String = origin ?: "https://$rpId"

    // The first algorithm the server lists that libfido2 can produce; ES256 when
    // the server lists none. Never substitutes an algorithm the server rejects.
    private fun chooseAlgorithm(algorithms: List<Long>): Int {
        if (algorithms.isEmpty()) return COSE_ES256
        return algorithms.firstOrNull { it in SUPPORTED_ALGORITHMS }?.toInt()
            ?: throw PasskeyException.Unsupported(
                IllegalStateException("pubKeyCredParams allows none of ES256 (-7), EdDSA (-8) or RS256 (-257)"),
            )
    }

    // libfido2 sends the hmac-secret salt before the key picks a credential,
    // so per-credential PRF inputs are usable only when they cannot differ
    // between the credentials the server allows.
    private fun prfInputFor(opts: NativeAuthenticationOptions): NativePrfValues? {
        val prf = opts.extensions?.prf ?: return null
        if (prf.evalByCredential.isEmpty()) return prf.eval
        val byCredential = prf.evalByCredential.mapKeys { (id, _) -> id.normalizedBase64Url() }
        val candidates = opts.allowCredentials.map { byCredential[it.id.normalizedBase64Url()] ?: prf.eval }.distinct()
        return candidates.singleOrNull()
            ?: throw PasskeyException.Unsupported(
                IllegalStateException("prf.evalByCredential with different inputs per allowed credential is not supported on Linux"),
            )
    }

    // Picks the key, asks for its PIN when the request will need it, and runs
    // [ceremony] — asking again while the key reports a missing or wrong PIN.
    private suspend fun withPin(
        needsPin: (KeyInfo) -> Boolean,
        ceremony: (SecurityKey, KeyInfo, String?) -> String,
    ): String {
        val key = selectKey()
        val info = withContext(Dispatchers.IO) { keyInfo(key.path) }
        var pin = if (pinPrompt != null && needsPin(info)) requestPin(key, retry = false) else null
        repeat(MAX_PIN_ROUNDS) {
            try {
                return withContext(Dispatchers.IO) { ceremony(key, info, pin) }
            } catch (e: PinNeeded) {
                pin = requestPin(key, retry = e.wrongPin)
            }
        }
        throw PasskeyException.DomError("the security key kept rejecting the PIN")
    }

    private suspend fun selectKey(): SecurityKey {
        val keys = withContext(Dispatchers.IO) { attachedKeys() }
        if (keys.isEmpty()) throw noDeviceError()
        if (keys.size == 1) return keys.single()
        val chosen = keySelector.select(keys) ?: throw PasskeyException.UserCanceled()
        require(chosen in keys) { "SecurityKeySelector returned a key that is not attached" }
        return chosen
    }

    private suspend fun requestPin(key: SecurityKey, retry: Boolean): String {
        val prompt =
            pinPrompt ?: throw PasskeyException.DomError(
                "The security key needs its PIN for this request; pass a SecurityKeyPinPrompt to LinuxPasskeyClient",
            )
        val attempts = withContext(Dispatchers.IO) { retryCount(key.path) }
        return prompt.requestPin(attempts, retry) ?: throw PasskeyException.UserCanceled()
    }

    @OptIn(ExperimentalForeignApi::class)
    @Suppress("ThrowsCount", "LongMethod", "LongParameterList") // each libfido2 FFI step guards with a typed PasskeyException
    private fun makeCredential(
        opts: NativeCreationOptions,
        algorithm: Int,
        clientData: String,
        key: SecurityKey,
        info: KeyInfo,
        pin: String?,
    ): String {
        val cred = fido_cred_new() ?: throw allocError("fido_cred_new")
        try {
            check(fido_cred_set_type(cred, algorithm), "set_type")
            val clientDataBytes = clientData.encodeToByteArray()
            clientDataBytes.usePinned { pinned ->
                check(fido_cred_set_clientdata(cred, pinned.addressOf(0).reinterpret(), clientDataBytes.size.convert()), "set_clientdata")
            }
            check(fido_cred_set_rp(cred, opts.rp.id, opts.rp.name), "set_rp")
            val userId = opts.user.id.decodeBase64Url()
            userId.usePinned { pinned ->
                val idPtr: CPointer<UByteVar>? = if (userId.isEmpty()) null else pinned.addressOf(0).reinterpret()
                check(
                    fido_cred_set_user(
                        cred,
                        idPtr,
                        userId.size.convert(),
                        opts.user.name,
                        opts.user.displayName,
                        null,
                    ),
                    "set_user",
                )
            }
            check(fido_cred_set_rk(cred, if (opts.requiresDiscoverableCredential) FIDO_OPT_TRUE else FIDO_OPT_OMIT), "set_rk")
            check(fido_cred_set_uv(cred, fidoOption(opts.authenticatorSelection?.userVerification)), "set_uv")
            val prfRequested = opts.extensions?.prf != null
            if (prfRequested && info.hmacSecret) check(fido_cred_set_extensions(cred, FIDO_EXT_HMAC_SECRET), "set_extensions")
            opts.excludeCredentials.forEach { descriptor ->
                val id = descriptor.id.decodeBase64Url()
                if (id.isNotEmpty()) {
                    id.usePinned { pinned ->
                        check(fido_cred_exclude(cred, pinned.addressOf(0).reinterpret(), id.size.convert()), "exclude")
                    }
                }
            }
            val rc =
                withDevice(key.path) { dev ->
                    applyTimeout(dev, opts.timeout)
                    fido_dev_make_cred(dev, cred, pin)
                }
            if (rc != FIDO_OK) throw fidoError(rc, "make_cred")

            val credId = fido_cred_id_ptr(cred).readBytesOrEmpty(fido_cred_id_len(cred))
            val authData = fido_cred_authdata_raw_ptr(cred).readBytesOrEmpty(fido_cred_authdata_raw_len(cred))
            val sig = fido_cred_sig_ptr(cred).readBytesOrEmpty(fido_cred_sig_len(cred))
            val x5c = fido_cred_x5c_ptr(cred).readBytesOrEmpty(fido_cred_x5c_len(cred))
            val fmt = fido_cred_fmt(cred)?.toKString() ?: "none"
            val extensionResults =
                buildJsonObject {
                    if (opts.extensions?.credProps == true) {
                        // A key that cannot store the credential fails the
                        // request instead of creating a non-discoverable one.
                        putJsonObject("credProps") { put("rk", opts.requiresDiscoverableCredential) }
                    }
                    if (opts.extensions?.largeBlob != null) putJsonObject("largeBlob") { put("supported", false) }
                    // PRF outputs at creation need hmac-secret-mc, which few
                    // keys have; a sign-in returns them.
                    if (prfRequested) putJsonObject("prf") { put("enabled", info.hmacSecret) }
                }
            return registrationJson(credId, attestationObject(fmt, algorithm, authData, sig, x5c), clientDataBytes, extensionResults)
        } finally {
            freeCred(cred)
        }
    }

    @OptIn(ExperimentalForeignApi::class)
    @Suppress("ThrowsCount", "LongParameterList") // each libfido2 FFI step guards with a typed PasskeyException
    private fun getAssertion(
        opts: NativeAuthenticationOptions,
        clientData: String,
        key: SecurityKey,
        info: KeyInfo,
        pin: String?,
        prfInput: NativePrfValues?,
    ): String {
        val assert = fido_assert_new() ?: throw allocError("fido_assert_new")
        try {
            val clientDataBytes = clientData.encodeToByteArray()
            clientDataBytes.usePinned { pinned ->
                check(fido_assert_set_clientdata(assert, pinned.addressOf(0).reinterpret(), clientDataBytes.size.convert()), "set_clientdata")
            }
            check(fido_assert_set_rp(assert, opts.rpId), "set_rp")
            check(fido_assert_set_uv(assert, fidoOption(opts.userVerification)), "set_uv")
            opts.allowCredentials.forEach { descriptor ->
                val id = descriptor.id.decodeBase64Url()
                if (id.isNotEmpty()) {
                    id.usePinned { pinned ->
                        check(fido_assert_allow_cred(assert, pinned.addressOf(0).reinterpret(), id.size.convert()), "allow_cred")
                    }
                }
            }
            val evaluatePrf = prfInput != null && info.hmacSecret
            if (evaluatePrf) {
                // libfido2 passes the salt to hmac-secret as is; the PRF
                // extension's own hashing happens here, as a browser does it.
                val salt = prfSalt(prfInput!!.first.decodeBase64Url()) + (prfInput.second?.let { prfSalt(it.decodeBase64Url()) } ?: ByteArray(0))
                check(fido_assert_set_extensions(assert, FIDO_EXT_HMAC_SECRET), "set_extensions")
                salt.usePinned { pinned ->
                    check(fido_assert_set_hmac_salt(assert, pinned.addressOf(0).reinterpret(), salt.size.convert()), "set_hmac_salt")
                }
            }
            val rc =
                withDevice(key.path) { dev ->
                    applyTimeout(dev, opts.timeout)
                    fido_dev_get_assert(dev, assert, pin)
                }
            if (rc != FIDO_OK) throw fidoError(rc, "get_assert")
            if (fido_assert_count(assert).toInt() == 0) throw noDeviceError()

            val idx: ULong = 0uL
            val authData =
                unwrapCborByteString(
                    fido_assert_authdata_ptr(assert, idx).readBytesOrEmpty(fido_assert_authdata_len(assert, idx)),
                )
            val sig = fido_assert_sig_ptr(assert, idx).readBytesOrEmpty(fido_assert_sig_len(assert, idx))
            val userId = fido_assert_user_id_ptr(assert, idx).readBytesOrEmpty(fido_assert_user_id_len(assert, idx))
            val credId = fido_assert_id_ptr(assert, idx).readBytesOrEmpty(fido_assert_id_len(assert, idx))
            val secret =
                if (evaluatePrf) fido_assert_hmac_secret_ptr(assert, idx).readBytesOrEmpty(fido_assert_hmac_secret_len(assert, idx)) else ByteArray(0)
            val extensionResults =
                buildJsonObject {
                    if (secret.size >= PRF_OUTPUT_BYTES) {
                        putJsonObject("prf") {
                            putJsonObject("results") {
                                put("first", secret.copyOfRange(0, PRF_OUTPUT_BYTES).encodeBase64Url())
                                if (secret.size >= 2 * PRF_OUTPUT_BYTES) {
                                    put("second", secret.copyOfRange(PRF_OUTPUT_BYTES, 2 * PRF_OUTPUT_BYTES).encodeBase64Url())
                                }
                            }
                        }
                    }
                }
            return assertionJson(credId, clientDataBytes, authData, sig, userId, extensionResults)
        } finally {
            freeAssert(assert)
        }
    }

    private fun applyTimeout(dev: CPointer<fido_dev_t>, timeout: Long?) {
        val millis = timeout?.takeIf { it > 0 }?.coerceAtMost(Int.MAX_VALUE.toLong())?.toInt() ?: return
        // Best effort: an authenticator that cannot honour it keeps its default.
        fido_dev_set_timeout(dev, millis)
    }

    private fun fidoOption(userVerification: String?): UInt =
        when (userVerification) {
            "required" -> FIDO_OPT_TRUE
            "discouraged" -> FIDO_OPT_FALSE
            else -> FIDO_OPT_OMIT
        }

    // --- WebAuthn JSON assembly (base64url, server-ready) ---

    private fun clientDataJson(type: String, challengeBase64Url: String, origin: String): String =
        buildJsonObject {
            put("type", type)
            put("challenge", challengeBase64Url)
            put("origin", origin)
            put("crossOrigin", false)
        }.toString()

    private fun registrationJson(
        credentialId: ByteArray,
        attestationObject: ByteArray,
        clientData: ByteArray,
        extensionResults: JsonObject,
    ): String =
        buildJsonObject {
            put("id", credentialId.encodeBase64Url())
            put("rawId", credentialId.encodeBase64Url())
            put("type", "public-key")
            put("authenticatorAttachment", "cross-platform")
            put("clientExtensionResults", extensionResults)
            putJsonObject("response") {
                put("clientDataJSON", clientData.encodeBase64Url())
                put("attestationObject", attestationObject.encodeBase64Url())
                putJsonArray("transports") { add("usb") }
            }
        }.toString()

    private fun assertionJson(
        credentialId: ByteArray,
        clientData: ByteArray,
        authenticatorData: ByteArray,
        signature: ByteArray,
        userHandle: ByteArray,
        extensionResults: JsonObject,
    ): String =
        buildJsonObject {
            put("id", credentialId.encodeBase64Url())
            put("rawId", credentialId.encodeBase64Url())
            put("type", "public-key")
            put("authenticatorAttachment", "cross-platform")
            put("clientExtensionResults", extensionResults)
            putJsonObject("response") {
                put("clientDataJSON", clientData.encodeBase64Url())
                put("authenticatorData", authenticatorData.encodeBase64Url())
                put("signature", signature.encodeBase64Url())
                if (userHandle.isNotEmpty()) put("userHandle", userHandle.encodeBase64Url())
            }
        }.toString()

    // Assembles the CBOR attestationObject {fmt, attStmt, authData} from the
    // pieces libfido2 returns. "packed" with a leaf cert -> {alg,sig,x5c};
    // self-attestation -> {alg,sig}; "none" or no signature -> empty attStmt.
    // `alg` is the credential algorithm actually requested from the key.
    private fun attestationObject(fmt: String, algorithm: Int, authData: ByteArray, signature: ByteArray, x5c: ByteArray): ByteArray {
        val writer = CborWriter().mapHeader(3)
        writer.textString("fmt").textString(fmt)
        writer.textString("attStmt")
        when {
            fmt == "none" || signature.isEmpty() -> writer.mapHeader(0)
            x5c.isNotEmpty() ->
                writer
                    .mapHeader(3)
                    .textString("alg")
                    .integer(algorithm.toLong())
                    .textString("sig")
                    .byteString(signature)
                    .textString("x5c")
                    .arrayHeader(1)
                    .byteString(x5c)
            else ->
                writer
                    .mapHeader(2)
                    .textString("alg")
                    .integer(algorithm.toLong())
                    .textString("sig")
                    .byteString(signature)
        }
        writer.textString("authData").byteString(authData)
        return writer.toByteArray()
    }

    // libfido2 returns assertion authenticator data CBOR-wrapped (a byte
    // string); WebAuthn JSON wants the raw bytes. Strip the header only when it
    // is a well-formed byte string whose declared length matches the payload;
    // anything else is passed through untouched rather than guessed at.
    private fun unwrapCborByteString(bytes: ByteArray): ByteArray {
        if (bytes.isEmpty() || (bytes[0].toInt() and MAJOR_TYPE_MASK) != BYTE_STRING_MAJOR) return bytes
        val info = bytes[0].toInt() and ADDITIONAL_INFO_MASK
        val (headerLength, declaredLength) =
            when {
                info < CBOR_IMMEDIATE -> 1 to info.toLong()
                info == CBOR_ONE_BYTE && bytes.size >= 2 -> 2 to bytes.unsigned(1)
                info == CBOR_TWO_BYTES && bytes.size >= 3 -> 3 to (bytes.unsigned(1) shl 8 or bytes.unsigned(2))
                info == CBOR_FOUR_BYTES && bytes.size >= 5 ->
                    5 to (bytes.unsigned(1) shl 24 or (bytes.unsigned(2) shl 16) or (bytes.unsigned(3) shl 8) or bytes.unsigned(4))
                else -> return bytes
            }
        if (bytes.size - headerLength != declaredLength.toInt()) return bytes
        return bytes.copyOfRange(headerLength, bytes.size)
    }

    private fun ByteArray.unsigned(index: Int): Long = this[index].toLong() and 0xFF

    // --- libfido2 device + memory helpers ---

    @OptIn(ExperimentalForeignApi::class)
    private fun attachedKeys(): List<SecurityKey> {
        fido_init(0)
        return memScoped {
            val devlist = fido_dev_info_new(MAX_DEVICES.convert()) ?: return@memScoped emptyList()
            try {
                val found = alloc<ULongVar>()
                if (fido_dev_info_manifest(devlist, MAX_DEVICES.convert(), found.ptr) != FIDO_OK) return@memScoped emptyList()
                (0uL until found.value).mapNotNull { index ->
                    val entry = fido_dev_info_ptr(devlist, index)
                    val path = fido_dev_info_path(entry)?.toKString() ?: return@mapNotNull null
                    SecurityKey(
                        path = path,
                        manufacturer = fido_dev_info_manufacturer_string(entry)?.toKString()?.takeIf { it.isNotBlank() },
                        product = fido_dev_info_product_string(entry)?.toKString()?.takeIf { it.isNotBlank() },
                    )
                }
            } finally {
                val holder = allocPointerTo<fido_dev_info_t>()
                holder.value = devlist
                fido_dev_info_free(holder.ptr, MAX_DEVICES.convert())
            }
        }
    }

    // Opens the key at [path] for one call, always closing and freeing it.
    @OptIn(ExperimentalForeignApi::class)
    private inline fun <T> withDevice(path: String, block: (CPointer<fido_dev_t>) -> T): T {
        val dev = fido_dev_new() ?: throw allocError("fido_dev_new")
        try {
            if (fido_dev_open(dev, path) != FIDO_OK) throw openError(path)
            try {
                return block(dev)
            } finally {
                fido_dev_close(dev)
            }
        } finally {
            freeDev(dev)
        }
    }

    @OptIn(ExperimentalForeignApi::class)
    private fun keyInfo(path: String): KeyInfo =
        withDevice(path) { dev ->
            KeyInfo(
                hasPin = fido_dev_has_pin(dev),
                hasBuiltInUv = fido_dev_has_uv(dev),
                hmacSecret = HMAC_SECRET in deviceExtensions(dev),
            )
        }

    @OptIn(ExperimentalForeignApi::class)
    private fun deviceExtensions(dev: CPointer<fido_dev_t>): List<String> {
        val info = fido_cbor_info_new() ?: return emptyList()
        try {
            if (fido_dev_get_cbor_info(dev, info) != FIDO_OK) return emptyList()
            val names = fido_cbor_info_extensions_ptr(info) ?: return emptyList()
            return (0 until fido_cbor_info_extensions_len(info).toInt()).mapNotNull { names[it]?.toKString() }
        } finally {
            memScoped {
                val holder = allocPointerTo<fido_cbor_info_t>()
                holder.value = info
                fido_cbor_info_free(holder.ptr)
            }
        }
    }

    @OptIn(ExperimentalForeignApi::class)
    private fun retryCount(path: String): Int? =
        runCatching {
            withDevice(path) { dev ->
                memScoped {
                    val retries = alloc<IntVar>()
                    if (fido_dev_get_retry_count(dev, retries.ptr) == FIDO_OK) retries.value else null
                }
            }
        }.getOrNull()

    @OptIn(ExperimentalForeignApi::class)
    private fun CPointer<UByteVar>?.readBytesOrEmpty(length: ULong): ByteArray =
        if (this == null || length == 0uL) ByteArray(0) else reinterpret<ByteVar>().readBytes(length.toInt())

    @OptIn(ExperimentalForeignApi::class)
    private fun freeCred(cred: CPointer<fido_cred_t>) =
        memScoped {
            val holder = allocPointerTo<fido_cred_t>()
            holder.value = cred
            fido_cred_free(holder.ptr)
        }

    @OptIn(ExperimentalForeignApi::class)
    private fun freeAssert(assert: CPointer<fido_assert_t>) =
        memScoped {
            val holder = allocPointerTo<fido_assert_t>()
            holder.value = assert
            fido_assert_free(holder.ptr)
        }

    @OptIn(ExperimentalForeignApi::class)
    private fun freeDev(dev: CPointer<fido_dev_t>) =
        memScoped {
            val holder = allocPointerTo<fido_dev_t>()
            holder.value = dev
            fido_dev_free(holder.ptr)
        }

    private fun check(rc: Int, op: String) {
        if (rc != FIDO_OK) throw fidoError(rc, op)
    }

    // A missing or wrong PIN is not a failure yet: withPin asks for it.
    private fun fidoError(rc: Int, op: String): Exception {
        val message = "libfido2 $op failed (code 0x${rc.toString(HEX_RADIX)})"
        val cause = IllegalStateException(message)
        return when (rc) {
            FIDO_ERR_PIN_REQUIRED -> PinNeeded(wrongPin = false)
            FIDO_ERR_PIN_INVALID -> PinNeeded(wrongPin = true)
            FIDO_ERR_PIN_BLOCKED, FIDO_ERR_PIN_AUTH_BLOCKED, FIDO_ERR_UV_BLOCKED ->
                PasskeyException.DomError("$message: the security key is locked; remove and reinsert it, or reset its PIN", cause)
            FIDO_ERR_NO_CREDENTIALS -> PasskeyException.NoCredential(cause)
            FIDO_ERR_CREDENTIAL_EXCLUDED -> PasskeyException.CredentialExcluded(cause)
            else -> PasskeyException.Unexpected(cause)
        }
    }

    private fun noDeviceError(): PasskeyException =
        PasskeyException.NoCredential(IllegalStateException("No FIDO2 security key detected. Attach a key and retry."))

    private fun allocError(what: String): PasskeyException =
        PasskeyException.Unexpected(IllegalStateException("$what returned null"))

    private fun openError(path: String): PasskeyException =
        PasskeyException.Unexpected(IllegalStateException("Cannot open FIDO device at $path"))

    /** What the attached key can do, read once per ceremony. */
    private class KeyInfo(
        val hasPin: Boolean,
        val hasBuiltInUv: Boolean,
        val hmacSecret: Boolean,
    ) {
        // As a browser does: a key with a PIN and no built-in biometric
        // verifies the user with its PIN, and storing a discoverable
        // credential on a key with a PIN always needs it.
        fun needsPin(userVerification: String?, discoverable: Boolean): Boolean =
            hasPin && !hasBuiltInUv && (userVerification != "discouraged" || discoverable)
    }

    /** The key asked for a PIN ([wrongPin]: the one given was wrong); withPin asks the user. */
    private class PinNeeded(
        val wrongPin: Boolean,
    ) : Exception()

    public companion object {
        /** What passkeys are actually possible on Linux: roaming keys only. */
        @Deprecated(
            "Use the common capabilities() function, available on every PasskeyClient.",
            ReplaceWith("LinuxPasskeyClient().capabilities()"),
        )
        public val capabilities: LinuxPasskeyCapabilities =
            LinuxPasskeyCapabilities(
                roamingAuthenticators = true,
                platformAuthenticator = false,
                hybridTransport = false,
            )

        private val SUPPORTED_ALGORITHMS = setOf(COSE_ES256.toLong(), COSE_EDDSA.toLong(), COSE_RS256.toLong())

        private const val MAX_DEVICES = 8
        private const val MAX_PIN_ROUNDS = 8
        private const val PRF_OUTPUT_BYTES = 32
        private const val HMAC_SECRET = "hmac-secret"
        private const val HEX_RADIX = 16
        private const val MAJOR_TYPE_MASK = 0xE0
        private const val ADDITIONAL_INFO_MASK = 0x1F
        private const val BYTE_STRING_MAJOR = 0x40
        private const val CBOR_IMMEDIATE = 24
        private const val CBOR_ONE_BYTE = 24
        private const val CBOR_TWO_BYTES = 25
        private const val CBOR_FOUR_BYTES = 26
    }
}

/**
 * What [LinuxPasskeyClient] can and cannot do — Linux exposes only roaming
 * (USB/NFC) security keys, never a platform/biometric or hybrid authenticator.
 */
@Deprecated("Use PasskeyCapabilities from the common capabilities() function.", ReplaceWith("PasskeyCapabilities"))
public data class LinuxPasskeyCapabilities(
    public val roamingAuthenticators: Boolean,
    public val platformAuthenticator: Boolean,
    public val hybridTransport: Boolean,
)
