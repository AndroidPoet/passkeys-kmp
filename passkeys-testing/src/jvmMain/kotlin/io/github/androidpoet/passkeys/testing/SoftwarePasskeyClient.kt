package io.github.androidpoet.passkeys.testing

import io.github.androidpoet.passkeys.PasskeyCapabilities
import io.github.androidpoet.passkeys.PasskeyClient
import io.github.androidpoet.passkeys.PasskeyException
import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * A software passkey authenticator for JVM tests: it keeps real ES256
 * (P-256) credentials in memory and answers ceremonies with responses a real
 * WebAuthn server verifies — so a sign-in flow can be tested end to end
 * against your backend (or `passkeys-server`) with no device, browser or UI.
 *
 * Registration uses `none` attestation and, for discoverable sign-in, any
 * stored credential for the request's `rpId` answers. `excludeCredentials`,
 * `allowCredentials`, the `credProps` extension and the `prf` extension
 * (HMAC-SHA-256 over the WebAuthn PRF salt, with a per-credential secret)
 * behave as on a real authenticator.
 *
 * @param origin the origin written into `clientDataJSON`; your server must
 *   accept it (e.g. `https://example.com` or `http://localhost:8080`).
 * @param userVerified whether responses carry the UV flag.
 * @param backupEligible whether credentials are synced passkeys (BE and BS flags).
 */
public class SoftwarePasskeyClient(
    private val origin: String,
    private val userVerified: Boolean = true,
    private val backupEligible: Boolean = false,
) : PasskeyClient {
    /** A credential this authenticator holds. */
    public class Credential internal constructor(
        /** The base64url credential id. */
        public val id: String,
        /** The Relying Party ID it was created for. */
        public val rpId: String,
        /** The base64url user handle it belongs to. */
        public val userHandle: String,
        internal val keyPair: KeyPair,
        internal val prfSecret: ByteArray,
    ) {
        /** The signature counter the next assertion reports. */
        public var signCount: Int = 0
    }

    private val stored = mutableListOf<Credential>()
    private val random = SecureRandom()

    /** Every credential created so far, oldest first. */
    public val credentials: List<Credential> get() = synchronized(stored) { stored.toList() }

    /** Forgets every credential, as if the authenticator were reset. */
    public fun reset(): Unit = synchronized(stored) { stored.clear() }

    override suspend fun create(options: PasskeyCreationOptions): PasskeyResult<PasskeyCreationResponse> =
        ceremony {
            val request = publicKey(options.requestJson)
            val rp = request.getValue("rp") as JsonObject
            val rpId = rp.string("id") ?: throw PasskeyException.InvalidPayload(IllegalArgumentException("missing rp.id"))
            val user = request.getValue("user") as JsonObject
            val excluded = (request["excludeCredentials"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.string("id") }
            if (credentials.any { it.rpId == rpId && it.id in excluded }) throw PasskeyException.CredentialExcluded()
            val algorithms = (request["pubKeyCredParams"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.string("alg") }
            if (algorithms.isNotEmpty() && COSE_ALG_ES256.toString() !in algorithms) throw PasskeyException.Unsupported()

            val credential =
                Credential(
                    id = encode(ByteArray(CREDENTIAL_ID_BYTES).also(random::nextBytes)),
                    rpId = rpId,
                    userHandle = user.string("id") ?: throw PasskeyException.InvalidPayload(IllegalArgumentException("missing user.id")),
                    keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair(),
                    prfSecret = ByteArray(PRF_SECRET_BYTES).also(random::nextBytes),
                )
            synchronized(stored) { stored += credential }

            val clientData = clientData("webauthn.create", request.string("challenge"))
            val authData = authenticatorData(rpId, credential, attested = true)
            val attestationObject =
                cborMap(
                    listOf(
                        text("fmt") to text("none"),
                        text("attStmt") to cborMap(emptyList()),
                        text("authData") to bytes(authData),
                    ),
                )
            val extensions = request["extensions"] as? JsonObject
            val results =
                buildJsonObject {
                    if (extensions?.get("credProps") == JsonPrimitive(true)) putJsonObject("credProps") { put("rk", true) }
                    (extensions?.get("prf") as? JsonObject)?.let { prf ->
                        putJsonObject("prf") {
                            put("enabled", true)
                            (prf["eval"] as? JsonObject)?.let { put("results", prfResults(credential, it)) }
                        }
                    }
                }
            val raw =
                buildJsonObject {
                    put("id", credential.id)
                    put("rawId", credential.id)
                    put("type", "public-key")
                    put("authenticatorAttachment", "platform")
                    putJsonObject("response") {
                        put("clientDataJSON", encode(clientData))
                        put("attestationObject", encode(attestationObject))
                        putJsonArray("transports") { add(JsonPrimitive("internal")) }
                    }
                    put("clientExtensionResults", results)
                }
            PasskeyCreationResponse(
                id = credential.id,
                rawId = credential.id,
                type = "public-key",
                authenticatorAttachment = "platform",
                attestationObject = encode(attestationObject),
                clientDataJson = encode(clientData),
                transports = listOf("internal"),
                rawJson = raw.toString(),
                clientExtensionResultsJson = results.toString(),
            )
        }

    override suspend fun authenticate(options: PasskeyAuthenticationOptions): PasskeyResult<PasskeyAuthenticationResponse> =
        ceremony {
            val request = publicKey(options.requestJson)
            val rpId = request.string("rpId") ?: throw PasskeyException.InvalidPayload(IllegalArgumentException("missing rpId"))
            val allowed = (request["allowCredentials"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.string("id") }
            val credential =
                credentials.lastOrNull { it.rpId == rpId && (allowed.isEmpty() || it.id in allowed) }
                    ?: throw PasskeyException.NoCredential()
            credential.signCount++

            val clientData = clientData("webauthn.get", request.string("challenge"))
            val authData = authenticatorData(rpId, credential, attested = false)
            val signature =
                Signature
                    .getInstance("SHA256withECDSA")
                    .apply {
                        initSign(credential.keyPair.private)
                        update(authData + sha256(clientData))
                    }.sign()
            val prf = (request["extensions"] as? JsonObject)?.get("prf") as? JsonObject
            val prfInput = (prf?.get("evalByCredential") as? JsonObject)?.get(credential.id) as? JsonObject ?: prf?.get("eval") as? JsonObject
            val results = buildJsonObject { prfInput?.let { putJsonObject("prf") { put("results", prfResults(credential, it)) } } }
            val raw =
                buildJsonObject {
                    put("id", credential.id)
                    put("rawId", credential.id)
                    put("type", "public-key")
                    put("authenticatorAttachment", "platform")
                    putJsonObject("response") {
                        put("clientDataJSON", encode(clientData))
                        put("authenticatorData", encode(authData))
                        put("signature", encode(signature))
                        put("userHandle", credential.userHandle)
                    }
                    put("clientExtensionResults", results)
                }
            PasskeyAuthenticationResponse(
                id = credential.id,
                rawId = credential.id,
                type = "public-key",
                authenticatorAttachment = "platform",
                clientDataJson = encode(clientData),
                authenticatorData = encode(authData),
                signature = encode(signature),
                userHandle = credential.userHandle,
                rawJson = raw.toString(),
                clientExtensionResultsJson = results.toString(),
            )
        }

    override suspend fun capabilities(): PasskeyCapabilities =
        PasskeyCapabilities(
            passkeyPlatformAuthenticator = true,
            userVerifyingPlatformAuthenticator = userVerified,
            conditionalGet = false,
            conditionalCreate = false,
            hybridTransport = false,
            securityKeys = false,
            extensions = setOf(PasskeyCapabilities.EXTENSION_PRF, PasskeyCapabilities.EXTENSION_CRED_PROPS),
        )

    private inline fun <T> ceremony(block: () -> T): PasskeyResult<T> =
        try {
            PasskeyResult.Success(block())
        } catch (e: PasskeyException) {
            PasskeyResult.Failure(e)
        } catch (e: IllegalArgumentException) {
            PasskeyResult.Failure(PasskeyException.InvalidPayload(e))
        } catch (e: ClassCastException) {
            PasskeyResult.Failure(PasskeyException.InvalidPayload(e))
        } catch (e: NoSuchElementException) {
            PasskeyResult.Failure(PasskeyException.InvalidPayload(e))
        }

    private fun publicKey(requestJson: String): JsonObject {
        val root = json.parseToJsonElement(requestJson) as JsonObject
        return root["publicKey"] as? JsonObject ?: root
    }

    private fun clientData(type: String, challenge: String?): ByteArray =
        buildJsonObject {
            put("type", type)
            put("challenge", challenge ?: throw PasskeyException.InvalidPayload(IllegalArgumentException("missing challenge")))
            put("origin", origin)
            put("crossOrigin", false)
        }.toString().encodeToByteArray()

    // rpIdHash || flags || signCount || (AAGUID || credential id || COSE key) (WebAuthn §6.1).
    private fun authenticatorData(rpId: String, credential: Credential, attested: Boolean): ByteArray {
        var flags = FLAG_UP
        if (userVerified) flags = flags or FLAG_UV
        if (backupEligible) flags = flags or FLAG_BE or FLAG_BS
        if (attested) flags = flags or FLAG_AT
        val out = ByteArrayOutputStream()
        out.write(sha256(rpId.encodeToByteArray()))
        out.write(flags)
        val count = credential.signCount
        out.write(byteArrayOf((count ushr 24).toByte(), (count ushr 16).toByte(), (count ushr 8).toByte(), count.toByte()))
        if (attested) {
            val id = decode(credential.id)
            out.write(ByteArray(AAGUID_BYTES))
            out.write((id.size ushr 8) and 0xFF)
            out.write(id.size and 0xFF)
            out.write(id)
            out.write(coseKey(credential.keyPair.public as ECPublicKey))
        }
        return out.toByteArray()
    }

    private fun coseKey(key: ECPublicKey): ByteArray =
        cborMap(
            listOf(
                int(COSE_KTY) to int(COSE_KTY_EC2),
                int(COSE_ALG) to int(COSE_ALG_ES256),
                int(COSE_CRV) to int(COSE_CRV_P256),
                int(COSE_X) to bytes(fixedLength(key.w.affineX)),
                int(COSE_Y) to bytes(fixedLength(key.w.affineY)),
            ),
        )

    private fun prfResults(credential: Credential, eval: JsonObject): JsonObject =
        buildJsonObject {
            eval.string("first")?.let { put("first", encode(prf(credential, decode(it)))) }
            eval.string("second")?.let { put("second", encode(prf(credential, decode(it)))) }
        }

    // As a CTAP authenticator's hmac-secret, over the WebAuthn PRF salt.
    private fun prf(credential: Credential, input: ByteArray): ByteArray {
        val salt = sha256("WebAuthn PRF".encodeToByteArray() + byteArrayOf(0) + input)
        return Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(credential.prfSecret, "HmacSHA256")) }.doFinal(salt)
    }

    private fun fixedLength(value: BigInteger): ByteArray {
        val raw = value.toByteArray() // may carry a sign byte or be short
        val result = ByteArray(COORDINATE_BYTES)
        val length = minOf(raw.size, COORDINATE_BYTES)
        System.arraycopy(raw, raw.size - length, result, COORDINATE_BYTES - length, length)
        return result
    }

    // --- The little CBOR this needs: maps, small ints, byte and text strings. ---

    private fun cborMap(entries: List<Pair<ByteArray, ByteArray>>): ByteArray =
        header(MAJOR_MAP, entries.size.toLong()) + entries.fold(ByteArray(0)) { acc, (key, value) -> acc + key + value }

    private fun int(value: Int): ByteArray =
        if (value >= 0) header(MAJOR_UNSIGNED, value.toLong()) else header(MAJOR_NEGATIVE, (-1L - value))

    private fun bytes(value: ByteArray): ByteArray = header(MAJOR_BYTES, value.size.toLong()) + value

    private fun text(value: String): ByteArray = value.encodeToByteArray().let { header(MAJOR_TEXT, it.size.toLong()) + it }

    private fun header(major: Int, length: Long): ByteArray =
        when {
            length < CBOR_INLINE -> byteArrayOf(((major shl 5) or length.toInt()).toByte())
            length <= 0xFF -> byteArrayOf(((major shl 5) or CBOR_ONE_BYTE).toByte(), length.toByte())
            else -> byteArrayOf(((major shl 5) or CBOR_TWO_BYTES).toByte(), (length ushr 8).toByte(), length.toByte())
        }

    private fun JsonObject.string(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

    private fun sha256(input: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(input)

    private fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value.trimEnd('='))

    private companion object {
        val json = Json { ignoreUnknownKeys = true }

        const val CREDENTIAL_ID_BYTES = 32
        const val PRF_SECRET_BYTES = 32
        const val AAGUID_BYTES = 16
        const val COORDINATE_BYTES = 32

        // Authenticator data flag bits (WebAuthn §6.1).
        const val FLAG_UP = 0x01
        const val FLAG_UV = 0x04
        const val FLAG_BE = 0x08
        const val FLAG_BS = 0x10
        const val FLAG_AT = 0x40

        // COSE_Key (RFC 9052) labels and values for an EC2 ES256 P-256 public key.
        const val COSE_KTY = 1
        const val COSE_ALG = 3
        const val COSE_CRV = -1
        const val COSE_X = -2
        const val COSE_Y = -3
        const val COSE_KTY_EC2 = 2
        const val COSE_ALG_ES256 = -7
        const val COSE_CRV_P256 = 1

        const val MAJOR_UNSIGNED = 0
        const val MAJOR_NEGATIVE = 1
        const val MAJOR_BYTES = 2
        const val MAJOR_TEXT = 3
        const val MAJOR_MAP = 5
        const val CBOR_INLINE = 24
        const val CBOR_ONE_BYTE = 24
        const val CBOR_TWO_BYTES = 25
    }
}
