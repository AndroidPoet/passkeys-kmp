package io.github.androidpoet.passkeys.testing

import io.github.androidpoet.passkeys.PasskeyCapabilities
import io.github.androidpoet.passkeys.PasskeyClient
import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse

/**
 * A [PasskeyClient] for unit tests of the code around a passkey ceremony —
 * view models, sign-in screens, error handling — with no device or UI.
 *
 * By default every ceremony succeeds with a response shaped like a real one
 * (see [FakePasskeyResponses]): the request's challenge is echoed in
 * `clientDataJSON`, and a requested PRF extension returns an output derived
 * from its input. These responses carry no valid signature; to exercise a real
 * server, use `SoftwarePasskeyClient` (JVM). Set [createResult] or
 * [authenticateResult] to script a specific outcome, such as
 * `PasskeyResult.Failure(PasskeyException.UserCanceled())`.
 *
 * Every call is recorded; [reset] clears the recordings and scripted results.
 *
 * @param capabilities what [capabilities] reports; everything by default.
 */
public class FakePasskeyClient(
    public var capabilities: PasskeyCapabilities = ALL_CAPABILITIES,
) : PasskeyClient {
    /** The outcome of the next [create] calls; `null` generates a success. */
    public var createResult: PasskeyResult<PasskeyCreationResponse>? = null

    /** The outcome of the next [authenticate] calls; `null` generates a success. */
    public var authenticateResult: PasskeyResult<PasskeyAuthenticationResponse>? = null

    private val createCalls = mutableListOf<PasskeyCreationOptions>()
    private val authenticateCalls = mutableListOf<PasskeyAuthenticationOptions>()

    /** The options of every [create] call, oldest first. */
    public val createRequests: List<PasskeyCreationOptions> get() = createCalls.toList()

    /** The options of every [authenticate] call, oldest first. */
    public val authenticateRequests: List<PasskeyAuthenticationOptions> get() = authenticateCalls.toList()

    /** How many times [capabilities] was called. */
    public var capabilitiesRequests: Int = 0
        private set

    override suspend fun create(options: PasskeyCreationOptions): PasskeyResult<PasskeyCreationResponse> {
        createCalls += options
        return createResult ?: PasskeyResult.Success(FakePasskeyResponses.registration(options.requestJson))
    }

    override suspend fun authenticate(options: PasskeyAuthenticationOptions): PasskeyResult<PasskeyAuthenticationResponse> {
        authenticateCalls += options
        return authenticateResult ?: PasskeyResult.Success(FakePasskeyResponses.assertion(options.requestJson))
    }

    override suspend fun capabilities(): PasskeyCapabilities {
        capabilitiesRequests++
        return capabilities
    }

    /** Forgets every recorded call and scripted result; [capabilities] is kept. */
    public fun reset() {
        createResult = null
        authenticateResult = null
        createCalls.clear()
        authenticateCalls.clear()
        capabilitiesRequests = 0
    }

    public companion object {
        /** Every capability available, with all three extensions. */
        public val ALL_CAPABILITIES: PasskeyCapabilities =
            PasskeyCapabilities(
                passkeyPlatformAuthenticator = true,
                userVerifyingPlatformAuthenticator = true,
                conditionalGet = true,
                conditionalCreate = true,
                hybridTransport = true,
                securityKeys = true,
                extensions =
                    setOf(
                        PasskeyCapabilities.EXTENSION_PRF,
                        PasskeyCapabilities.EXTENSION_LARGE_BLOB,
                        PasskeyCapabilities.EXTENSION_CRED_PROPS,
                    ),
            )
    }
}
