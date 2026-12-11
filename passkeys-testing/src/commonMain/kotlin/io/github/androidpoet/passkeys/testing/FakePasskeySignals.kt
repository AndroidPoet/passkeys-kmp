package io.github.androidpoet.passkeys.testing

import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.PasskeySignals

/**
 * A [PasskeySignals] for unit tests: records every signal in [signals] and
 * answers [result] (success by default).
 */
public class FakePasskeySignals : PasskeySignals {
    /** One recorded signal. */
    public sealed class Signal {
        /** An `unknownCredential` call. */
        public data class UnknownCredential(
            public val rpId: String,
            public val credentialId: String,
        ) : Signal()

        /** An `allAcceptedCredentials` call. */
        public data class AllAcceptedCredentials(
            public val rpId: String,
            public val userId: String,
            public val acceptedCredentialIds: List<String>,
        ) : Signal()

        /** A `currentUserDetails` call. */
        public data class CurrentUserDetails(
            public val rpId: String,
            public val userId: String,
            public val name: String,
            public val displayName: String,
        ) : Signal()
    }

    /** What every call returns. */
    public var result: PasskeyResult<Unit> = PasskeyResult.Success(Unit)

    private val recorded = mutableListOf<Signal>()

    /** Every signal sent, oldest first. */
    public val signals: List<Signal> get() = recorded.toList()

    override suspend fun unknownCredential(
        rpId: String,
        credentialId: String,
    ): PasskeyResult<Unit> = record(Signal.UnknownCredential(rpId, credentialId))

    override suspend fun allAcceptedCredentials(
        rpId: String,
        userId: String,
        acceptedCredentialIds: List<String>,
    ): PasskeyResult<Unit> = record(Signal.AllAcceptedCredentials(rpId, userId, acceptedCredentialIds))

    override suspend fun currentUserDetails(
        rpId: String,
        userId: String,
        name: String,
        displayName: String,
    ): PasskeyResult<Unit> = record(Signal.CurrentUserDetails(rpId, userId, name, displayName))

    /** Forgets the recorded signals and resets [result] to success. */
    public fun reset() {
        recorded.clear()
        result = PasskeyResult.Success(Unit)
    }

    private fun record(signal: Signal): PasskeyResult<Unit> {
        recorded += signal
        return result
    }
}
