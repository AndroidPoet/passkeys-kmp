package io.github.androidpoet.passkeys.ktor

import io.github.androidpoet.passkeys.PasskeyException

/**
 * The outcome of a [PasskeyServer] call: it succeeded, the passkey ceremony on
 * this device did not complete, or the server did not accept the request.
 */
public sealed class PasskeyServerResult<out T> {
    /** The call succeeded with [value]. */
    public data class Success<T>(
        public val value: T,
    ) : PasskeyServerResult<T>()

    /**
     * The ceremony on this device did not complete; nothing was sent to the
     * server's `finish` route. Check [error] for `PasskeyException.UserCanceled`
     * before showing an error: a user who dismissed the sheet expects silence.
     */
    public data class CeremonyFailure(
        public val error: PasskeyException,
    ) : PasskeyServerResult<Nothing>()

    /**
     * The server answered with an error, or could not be reached.
     *
     * @param status the HTTP status code, or `null` when no usable HTTP answer
     *   arrived (network failure, timeout, or a success response with a body
     *   that is not the expected JSON).
     * @param message the server's `{"error": ...}` text, or a description of
     *   the failure.
     * @param cause the underlying exception, if any.
     */
    public data class ServerFailure(
        public val status: Int?,
        public val message: String,
        public val cause: Throwable? = null,
    ) : PasskeyServerResult<Nothing>()
}
