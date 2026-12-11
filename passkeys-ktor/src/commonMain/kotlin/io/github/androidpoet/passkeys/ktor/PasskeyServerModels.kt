package io.github.androidpoet.passkeys.ktor

import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions

/**
 * A registration the server has begun: pass [options] to
 * `PasskeyClient.create`, then the response to [PasskeyServer.finishRegistration].
 */
public data class PendingPasskeyRegistration(
    public val ceremonyId: String,
    public val options: PasskeyCreationOptions,
)

/**
 * A sign-in the server has begun: pass [options] to
 * `PasskeyClient.authenticate` (or a platform's `authenticateWithAutofill`),
 * then the response to [PasskeyServer.finishSignIn].
 */
public data class PendingPasskeySignIn(
    public val ceremonyId: String,
    public val options: PasskeyAuthenticationOptions,
)

/**
 * The passkey the server stored after a registration.
 *
 * @param name the label the user gave it, if any.
 * @param aaguid the passkey provider's model id (map it to a name such as
 *   "Google Password Manager" yourself), or `null` when it reported none.
 * @param rawJson the server's whole response, for fields your own routes add.
 */
public data class RegisteredPasskey(
    public val credentialId: String,
    public val userHandle: String,
    public val username: String,
    public val name: String?,
    public val aaguid: String?,
    public val backupEligible: Boolean,
    public val backedUp: Boolean,
    public val rawJson: String,
)

/**
 * A verified sign-in. Establishing the signed-in session is the server's job;
 * read what it returned for that (a cookie your `HttpClient` keeps, or a token
 * in [rawJson]).
 *
 * @param rawJson the server's whole response, for fields your own routes add.
 */
public data class PasskeySignIn(
    public val username: String,
    public val userHandle: String,
    public val credentialId: String,
    public val userVerified: Boolean,
    public val backupEligible: Boolean,
    public val backedUp: Boolean,
    public val rawJson: String,
)

/**
 * One of the signed-in user's passkeys, as the server's management route
 * lists it.
 *
 * @param name the user's label for it, if any.
 * @param aaguid the passkey provider's model id, or `null` when it reported none.
 * @param createdAt when it was registered, as an ISO-8601 instant, or `null`
 *   for a passkey stored before the server recorded it.
 * @param lastUsedAt when it last signed in, as an ISO-8601 instant, or `null` if never.
 * @param backedUp whether it is synced (e.g. through iCloud Keychain or Google Password Manager).
 */
public data class ServerPasskey(
    public val credentialId: String,
    public val name: String?,
    public val aaguid: String?,
    public val createdAt: String?,
    public val lastUsedAt: String?,
    public val backupEligible: Boolean,
    public val backedUp: Boolean,
    public val transports: List<String>,
)
