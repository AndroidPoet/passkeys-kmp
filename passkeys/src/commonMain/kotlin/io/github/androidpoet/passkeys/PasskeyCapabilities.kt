package io.github.androidpoet.passkeys

/**
 * What the current device and [PasskeyClient] can do with passkeys, from
 * [PasskeyClient.capabilities].
 *
 * The names follow the keys of the browser's
 * `PublicKeyCredential.getClientCapabilities()` where one exists. `false`
 * means "not available here" — including "could not be determined".
 *
 * @property passkeyPlatformAuthenticator the device has a passkey provider
 *   that can create and use passkeys (iCloud Keychain, Google Password
 *   Manager, Windows Hello, a browser's built-in one). Offer "Create a passkey"
 *   when this is `true`.
 * @property userVerifyingPlatformAuthenticator the device can verify the user
 *   itself: biometrics or a device PIN / passcode is set up.
 * @property conditionalGet passkeys can be offered in the keyboard or autofill
 *   suggestions (`authenticateWithAutofill` on the platform client).
 * @property conditionalCreate a conditional create
 *   ([io.github.androidpoet.passkeys.models.PasskeyCreationOptions.isConditionalCreateRequest])
 *   is honoured: the passkey can be added silently after a password sign-in.
 * @property hybridTransport the user can sign in with a passkey on their phone
 *   by scanning a QR code.
 * @property securityKeys USB / NFC security keys can be used.
 * @property extensions the WebAuthn extensions this client forwards to the
 *   authenticator and reports results for — any of [EXTENSION_PRF],
 *   [EXTENSION_LARGE_BLOB] and [EXTENSION_CRED_PROPS]. Whether a given
 *   authenticator supports one is still reported per ceremony in the
 *   extension results.
 */
public data class PasskeyCapabilities(
    public val passkeyPlatformAuthenticator: Boolean,
    public val userVerifyingPlatformAuthenticator: Boolean,
    public val conditionalGet: Boolean,
    public val conditionalCreate: Boolean,
    public val hybridTransport: Boolean,
    public val securityKeys: Boolean,
    public val extensions: Set<String>,
) {
    public companion object {
        /** The `prf` extension: derive secrets from a passkey (see `PasskeyPrf`). */
        public const val EXTENSION_PRF: String = "prf"

        /** The `largeBlob` extension: store a small blob with the credential. */
        public const val EXTENSION_LARGE_BLOB: String = "largeBlob"

        /** The `credProps` extension: reports whether the credential is discoverable. */
        public const val EXTENSION_CRED_PROPS: String = "credProps"

        /** Nothing is available: what a platform without passkey support reports. */
        public val None: PasskeyCapabilities =
            PasskeyCapabilities(
                passkeyPlatformAuthenticator = false,
                userVerifyingPlatformAuthenticator = false,
                conditionalGet = false,
                conditionalCreate = false,
                hybridTransport = false,
                securityKeys = false,
                extensions = emptySet(),
            )
    }
}
