package io.github.androidpoet.passkeys

import platform.UIKit.UIDevice

private const val ATTACHMENT_MIN_OS_VERSION = "16.6"
private const val LARGE_BLOB_MIN_OS_VERSION = "17.0"
private const val PRF_MIN_OS_VERSION = "18.0"
private const val EXCLUDED_CREDENTIALS_MIN_OS_VERSION = "17.4"
private const val CONDITIONAL_REGISTRATION_MIN_OS_VERSION = "18.0"
private const val PASSKEYS_MIN_OS_VERSION = "16.0"

internal actual object ApplePasskeyPlatform {
    actual val displayName: String = "iOS"

    actual fun supportsAttachmentReporting(): Boolean = osAtLeast(ATTACHMENT_MIN_OS_VERSION)

    actual fun supportsLargeBlob(): Boolean = osAtLeast(LARGE_BLOB_MIN_OS_VERSION)

    actual fun supportsPrf(): Boolean = osAtLeast(PRF_MIN_OS_VERSION)

    actual fun supportsExcludedCredentials(): Boolean = osAtLeast(EXCLUDED_CREDENTIALS_MIN_OS_VERSION)

    actual fun supportsConditionalRegistration(): Boolean = osAtLeast(CONDITIONAL_REGISTRATION_MIN_OS_VERSION)

    actual fun supportsPasskeys(): Boolean = osAtLeast(PASSKEYS_MIN_OS_VERSION)

    actual fun supportsAutofill(): Boolean = osAtLeast(PASSKEYS_MIN_OS_VERSION)

    private fun osAtLeast(minimum: String): Boolean =
        UIDevice.currentDevice.systemVersion.isSemanticVersionAtLeast(minimum)
}
