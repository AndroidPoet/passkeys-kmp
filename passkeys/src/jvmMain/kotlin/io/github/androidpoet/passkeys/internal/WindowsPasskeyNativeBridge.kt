package io.github.androidpoet.passkeys.internal

/**
 * JNI binding to the bundled Windows passkey backend (`PasskeysWindows.dll`).
 * The DLL is the Kotlin/Native `WindowsPasskeyClient` itself, built as a
 * shared library by the `:passkeys-windows-jni` module with these JNI entry
 * points — so JVM desktop and native Windows apps run the same ceremony code.
 *
 * Each call blocks until the Windows Hello / security-key sheet closes and
 * returns UTF-8 JSON: the WebAuthn credential JSON on success, or
 * `{"__error__":{"code":"passkey:<PasskeyException.code>","message":..}}`.
 * Strings cross as byte arrays for the reason given on [ApplePasskeyNativeBridge].
 *
 * [available] is false on any other OS, or when the DLL or the JNI entry
 * points cannot be loaded, so the JVM client can fail with `Unsupported`.
 */
internal object WindowsPasskeyNativeBridge {
    val available: Boolean =
        System
            .getProperty("os.name")
            .orEmpty()
            .lowercase()
            .contains("windows") &&
            NativeLibraryLoader.load("PasskeysWindows", WindowsPasskeyNativeBridge::class.java) &&
            // A stale or foreign DLL without these exports fails here, not mid-ceremony.
            runCatching { nCapabilities() }.isSuccess

    fun create(requestJson: String, windowHandle: Long): String =
        nCreate(requestJson.encodeToByteArray(), windowHandle)?.decodeToString()
            ?: error("native passkey backend returned no result")

    fun authenticate(requestJson: String, windowHandle: Long): String =
        nAuthenticate(requestJson.encodeToByteArray(), windowHandle)?.decodeToString()
            ?: error("native passkey backend returned no result")

    /** The `PasskeyCapabilities` fields as a JSON object. */
    fun capabilities(): String = nCapabilities()?.decodeToString() ?: "{}"

    @JvmStatic private external fun nCreate(requestJsonUtf8: ByteArray, windowHandle: Long): ByteArray?

    @JvmStatic private external fun nAuthenticate(requestJsonUtf8: ByteArray, windowHandle: Long): ByteArray?

    @JvmStatic private external fun nCapabilities(): ByteArray?
}
