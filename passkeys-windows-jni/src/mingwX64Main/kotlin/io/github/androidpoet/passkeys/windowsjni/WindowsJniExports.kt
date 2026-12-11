@file:OptIn(ExperimentalForeignApi::class, ExperimentalNativeApi::class)

package io.github.androidpoet.passkeys.windowsjni

import io.github.androidpoet.passkeys.PasskeyCapabilities
import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.WindowsPasskeyClient
import jni.JNIEnvVar
import jni.jbyteArray
import jni.jclass
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.invoke
import kotlinx.cinterop.pointed
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import kotlin.experimental.ExperimentalNativeApi

// JNI entry points of PasskeysWindows.dll, bound by name to the `external`
// functions of io.github.androidpoet.passkeys.internal.WindowsPasskeyNativeBridge.
// Each blocks the calling JVM thread (the JVM client calls from Dispatchers.IO)
// and never lets an exception cross into the JVM: everything is answered as
// UTF-8 JSON, failures as {"__error__":{"code":"passkey:<code>","message":..}}.

@CName("Java_io_github_androidpoet_passkeys_internal_WindowsPasskeyNativeBridge_nCreate")
public fun nCreate(
    env: CPointer<JNIEnvVar>,
    @Suppress("UNUSED_PARAMETER") cls: jclass?,
    requestJson: jbyteArray?,
    windowHandle: Long,
): jbyteArray? =
    env.respond {
        val request = env.readBytes(requestJson).decodeToString()
        runBlocking { WindowsPasskeyClient(windowHandle).create(request) }.toJson { it.rawJson }
    }

@CName("Java_io_github_androidpoet_passkeys_internal_WindowsPasskeyNativeBridge_nAuthenticate")
public fun nAuthenticate(
    env: CPointer<JNIEnvVar>,
    @Suppress("UNUSED_PARAMETER") cls: jclass?,
    requestJson: jbyteArray?,
    windowHandle: Long,
): jbyteArray? =
    env.respond {
        val request = env.readBytes(requestJson).decodeToString()
        runBlocking { WindowsPasskeyClient(windowHandle).authenticate(request) }.toJson { it.rawJson }
    }

@CName("Java_io_github_androidpoet_passkeys_internal_WindowsPasskeyNativeBridge_nCapabilities")
public fun nCapabilities(
    env: CPointer<JNIEnvVar>,
    @Suppress("UNUSED_PARAMETER") cls: jclass?,
): jbyteArray? = env.respond { runBlocking { WindowsPasskeyClient().capabilities() }.toJson() }

private inline fun CPointer<JNIEnvVar>.respond(block: () -> String): jbyteArray? {
    val text =
        try {
            block()
        } catch (
            @Suppress("TooGenericExceptionCaught") e: Throwable,
        ) {
            // An exception crossing the JNI boundary would take the JVM down.
            errorJson(UNEXPECTED_CODE, e.message ?: e.toString())
        }
    return newByteArray(text.encodeToByteArray())
}

private fun <T> PasskeyResult<T>.toJson(rawJson: (T) -> String): String =
    when (this) {
        is PasskeyResult.Success -> rawJson(value)
        is PasskeyResult.Failure -> errorJson(error.code, error.cause?.message ?: error.message)
    }

private fun PasskeyCapabilities.toJson(): String =
    buildJsonObject {
        put("passkeyPlatformAuthenticator", passkeyPlatformAuthenticator)
        put("userVerifyingPlatformAuthenticator", userVerifyingPlatformAuthenticator)
        put("conditionalGet", conditionalGet)
        put("conditionalCreate", conditionalCreate)
        put("hybridTransport", hybridTransport)
        put("securityKeys", securityKeys)
        putJsonArray("extensions") { extensions.forEach { add(it) } }
    }.toString()

private fun errorJson(code: Int, message: String): String =
    buildJsonObject {
        putJsonObject("__error__") {
            put("code", "passkey:$code")
            put("message", message)
        }
    }.toString()

private fun CPointer<JNIEnvVar>.readBytes(array: jbyteArray?): ByteArray {
    if (array == null) return ByteArray(0)
    val jni = pointed.value!!.pointed
    val length = jni.GetArrayLength!!(this, array)
    if (length <= 0) return ByteArray(0)
    val bytes = ByteArray(length)
    bytes.usePinned { jni.GetByteArrayRegion!!(this, array, 0, length, it.addressOf(0)) }
    return bytes
}

private fun CPointer<JNIEnvVar>.newByteArray(bytes: ByteArray): jbyteArray? {
    val jni = pointed.value!!.pointed
    val array = jni.NewByteArray!!(this, bytes.size) ?: return null
    if (bytes.isNotEmpty()) bytes.usePinned { jni.SetByteArrayRegion!!(this, array, 0, bytes.size, it.addressOf(0)) }
    return array
}

private const val UNEXPECTED_CODE = 1007
