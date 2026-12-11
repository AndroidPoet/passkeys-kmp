package io.github.androidpoet.passkeys.composeapp

import io.github.androidpoet.passkeys.PasskeyClient
import io.github.androidpoet.passkeys.ktor.PasskeyServer
import io.github.androidpoet.passkeys.ktor.PasskeyServerResult
import io.ktor.client.HttpClient

/**
 * `:sample:server`, when the build sets `passkeysSampleServerUrl`; `null`
 * runs the self-contained demo instead, whose responses nothing verifies.
 */
private val sampleServer: PasskeyServer? =
    SampleConfig.SERVER_URL.takeIf { it.isNotBlank() }?.let { PasskeyServer(HttpClient(), it) }

/** Whether ceremonies run against the sample server. */
val usesSampleServer: Boolean get() = sampleServer != null

/** Registers through the sample server; describes the outcome for the status line. */
suspend fun registerOnServer(client: PasskeyClient, username: String): String =
    when (val result = sampleServer!!.register(client, username)) {
        is PasskeyServerResult.Success -> "✅ Registered and verified by the server\n\ncredentialId ${result.value.credentialId}"
        else -> describeFailure(result)
    }

/** Signs in through the sample server; describes the outcome for the status line. */
suspend fun signInOnServer(client: PasskeyClient): String =
    when (val result = sampleServer!!.signIn(client)) {
        is PasskeyServerResult.Success -> "✅ Signed in as ${result.value.username} — the server verified the signature"
        else -> describeFailure(result)
    }

private fun describeFailure(result: PasskeyServerResult<*>): String =
    when (result) {
        is PasskeyServerResult.CeremonyFailure -> "❌ ${result.error.message} (${result.error.code})"
        is PasskeyServerResult.ServerFailure -> "❌ Server: ${result.message}" + (result.status?.let { " (HTTP $it)" } ?: "")
        is PasskeyServerResult.Success -> error("not a failure")
    }
