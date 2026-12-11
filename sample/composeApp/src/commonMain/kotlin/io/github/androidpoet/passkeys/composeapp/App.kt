package io.github.androidpoet.passkeys.composeapp

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.androidpoet.passkeys.PasskeyCapabilities
import io.github.androidpoet.passkeys.PasskeyClient
import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.compose.rememberPasskeyClient
import kotlinx.coroutines.launch

/**
 * The entire sample — one composable shared by Android, iOS and desktop, with a
 * single common call site. [rememberPasskeyClient] resolves the platform client
 * (and its presentation anchor) under the hood, so nothing here is platform
 * specific; each platform's entry point just calls `App()`.
 */
@Suppress("ktlint:standard:function-naming")
@Composable
fun App(rpId: String = RP_ID) {
    val passkeys = rememberPasskeyClient()
    MaterialTheme {
        Surface(modifier = Modifier.fillMaxSize()) {
            val scope = rememberCoroutineScope()
            var status by remember { mutableStateOf("Ready on ${platformName()} for $rpId.") }
            var busy by remember { mutableStateOf(false) }
            var username by remember { mutableStateOf("demo") }

            Column(
                modifier =
                    Modifier
                        .fillMaxSize()
                        .safeDrawingPadding()
                        .verticalScroll(rememberScrollState())
                        .padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text("Passkeys KMP", style = MaterialTheme.typography.headlineMedium)
                Text(
                    status,
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Start,
                )

                if (usesSampleServer) {
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text("Username") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                Button(
                    onClick = {
                        busy = true
                        status = "Calling create…"
                        scope.launch {
                            status = createPasskey(passkeys, rpId, username.trim())
                            busy = false
                        }
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Create Passkey") }

                Button(
                    onClick = {
                        busy = true
                        status = "Calling authenticate…"
                        scope.launch {
                            status = authenticate(passkeys, rpId)
                            busy = false
                        }
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Authenticate") }

                OutlinedButton(
                    onClick = { scope.launch { status = describe(passkeys.capabilities()) } },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("What can this device do?") }

                rememberWebSignIn()?.let { webSignIn ->
                    Button(
                        onClick = {
                            busy = true
                            status = "Opening the web sign-in page…"
                            scope.launch {
                                status =
                                    when (val r = webSignIn()) {
                                        is PasskeyResult.Success -> "✅ Web sign-in returned\n\n${r.value}"
                                        is PasskeyResult.Failure -> "❌ ${r.error.message} (${r.error.code})"
                                    }
                                busy = false
                            }
                        },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Web sign-in (auth session)") }
                }

                PlatformDemos()
            }
        }
    }
}

// With passkeysSampleServerUrl set, the server issues and verifies the
// ceremony; otherwise the demo makes its own options and nothing verifies.
private suspend fun createPasskey(passkeys: PasskeyClient, rpId: String, username: String): String =
    if (usesSampleServer) {
        registerOnServer(passkeys, username)
    } else {
        when (val r = passkeys.create(registrationOptions(rpId))) {
            is PasskeyResult.Success -> "✅ Registration response created — verify it on your server\n\n${r.value.rawJson}"
            is PasskeyResult.Failure -> "❌ ${r.error.message} (${r.error.code})"
        }
    }

private suspend fun authenticate(passkeys: PasskeyClient, rpId: String): String =
    if (usesSampleServer) {
        signInOnServer(passkeys)
    } else {
        when (val r = passkeys.authenticate(authenticationOptions(rpId))) {
            is PasskeyResult.Success -> "✅ Assertion created — not signed in until your server verifies it\n\n${r.value.rawJson}"
            is PasskeyResult.Failure -> "❌ ${r.error.message} (${r.error.code})"
        }
    }

private fun describe(capabilities: PasskeyCapabilities): String =
    with(capabilities) {
        listOf(
            "Platform passkeys" to passkeyPlatformAuthenticator,
            "User verification (biometrics / PIN)" to userVerifyingPlatformAuthenticator,
            "AutoFill sign-in" to conditionalGet,
            "Automatic passkey upgrade" to conditionalCreate,
            "Phone as a passkey (hybrid)" to hybridTransport,
            "Security keys" to securityKeys,
        ).joinToString("\n", postfix = "\nExtensions: ${extensions.sorted().ifEmpty { listOf("none") }.joinToString()}") { (name, available) ->
            (if (available) "✅ " else "— ") + name
        }
    }
