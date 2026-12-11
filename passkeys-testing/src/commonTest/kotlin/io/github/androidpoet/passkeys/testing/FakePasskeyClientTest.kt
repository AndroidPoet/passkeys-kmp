package io.github.androidpoet.passkeys.testing

import io.github.androidpoet.passkeys.PasskeyCapabilities
import io.github.androidpoet.passkeys.PasskeyException
import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import io.github.androidpoet.passkeys.prfEnabled
import io.github.androidpoet.passkeys.prfOutput
import io.github.androidpoet.passkeys.withPrf
import kotlinx.coroutines.test.runTest
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class FakePasskeyClientTest {
    private val creation =
        PasskeyCreationOptions(
            """{"publicKey":{"challenge":"Y2hhbGxlbmdl","rp":{"id":"example.org","name":"Example"},
               "user":{"id":"dXNlcg","name":"ada","displayName":"Ada"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}""",
        )
    private val authentication = PasskeyAuthenticationOptions("""{"challenge":"c2lnbi1pbg","rpId":"example.org"}""")

    @Test
    fun test_create_byDefault_succeedsAndEchoesChallenge() =
        runTest {
            val client = FakePasskeyClient()

            val response = assertIs<PasskeyResult.Success<PasskeyCreationResponse>>(client.create(creation)).value

            val clientData = decode(response.clientDataJson)
            assertTrue(""""challenge":"Y2hhbGxlbmdl"""" in clientData)
            assertTrue(""""type":"webauthn.create"""" in clientData)
            assertTrue(""""origin":"https://example.org"""" in clientData)
            assertEquals(FakePasskeyResponses.CREDENTIAL_ID, response.id)
        }

    @Test
    fun test_authenticate_byDefault_succeedsWithRequestRpOrigin() =
        runTest {
            val client = FakePasskeyClient()

            val response = assertIs<PasskeyResult.Success<PasskeyAuthenticationResponse>>(client.authenticate(authentication)).value

            val clientData = decode(response.clientDataJson)
            assertTrue(""""challenge":"c2lnbi1pbg"""" in clientData)
            assertTrue(""""type":"webauthn.get"""" in clientData)
            assertEquals("ZmFrZS11c2Vy", response.userHandle)
        }

    @Test
    fun test_create_scriptedFailure_isReturnedAndRecorded() =
        runTest {
            val client = FakePasskeyClient()
            client.createResult = PasskeyResult.Failure(PasskeyException.UserCanceled())

            val result = client.create(creation)

            assertIs<PasskeyException.UserCanceled>(assertIs<PasskeyResult.Failure>(result).error)
            assertEquals(listOf(creation), client.createRequests)
        }

    @Test
    fun test_authenticate_prfInput_returnsDeterministicOutput() =
        runTest {
            val client = FakePasskeyClient()
            val salt = byteArrayOf(1, 2, 3)

            val first = assertIs<PasskeyResult.Success<PasskeyAuthenticationResponse>>(client.authenticate(authentication.withPrf(salt))).value
            val second = assertIs<PasskeyResult.Success<PasskeyAuthenticationResponse>>(client.authenticate(authentication.withPrf(salt))).value

            val output = assertNotNull(first.prfOutput)
            assertEquals(32, output.first.size)
            assertContentEquals(output.first, assertNotNull(second.prfOutput).first)
            assertContentEquals(FakePasskeyResponses.prfOutput(salt), output.first)
        }

    @Test
    fun test_create_prfRequested_reportsEnabled() =
        runTest {
            val client = FakePasskeyClient()

            val response = assertIs<PasskeyResult.Success<PasskeyCreationResponse>>(client.create(creation.withPrf())).value

            assertEquals(true, response.prfEnabled)
        }

    @Test
    fun test_capabilities_returnsConfiguredValueAndCountsCalls() =
        runTest {
            val client = FakePasskeyClient(capabilities = PasskeyCapabilities.None)

            val capabilities = client.capabilities()

            assertEquals(PasskeyCapabilities.None, capabilities)
            assertEquals(1, client.capabilitiesRequests)
        }

    @Test
    fun test_reset_clearsRecordingsAndScriptedResults() =
        runTest {
            val client = FakePasskeyClient()
            client.authenticateResult = PasskeyResult.Failure(PasskeyException.NoCredential())
            client.authenticate(authentication)
            client.capabilities()

            client.reset()

            assertTrue(client.authenticateRequests.isEmpty())
            assertEquals(0, client.capabilitiesRequests)
            assertIs<PasskeyResult.Success<*>>(client.authenticate(authentication))
        }

    @Test
    fun test_prfOutput_differentInputs_differ() {
        val a = FakePasskeyResponses.prfOutput(byteArrayOf(1))

        val b = FakePasskeyResponses.prfOutput(byteArrayOf(2))

        assertFalse(a.contentEquals(b))
    }

    @OptIn(ExperimentalEncodingApi::class)
    private fun decode(base64Url: String): String =
        Base64.UrlSafe
            .withPadding(Base64.PaddingOption.ABSENT)
            .decode(base64Url)
            .decodeToString()
}
