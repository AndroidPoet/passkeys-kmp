package io.github.androidpoet.passkeys.testing

import io.github.androidpoet.passkeys.PasskeyException
import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationResponse
import io.github.androidpoet.passkeys.models.PasskeyCreationOptions
import io.github.androidpoet.passkeys.models.PasskeyCreationResponse
import io.github.androidpoet.passkeys.prfOutput
import io.github.androidpoet.passkeys.server.InMemoryPasskeyChallengeStore
import io.github.androidpoet.passkeys.server.InMemoryPasskeyCredentialStore
import io.github.androidpoet.passkeys.server.PasskeyRelyingParty
import io.github.androidpoet.passkeys.server.PasskeyServerConfig
import io.github.androidpoet.passkeys.server.PasskeyUser
import io.github.androidpoet.passkeys.withPrf
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull

class SoftwarePasskeyClientTest {
    private val relyingParty =
        PasskeyRelyingParty(
            config = PasskeyServerConfig(rpId = "example.org", rpName = "Example", origins = setOf("https://example.org")),
            credentials = InMemoryPasskeyCredentialStore(),
            challenges = InMemoryPasskeyChallengeStore(),
        )
    private val user = PasskeyUser(handle = "dXNlci0x", name = "ada", displayName = "Ada")
    private val client = SoftwarePasskeyClient(origin = "https://example.org")

    @Test
    fun test_registerThenSignIn_isVerifiedByRealServer() =
        runTest {
            val registration = relyingParty.beginRegistration(user)
            val created = success(client.create(PasskeyCreationOptions(registration.optionsJson)))
            val stored = relyingParty.finishRegistration(registration.ceremonyId, created.rawJson)
            val login = relyingParty.beginAuthentication(null)

            val asserted = success(client.authenticate(PasskeyAuthenticationOptions(login.optionsJson)))
            val outcome = relyingParty.finishAuthentication(login.ceremonyId, asserted.rawJson)

            assertEquals(created.id, stored.credentialId)
            assertEquals("ada", outcome.username)
            assertEquals(1L, outcome.signatureCount)
        }

    @Test
    fun test_create_excludedCredential_failsWithCredentialExcluded() =
        runTest {
            val first = relyingParty.beginRegistration(user)
            relyingParty.finishRegistration(first.ceremonyId, success(client.create(PasskeyCreationOptions(first.optionsJson))).rawJson)
            val second = relyingParty.beginRegistration(user)

            val result = client.create(PasskeyCreationOptions(second.optionsJson))

            assertIs<PasskeyException.CredentialExcluded>(assertIs<PasskeyResult.Failure>(result).error)
        }

    @Test
    fun test_authenticate_noCredentialForRp_failsWithNoCredential() =
        runTest {
            val login = relyingParty.beginAuthentication(null)

            val result = client.authenticate(PasskeyAuthenticationOptions(login.optionsJson))

            assertIs<PasskeyException.NoCredential>(assertIs<PasskeyResult.Failure>(result).error)
        }

    @Test
    fun test_authenticate_prf_sameInputSameKey_differentInputDifferentKey() =
        runTest {
            val registration = relyingParty.beginRegistration(user)
            client.create(PasskeyCreationOptions(registration.optionsJson))
            val request = PasskeyAuthenticationOptions(relyingParty.beginAuthentication(null).optionsJson)

            val a1 = assertNotNull(success(client.authenticate(request.withPrf(byteArrayOf(1)))).prfOutput).first
            val a2 = assertNotNull(success(client.authenticate(request.withPrf(byteArrayOf(1)))).prfOutput).first
            val b = assertNotNull(success(client.authenticate(request.withPrf(byteArrayOf(2)))).prfOutput).first

            assertEquals(32, a1.size)
            assertContentEquals(a1, a2)
            assertFalse(a1.contentEquals(b))
        }

    @Test
    fun test_create_withoutEs256_failsUnsupported() =
        runTest {
            val request =
                """{"challenge":"YQ","rp":{"id":"example.org"},"user":{"id":"dQ","name":"u","displayName":"u"},
                   "pubKeyCredParams":[{"type":"public-key","alg":-257}]}"""

            val result = client.create(PasskeyCreationOptions(request))

            assertIs<PasskeyException.Unsupported>(assertIs<PasskeyResult.Failure>(result).error)
        }

    @Test
    fun test_reset_forgetsCredentials() =
        runTest {
            client.create(PasskeyCreationOptions(relyingParty.beginRegistration(user).optionsJson))

            client.reset()

            assertEquals(0, client.credentials.size)
        }

    @Test
    fun test_create_storesCredentialForRequestRp() =
        runTest {
            val registration = relyingParty.beginRegistration(user)

            val created = success(client.create(PasskeyCreationOptions(registration.optionsJson)))

            val credential = client.credentials.single()
            assertEquals("example.org", credential.rpId)
            assertEquals(created.id, credential.id)
            assertEquals(user.handle, credential.userHandle)
        }

    private fun success(result: PasskeyResult<PasskeyCreationResponse>): PasskeyCreationResponse =
        assertIs<PasskeyResult.Success<PasskeyCreationResponse>>(result).value

    @JvmName("successAssertion")
    private fun success(result: PasskeyResult<PasskeyAuthenticationResponse>): PasskeyAuthenticationResponse =
        assertIs<PasskeyResult.Success<PasskeyAuthenticationResponse>>(result).value
}
