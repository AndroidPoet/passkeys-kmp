package io.github.androidpoet.passkeys.ktor

import io.github.androidpoet.passkeys.server.InMemoryPasskeyChallengeStore
import io.github.androidpoet.passkeys.server.InMemoryPasskeyCredentialStore
import io.github.androidpoet.passkeys.server.PasskeyRelyingParty
import io.github.androidpoet.passkeys.server.PasskeyServerConfig
import io.github.androidpoet.passkeys.server.newAccountsOnlyEnrollment
import io.github.androidpoet.passkeys.server.passkeyManagementRoutes
import io.github.androidpoet.passkeys.server.passkeyRoutes
import io.github.androidpoet.passkeys.testing.SoftwarePasskeyClient
import io.ktor.client.plugins.defaultRequest
import io.ktor.client.request.header
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/**
 * The whole stack with nothing faked but the authenticator: this module's
 * client against passkeys-server's real routes, with signatures a real
 * WebAuthn verifier checks.
 */
class PasskeyServerEndToEndTest {
    private val credentials = InMemoryPasskeyCredentialStore()
    private val relyingParty =
        PasskeyRelyingParty(
            config = PasskeyServerConfig(rpId = "example.org", rpName = "Example", origins = setOf("https://example.org")),
            credentials = credentials,
            challenges = InMemoryPasskeyChallengeStore(),
        )
    private val authenticator = SoftwarePasskeyClient(origin = "https://example.org")

    private fun ApplicationTestBuilder.mountRoutes() {
        application {
            routing {
                passkeyRoutes(relyingParty, newAccountsOnlyEnrollment(credentials))
                // The test's "session": the user handle travels in a header.
                passkeyManagementRoutes(relyingParty, currentUserHandle = { it.request.headers[SESSION_HEADER] })
            }
        }
    }

    private fun ApplicationTestBuilder.passkeyServer(userHandle: String? = null): PasskeyServer {
        val http =
            createClient {
                defaultRequest { userHandle?.let { header(SESSION_HEADER, it) } }
            }
        return PasskeyServer(http, "/passkeys")
    }

    @Test
    fun test_registerSignInAndManage_roundTripAgainstRealServer() =
        testApplication {
            mountRoutes()

            val registered = assertIs<PasskeyServerResult.Success<RegisteredPasskey>>(passkeyServer().register(authenticator, "ada", passkeyName = "Laptop")).value
            val signedIn = assertIs<PasskeyServerResult.Success<PasskeySignIn>>(passkeyServer().signIn(authenticator)).value
            val session = passkeyServer(signedIn.userHandle)
            val listed = assertIs<PasskeyServerResult.Success<List<ServerPasskey>>>(session.passkeys()).value
            val renamed = assertIs<PasskeyServerResult.Success<ServerPasskey>>(session.rename(registered.credentialId, "Desk")).value
            val deleted = session.delete(registered.credentialId)
            val afterDelete = assertIs<PasskeyServerResult.Success<List<ServerPasskey>>>(session.passkeys()).value

            assertEquals("Laptop", registered.name)
            assertNull(registered.aaguid)
            assertEquals("ada", signedIn.username)
            assertEquals(registered.credentialId, signedIn.credentialId)
            assertEquals(listOf(registered.credentialId), listed.map { it.credentialId })
            assertEquals("Desk", renamed.name)
            assertEquals(signedIn.credentialId, listed.single().credentialId)
            assertIs<PasskeyServerResult.Success<Unit>>(deleted)
            assertEquals(emptyList(), afterDelete)
        }

    @Test
    fun test_passkeys_withoutSession_isUnauthorized() =
        testApplication {
            mountRoutes()

            val result = passkeyServer().passkeys()

            val failure = assertIs<PasskeyServerResult.ServerFailure>(result)
            assertEquals(401, failure.status)
            assertEquals("not signed in", failure.message)
        }

    @Test
    fun test_register_takenUsername_isForbidden() =
        testApplication {
            mountRoutes()
            passkeyServer().register(authenticator, "ada")

            val result = passkeyServer().register(SoftwarePasskeyClient(origin = "https://example.org"), "ada")

            assertEquals(403, assertIs<PasskeyServerResult.ServerFailure>(result).status)
        }

    @Test
    fun test_register_wrongOrigin_isRejectedByVerifier() =
        testApplication {
            mountRoutes()
            val phishing = SoftwarePasskeyClient(origin = "https://evil.example")

            val result = passkeyServer().register(phishing, "grace")

            assertEquals(400, assertIs<PasskeyServerResult.ServerFailure>(result).status)
        }

    private companion object {
        const val SESSION_HEADER = "X-Test-User"
    }
}
