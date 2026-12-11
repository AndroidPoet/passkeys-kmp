package io.github.androidpoet.passkeys.ktor

import io.github.androidpoet.passkeys.PasskeyException
import io.github.androidpoet.passkeys.PasskeyResult
import io.github.androidpoet.passkeys.models.PasskeyAuthenticationOptions
import io.github.androidpoet.passkeys.testing.FakePasskeyClient
import io.github.androidpoet.passkeys.testing.FakePasskeyResponses
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.TextContent
import io.ktor.http.headersOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PasskeyServerTest {
    private val requests = mutableListOf<HttpRequestData>()

    private fun server(
        expectSuccess: Boolean = false,
        handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData,
    ): PasskeyServer {
        val engine =
            MockEngine { request ->
                requests += request
                handler(request)
            }
        return PasskeyServer(HttpClient(engine) { this.expectSuccess = expectSuccess }, "https://example.org/passkeys/")
    }

    @Test
    fun test_signIn_success_beginsRunsCeremonyAndFinishes() =
        runTest {
            val server =
                server { request ->
                    when (request.url.encodedPath) {
                        "/passkeys/login/begin" -> json(BEGIN_SIGN_IN)
                        "/passkeys/login/finish" -> json(SIGN_IN_OUTCOME)
                        else -> error("unexpected ${request.url}")
                    }
                }
            val client = FakePasskeyClient()

            val result = server.signIn(client)

            val signIn = assertIs<PasskeyServerResult.Success<PasskeySignIn>>(result).value
            assertEquals("ada", signIn.username)
            assertTrue(signIn.userVerified)
            assertEquals("""{"publicKey":{"challenge":"c2lnbg","rpId":"example.org"}}""", client.authenticateRequests.single().requestJson)
            val finish = body(requests[1])
            assertEquals("ceremony-1", finish["ceremonyId"]!!.jsonPrimitive.content)
            assertEquals(FakePasskeyResponses.CREDENTIAL_ID, finish["response"]!!.jsonObject["id"]!!.jsonPrimitive.content)
        }

    @Test
    fun test_signIn_ceremonyCanceled_doesNotCallFinish() =
        runTest {
            val server = server { json(BEGIN_SIGN_IN) }
            val client = FakePasskeyClient().apply { authenticateResult = PasskeyResult.Failure(PasskeyException.UserCanceled()) }

            val result = server.signIn(client)

            assertIs<PasskeyException.UserCanceled>(assertIs<PasskeyServerResult.CeremonyFailure>(result).error)
            assertEquals(1, requests.size)
        }

    @Test
    fun test_register_sendsUsernameAndPasskeyName() =
        runTest {
            val server =
                server { request ->
                    when (request.url.encodedPath) {
                        "/passkeys/register/begin" -> json(BEGIN_REGISTRATION)
                        else -> json(REGISTRATION_OUTCOME)
                    }
                }

            val result = server.register(FakePasskeyClient(), "ada", displayName = "Ada L", passkeyName = "Laptop")

            val registered = assertIs<PasskeyServerResult.Success<RegisteredPasskey>>(result).value
            assertEquals("Laptop", registered.name)
            assertEquals("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4", registered.aaguid)
            assertEquals("""{"name":"ada","displayName":"Ada L"}""", body(requests[0]).toString())
            assertEquals("Laptop", body(requests[1])["name"]!!.jsonPrimitive.content)
        }

    @Test
    fun test_finishSignIn_stripsPrfResults() =
        runTest {
            val server = server { json(SIGN_IN_OUTCOME) }
            val pending = PendingPasskeySignIn("ceremony-1", PasskeyAuthenticationOptions("{}"))
            val response =
                FakePasskeyResponses.assertion("""{"challenge":"YQ","rpId":"example.org","extensions":{"prf":{"eval":{"first":"AQ"}}}}""")

            server.finishSignIn(pending, response)

            val sent = body(requests.single())["response"]!!.jsonObject["clientExtensionResults"]!!.jsonObject
            assertTrue("results" in response.rawJson)
            assertFalse("results" in sent.toString())
        }

    @Test
    fun test_beginSignIn_serverError_returnsStatusAndMessage() =
        runTest {
            val server = server { json("""{"error":"unknown user"}""", HttpStatusCode.BadRequest) }

            val result = server.beginSignIn("ada")

            val failure = assertIs<PasskeyServerResult.ServerFailure>(result)
            assertEquals(400, failure.status)
            assertEquals("unknown user", failure.message)
        }

    @Test
    fun test_beginSignIn_expectSuccessClient_stillReturnsServerFailure() =
        runTest {
            val server = server(expectSuccess = true) { respond("nope", HttpStatusCode.Forbidden) }

            val result = server.beginSignIn()

            val failure = assertIs<PasskeyServerResult.ServerFailure>(result)
            assertEquals(403, failure.status)
            assertEquals("nope", failure.message)
        }

    @Test
    fun test_beginSignIn_networkError_returnsNullStatus() =
        runTest {
            val server = server { throw IllegalStateException("connection refused") }

            val result = server.beginSignIn()

            val failure = assertIs<PasskeyServerResult.ServerFailure>(result)
            assertNull(failure.status)
            assertTrue("connection refused" in failure.message)
        }

    @Test
    fun test_beginSignIn_malformedSuccessBody_returnsServerFailure() =
        runTest {
            val server = server { json("""{"ceremonyId":"x"}""") }

            val result = server.beginSignIn()

            assertNull(assertIs<PasskeyServerResult.ServerFailure>(result).status)
        }

    @Test
    fun test_passkeys_parsesList() =
        runTest {
            val server = server { json("""{"passkeys":[$ITEM]}""") }

            val result = server.passkeys()

            val passkey = assertIs<PasskeyServerResult.Success<List<ServerPasskey>>>(result).value.single()
            assertEquals("Y3JlZC0x", passkey.credentialId)
            assertNull(passkey.lastUsedAt)
            assertEquals(listOf("internal", "hybrid"), passkey.transports)
            assertEquals(HttpMethod.Get, requests.single().method)
            assertEquals("/passkeys/credentials", requests.single().url.encodedPath)
        }

    @Test
    fun test_rename_patchesCredentialWithName() =
        runTest {
            val server = server { json(ITEM) }

            val result = server.rename("Y3JlZC0x", "Work phone")

            assertIs<PasskeyServerResult.Success<ServerPasskey>>(result)
            assertEquals(HttpMethod.Patch, requests.single().method)
            assertEquals("/passkeys/credentials/Y3JlZC0x", requests.single().url.encodedPath)
            assertEquals("""{"name":"Work phone"}""", body(requests.single()).toString())
        }

    @Test
    fun test_delete_noContent_succeeds_notFound_fails() =
        runTest {
            var status = HttpStatusCode.NoContent
            val server = server { respond("", status) }

            val deleted = server.delete("Y3JlZC0x")
            status = HttpStatusCode.NotFound
            val missing = server.delete("Y3JlZC0x")

            assertIs<PasskeyServerResult.Success<Unit>>(deleted)
            assertEquals(404, assertIs<PasskeyServerResult.ServerFailure>(missing).status)
            assertEquals(HttpMethod.Delete, requests.first().method)
        }

    private fun MockRequestHandleScope.json(
        content: String,
        status: HttpStatusCode = HttpStatusCode.OK,
    ) = respond(content, status, headersOf(HttpHeaders.ContentType, "application/json"))

    private fun body(request: HttpRequestData): JsonObject =
        Json.parseToJsonElement((request.body as TextContent).text).jsonObject

    private companion object {
        const val BEGIN_SIGN_IN = """{"ceremonyId":"ceremony-1","publicKey":{"challenge":"c2lnbg","rpId":"example.org"}}"""
        const val BEGIN_REGISTRATION =
            """{"ceremonyId":"ceremony-2","publicKey":{"challenge":"cmVn","rp":{"id":"example.org","name":"Example"},
               "user":{"id":"dXNlcg","name":"ada","displayName":"Ada L"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}"""
        const val SIGN_IN_OUTCOME =
            """{"username":"ada","userHandle":"dXNlcg","credentialId":"Y3JlZC0x","signatureCount":3,
               "userVerified":true,"backupEligible":true,"backedUp":true}"""
        const val REGISTRATION_OUTCOME =
            """{"credentialId":"Y3JlZC0x","userHandle":"dXNlcg","username":"ada","signatureCount":0,"backupEligible":true,
               "backedUp":true,"name":"Laptop","aaguid":"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4","createdAt":"2026-12-11T08:00:00Z"}"""
        const val ITEM =
            """{"credentialId":"Y3JlZC0x","name":"Laptop","aaguid":null,"createdAt":"2026-12-11T08:00:00Z",
               "lastUsedAt":null,"backupEligible":false,"backedUp":false,"transports":["internal","hybrid"]}"""
    }
}
