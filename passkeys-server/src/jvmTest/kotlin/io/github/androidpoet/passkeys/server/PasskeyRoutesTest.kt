package io.github.androidpoet.passkeys.server

import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.patch
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PasskeyRoutesTest {
    private val origin = "http://localhost:8080"
    private val credentials = InMemoryPasskeyCredentialStore()
    private var now: Instant = Instant.parse("2026-01-01T00:00:00Z")
    private val clock =
        object : Clock() {
            override fun getZone() = ZoneOffset.UTC

            override fun withZone(zone: java.time.ZoneId) = this

            override fun instant() = now
        }

    private fun relyingParty() =
        PasskeyRelyingParty(
            config =
                PasskeyServerConfig(
                    rpId = "localhost",
                    rpName = "test",
                    origins = setOf(origin),
                ),
            credentials = credentials,
            challenges = InMemoryPasskeyChallengeStore(),
            clock = clock,
        )

    private fun ApplicationTestBuilder.mountRoutes(enrollment: PasskeyEnrollmentPolicy = newAccountsOnlyEnrollment(credentials)) {
        application { routing { passkeyRoutes(relyingParty(), enrollment) } }
    }

    private suspend fun ApplicationTestBuilder.postJson(path: String, body: String) =
        client.post(path) {
            contentType(ContentType.Application.Json)
            setBody(body)
        }

    /** Mounts the ceremony and management routes on one relying party; [SESSION_HEADER] stands in for the app's session. */
    private fun ApplicationTestBuilder.mountWithManagement() {
        val rp = relyingParty()
        application {
            routing {
                passkeyRoutes(rp, newAccountsOnlyEnrollment(credentials))
                passkeyManagementRoutes(rp, currentUserHandle = { it.request.headers[SESSION_HEADER] })
            }
        }
    }

    private suspend fun ApplicationTestBuilder.listAs(userHandle: String?) =
        client.get("/passkeys/credentials") { userHandle?.let { header(SESSION_HEADER, it) } }

    private suspend fun ApplicationTestBuilder.renameAs(userHandle: String?, credentialId: String, body: String) =
        client.patch("/passkeys/credentials/$credentialId") {
            userHandle?.let { header(SESSION_HEADER, it) }
            contentType(ContentType.Application.Json)
            setBody(body)
        }

    private suspend fun ApplicationTestBuilder.deleteAs(userHandle: String?, credentialId: String) =
        client.delete("/passkeys/credentials/$credentialId") { userHandle?.let { header(SESSION_HEADER, it) } }

    /** Registers [authenticator] for [username] over HTTP; [nameJson] is the raw JSON `name` member, if any. */
    private suspend fun ApplicationTestBuilder.registerOverHttp(
        authenticator: SoftwareAuthenticator,
        username: String,
        nameJson: String? = null,
    ): JsonObject {
        val begin = postJson("/passkeys/register/begin", """{"name":"$username"}""").json()
        val response = authenticator.register(begin.toString())
        val name = nameJson?.let { ""","name":$it""" }.orEmpty()
        val finish = postJson("/passkeys/register/finish", """{"ceremonyId":"${begin.string("ceremonyId")}","response":$response$name}""")
        assertEquals(HttpStatusCode.OK, finish.status, finish.bodyAsText())
        return finish.json()
    }

    private suspend fun ApplicationTestBuilder.loginOverHttp(authenticator: SoftwareAuthenticator, username: String, userHandle: String) {
        val begin = postJson("/passkeys/login/begin", """{"username":"$username"}""").json()
        val response = authenticator.authenticate(begin.toString(), userHandle)
        val finish = postJson("/passkeys/login/finish", """{"ceremonyId":"${begin.string("ceremonyId")}","response":$response}""")
        assertEquals(HttpStatusCode.OK, finish.status, finish.bodyAsText())
    }

    private suspend fun HttpResponse.json(): JsonObject = Json.parseToJsonElement(bodyAsText()).jsonObject

    private suspend fun HttpResponse.passkeys(): List<JsonObject> = json().getValue("passkeys").jsonArray.map { it.jsonObject }

    private fun JsonObject.string(key: String): String = getValue(key).jsonPrimitive.content

    @Test
    fun registerBegin_returnsCeremonyIdAndOptions() =
        testApplication {
            mountRoutes()

            val response = postJson("/passkeys/register/begin", """{"name":"alice","displayName":"Alice"}""")

            assertEquals(HttpStatusCode.OK, response.status)
            val body = response.bodyAsText()
            assertTrue(body.contains("\"ceremonyId\""), body)
            assertTrue(body.contains("\"publicKey\""), body)
            assertTrue(body.contains("\"challenge\""), body)
        }

    @Test
    fun registerBegin_ignoresClientSuppliedHandle_andUsesThePolicy() =
        testApplication {
            // base64url("server-chosen")
            val serverHandle = "c2VydmVyLWNob3Nlbg"
            mountRoutes(enrollment = PasskeyEnrollmentPolicy { _, request -> PasskeyUser(serverHandle, request.name, "Who Cares") })

            val response = postJson("/passkeys/register/begin", """{"handle":"YXR0YWNrZXI","name":"alice"}""")

            assertEquals(HttpStatusCode.OK, response.status)
            val body = response.bodyAsText()
            assertTrue(body.contains("\"id\":\"$serverHandle\""), body)
            assertFalse(body.contains("YXR0YWNrZXI"), body)
        }

    @Test
    fun registerBegin_whenEnrollmentRefused_returns403() =
        testApplication {
            mountRoutes(enrollment = PasskeyEnrollmentPolicy { _, _ -> null })

            val response = postJson("/passkeys/register/begin", """{"name":"alice"}""")

            assertEquals(HttpStatusCode.Forbidden, response.status)
            assertTrue(response.bodyAsText().contains("\"error\""))
        }

    @Test
    fun registerBegin_newAccountsOnly_refusesExistingNames() =
        testApplication {
            credentials.save(
                StoredPasskey(credentialId = "cred1", userHandle = "aGFuZGxl", username = "alice", publicKeyCose = "k", signatureCount = 0),
            )
            mountRoutes()

            assertEquals(HttpStatusCode.Forbidden, postJson("/passkeys/register/begin", """{"name":"alice"}""").status)
            assertEquals(HttpStatusCode.OK, postJson("/passkeys/register/begin", """{"name":"bob"}""").status)
        }

    @Test
    fun loginBegin_usernameless_returnsOptions() =
        testApplication {
            mountRoutes()

            val response = postJson("/passkeys/login/begin", """{}""")

            assertEquals(HttpStatusCode.OK, response.status)
            assertTrue(response.bodyAsText().contains("\"ceremonyId\""))
        }

    @Test
    fun loginBegin_nonStringUsername_returns400InsteadOfUsernamelessLogin() =
        testApplication {
            mountRoutes()

            val response = postJson("/passkeys/login/begin", """{"username":42}""")

            assertEquals(HttpStatusCode.BadRequest, response.status)
        }

    @Test
    fun registerFinish_unknownCeremony_returns400() =
        testApplication {
            mountRoutes()

            val response = postJson("/passkeys/register/finish", """{"ceremonyId":"nope","response":{"id":"x"}}""")

            assertEquals(HttpStatusCode.BadRequest, response.status)
            assertTrue(response.bodyAsText().contains("\"error\""))
        }

    @Test
    fun registerBegin_missingField_returns400() =
        testApplication {
            mountRoutes()

            val response = postJson("/passkeys/register/begin", """{"displayName":"Alice"}""")

            assertEquals(HttpStatusCode.BadRequest, response.status)
        }

    @Test
    fun anyRoute_oversizedBody_returns413() =
        testApplication {
            mountRoutes()
            val padding = "x".repeat(70 * 1024)

            val response = postJson("/passkeys/login/finish", """{"ceremonyId":"$padding","response":{}}""")

            assertEquals(HttpStatusCode.PayloadTooLarge, response.status)
        }

    @Test
    fun registerFinish_returnsNameAndDisplayMetadata() =
        testApplication {
            mountWithManagement()

            val registered = registerOverHttp(SoftwareAuthenticator(origin), "alice", nameJson = "\"Work laptop\"")

            assertEquals(
                setOf(
                    "credentialId",
                    "userHandle",
                    "username",
                    "signatureCount",
                    "backupEligible",
                    "backedUp",
                    "name",
                    "aaguid",
                    "createdAt",
                ),
                registered.keys,
            )
            assertEquals("alice", registered.string("username"))
            assertEquals("Work laptop", registered.string("name"))
            assertEquals(JsonNull, registered["aaguid"])
            assertEquals("2026-01-01T00:00:00Z", registered.string("createdAt"))
        }

    @Test
    fun registerFinish_withNullName_returnsNullName() =
        testApplication {
            mountWithManagement()

            val registered = registerOverHttp(SoftwareAuthenticator(origin), "alice", nameJson = "null")

            assertEquals(JsonNull, registered["name"])
        }

    @Test
    fun registerFinish_invalidName_returns400AndKeepsTheCeremony() =
        testApplication {
            mountWithManagement()
            val begin = postJson("/passkeys/register/begin", """{"name":"alice"}""").json()
            val response = SoftwareAuthenticator(origin).register(begin.toString())
            val ceremonyId = begin.string("ceremonyId")

            val nonString = postJson("/passkeys/register/finish", """{"ceremonyId":"$ceremonyId","response":$response,"name":42}""")
            val controlChar = postJson("/passkeys/register/finish", """{"ceremonyId":"$ceremonyId","response":$response,"name":"a\u0000b"}""")
            val valid = postJson("/passkeys/register/finish", """{"ceremonyId":"$ceremonyId","response":$response,"name":"Phone"}""")

            assertEquals(HttpStatusCode.BadRequest, nonString.status)
            assertEquals(HttpStatusCode.BadRequest, controlChar.status)
            assertEquals(HttpStatusCode.OK, valid.status)
            assertEquals("Phone", valid.json().string("name"))
        }

    @Test
    fun management_roundTrip_listLoginRenameDelete() =
        testApplication {
            mountWithManagement()
            val authenticator = SoftwareAuthenticator(origin)
            val registered = registerOverHttp(authenticator, "alice", nameJson = "\"Work laptop\"")
            val handle = registered.string("userHandle")
            val credentialId = registered.string("credentialId")

            val listed = listAs(handle)
            assertEquals(HttpStatusCode.OK, listed.status)
            val item = listed.passkeys().single()
            assertEquals(
                setOf("credentialId", "name", "aaguid", "createdAt", "lastUsedAt", "backupEligible", "backedUp", "transports"),
                item.keys,
            )
            assertEquals(credentialId, item.string("credentialId"))
            assertEquals("Work laptop", item.string("name"))
            assertEquals("2026-01-01T00:00:00Z", item.string("createdAt"))
            assertEquals(JsonNull, item["lastUsedAt"])
            assertEquals(JsonNull, item["aaguid"])
            assertTrue(item.getValue("transports").jsonArray.isEmpty())

            now = now.plusSeconds(3600)
            loginOverHttp(authenticator, "alice", handle)
            assertEquals("2026-01-01T01:00:00Z", listAs(handle).passkeys().single().string("lastUsedAt"))

            val renamed = renameAs(handle, credentialId, """{"name":"  Phone  "}""")
            assertEquals(HttpStatusCode.OK, renamed.status)
            assertEquals("Phone", renamed.json().string("name"))
            val cleared = renameAs(handle, credentialId, """{"name":null}""")
            assertEquals(HttpStatusCode.OK, cleared.status)
            assertEquals(JsonNull, cleared.json()["name"])

            val deleted = deleteAs(handle, credentialId)
            assertEquals(HttpStatusCode.NoContent, deleted.status)
            assertEquals("", deleted.bodyAsText())
            assertEquals("""{"passkeys":[]}""", listAs(handle).bodyAsText())
        }

    @Test
    fun management_withoutSession_returns401() =
        testApplication {
            mountWithManagement()
            val credentialId = registerOverHttp(SoftwareAuthenticator(origin), "alice").string("credentialId")

            val responses = listOf(listAs(null), renameAs(null, credentialId, """{"name":"x"}"""), deleteAs(null, credentialId))

            responses.forEach { response ->
                assertEquals(HttpStatusCode.Unauthorized, response.status)
                assertEquals("""{"error":"not signed in"}""", response.bodyAsText())
            }
        }

    @Test
    fun management_unknownPasskey_returns404() =
        testApplication {
            mountWithManagement()
            val handle = registerOverHttp(SoftwareAuthenticator(origin), "alice").string("userHandle")

            val renamed = renameAs(handle, "bm8tc3VjaC1jcmVk", """{"name":"x"}""")
            val deleted = deleteAs(handle, "bm8tc3VjaC1jcmVk")

            assertEquals(HttpStatusCode.NotFound, renamed.status)
            assertTrue(renamed.bodyAsText().contains("\"error\""))
            assertEquals(HttpStatusCode.NotFound, deleted.status)
            assertTrue(deleted.bodyAsText().contains("\"error\""))
        }

    @Test
    fun management_otherUsersPasskey_cannotBeRenamedOrDeleted() =
        testApplication {
            mountWithManagement()
            val alice = registerOverHttp(SoftwareAuthenticator(origin), "alice", nameJson = "\"Alice's phone\"")
            val bobHandle = registerOverHttp(SoftwareAuthenticator(origin), "bob").string("userHandle")
            val aliceCredential = alice.string("credentialId")

            val renamed = renameAs(bobHandle, aliceCredential, """{"name":"Mine now"}""")
            val deleted = deleteAs(bobHandle, aliceCredential)

            assertEquals(HttpStatusCode.NotFound, renamed.status)
            assertEquals(HttpStatusCode.NotFound, deleted.status)
            assertEquals("Alice's phone", listAs(alice.string("userHandle")).passkeys().single().string("name"))
            assertFalse(listAs(bobHandle).passkeys().any { it.string("credentialId") == aliceCredential })
        }

    @Test
    fun managementPatch_badNameOrBody_returns400() =
        testApplication {
            mountWithManagement()
            val registered = registerOverHttp(SoftwareAuthenticator(origin), "alice", nameJson = "\"Phone\"")
            val handle = registered.string("userHandle")
            val credentialId = registered.string("credentialId")
            val badBodies =
                listOf(
                    """{"name":42}""",
                    // `name` is required: an absent field is not an explicit null.
                    """{}""",
                    """{"name":"${"x".repeat(65)}"}""",
                    """{"name":"tab\tinside"}""",
                    """not json""",
                    """["name"]""",
                )

            badBodies.forEach { body ->
                val response = renameAs(handle, credentialId, body)

                assertEquals(HttpStatusCode.BadRequest, response.status, body)
                assertTrue(response.bodyAsText().contains("\"error\""), body)
            }
            assertEquals("Phone", listAs(handle).passkeys().single().string("name"))
        }

    @Test
    fun managementPatch_oversizedBody_returns413() =
        testApplication {
            mountWithManagement()
            val registered = registerOverHttp(SoftwareAuthenticator(origin), "alice")
            val body = """{"name":"${"x".repeat(70 * 1024)}"}"""

            val response = renameAs(registered.string("userHandle"), registered.string("credentialId"), body)

            assertEquals(HttpStatusCode.PayloadTooLarge, response.status)
        }

    private companion object {
        const val SESSION_HEADER = "X-Test-User-Handle"
    }
}
