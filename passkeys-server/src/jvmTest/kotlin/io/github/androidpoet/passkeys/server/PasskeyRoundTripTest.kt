package io.github.androidpoet.passkeys.server

import java.nio.ByteBuffer
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

class PasskeyRoundTripTest {
    private val origin = "http://localhost:8080"
    private val credentials = InMemoryPasskeyCredentialStore()
    private var now: Instant = Instant.parse("2026-01-01T00:00:00Z")
    private val clock =
        object : Clock() {
            override fun getZone() = ZoneOffset.UTC

            override fun withZone(zone: java.time.ZoneId) = this

            override fun instant() = now
        }

    private fun relyingParty(
        userVerification: PasskeyUserVerification = PasskeyUserVerification.PREFERRED,
        allowOriginPort: Boolean = false,
        credentialStore: PasskeyCredentialStore = credentials,
    ) = PasskeyRelyingParty(
        config =
            PasskeyServerConfig(
                rpId = "localhost",
                rpName = "test",
                origins = setOf(origin),
                userVerification = userVerification,
                challengeTimeout = 5.minutes,
                allowOriginPort = allowOriginPort,
            ),
        credentials = credentialStore,
        challenges = InMemoryPasskeyChallengeStore(clock = clock),
        clock = clock,
    )

    // base64url("user-123")
    private val userHandle = "dXNlci0xMjM"
    private val alice = PasskeyUser(userHandle, "alice", "Alice")

    private fun PasskeyRelyingParty.register(
        authenticator: SoftwareAuthenticator,
        user: PasskeyUser = alice,
        name: String? = null,
    ): StoredPasskey {
        val registration = beginRegistration(user)
        return finishRegistration(registration.ceremonyId, authenticator.register(registration.optionsJson), name)
    }

    private fun PasskeyRelyingParty.authenticate(
        authenticator: SoftwareAuthenticator,
        username: String? = "alice",
        userVerification: PasskeyUserVerification? = null,
    ): PasskeyAuthenticationOutcome {
        val authentication =
            if (userVerification == null) beginAuthentication(username) else beginAuthentication(username, userVerification)
        return finishAuthentication(authentication.ceremonyId, authenticator.authenticate(authentication.optionsJson, userHandle))
    }

    @Test
    fun register_then_authenticate_endToEnd() {
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin)

        val stored = rp.register(authenticator)

        assertEquals("alice", stored.username)
        assertEquals(userHandle, stored.userHandle)
        assertEquals(1, credentials.findByUsername("alice").size)

        val outcome = rp.authenticate(authenticator)

        assertEquals("alice", outcome.username)
        assertEquals(userHandle, outcome.userHandle)
        assertEquals(stored.credentialId, outcome.credentialId)
        assertTrue(outcome.userVerified)
        // Counter advanced from the stored 0 to the authenticator's reported 1.
        assertEquals(1, outcome.signatureCount)
        assertEquals(1, credentials.find(stored.credentialId, userHandle)?.signatureCount)
    }

    @Test
    fun register_persistsBackupFlags_andAuthenticationReportsThem() {
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin, backupEligible = true, backedUp = true)

        val stored = rp.register(authenticator)
        val outcome = rp.authenticate(authenticator)

        assertTrue(stored.backupEligible)
        assertTrue(stored.backedUp)
        assertTrue(outcome.backupEligible)
        assertTrue(outcome.backedUp)
    }

    @Test
    fun authentication_withTamperedSignature_isRejected() {
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin)
        rp.register(authenticator)

        val authentication = rp.beginAuthentication("alice")
        val response = authenticator.authenticate(authentication.optionsJson, userHandle)
        // Flip the signature's base64url to corrupt it.
        val tampered = response.replace("\"signature\":\"", "\"signature\":\"AA")

        assertFailsWith<PasskeyVerificationException> {
            rp.finishAuthentication(authentication.ceremonyId, tampered)
        }
    }

    @Test
    fun ceremony_fromOriginOnAnotherPort_isRejectedUnlessPortsAreRelaxed() {
        val otherPort = SoftwareAuthenticator("http://localhost:9999")

        assertFailsWith<PasskeyVerificationException> { relyingParty().register(otherPort) }

        val relaxed = relyingParty(allowOriginPort = true, credentialStore = InMemoryPasskeyCredentialStore())
        val registered = relaxed.register(otherPort)
        assertEquals("alice", registered.username)
    }

    @Test
    fun authentication_requiredUserVerification_rejectsResponsesWithoutUvFlag() {
        val rp = relyingParty(userVerification = PasskeyUserVerification.REQUIRED)
        val noUv = SoftwareAuthenticator(origin, userVerified = false)
        // Registration under REQUIRED also needs UV.
        assertFailsWith<PasskeyVerificationException> { rp.register(noUv) }

        val withUv = SoftwareAuthenticator(origin)
        rp.register(withUv)
        assertTrue(rp.authenticate(withUv).userVerified)
    }

    @Test
    fun authentication_preferredUserVerification_acceptsAndReportsMissingUv() {
        val rp = relyingParty()
        val noUv = SoftwareAuthenticator(origin, userVerified = false)
        rp.register(noUv)

        val outcome = rp.authenticate(noUv)

        assertFalse(outcome.userVerified)
        // A per-ceremony step-up can still demand it.
        assertFailsWith<PasskeyVerificationException> {
            rp.authenticate(noUv, userVerification = PasskeyUserVerification.REQUIRED)
        }
    }

    @Test
    fun authentication_withRegressedSignatureCounter_isRejected() {
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin)
        rp.register(authenticator)

        authenticator.signCount = 5
        assertEquals(5, rp.authenticate(authenticator).signatureCount)

        authenticator.signCount = 3
        assertFailsWith<PasskeyVerificationException> { rp.authenticate(authenticator) }
        assertEquals(5, credentials.findByUsername("alice").single().signatureCount)
    }

    @Test
    fun authentication_whenCounterMovedConcurrently_isRejected() {
        // A store whose conditional update always loses the race.
        val racingStore =
            object : PasskeyCredentialStore by credentials {
                override fun recordAssertion(
                    credentialId: String,
                    expectedSignatureCount: Long,
                    signatureCount: Long,
                    backedUp: Boolean,
                    usedAt: Instant,
                ): Boolean = false
            }
        val rp = relyingParty(credentialStore = racingStore)
        val authenticator = SoftwareAuthenticator(origin)
        rp.register(authenticator)

        val failure = assertFailsWith<PasskeyVerificationException> { rp.authenticate(authenticator) }
        assertTrue(failure.message!!.contains("concurrently"), failure.message)
    }

    @Test
    fun finish_afterChallengeTimeout_isRejected() {
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin)
        val registration = rp.beginRegistration(alice)
        val response = authenticator.register(registration.optionsJson)

        now = now.plusSeconds(6 * 60)

        val failure = assertFailsWith<PasskeyVerificationException> { rp.finishRegistration(registration.ceremonyId, response) }
        assertTrue(failure.message!!.contains("expired"), failure.message)
    }

    @Test
    fun finish_withCeremonyOfTheOtherKind_isRejected() {
        val rp = relyingParty()
        val registration = rp.beginRegistration(alice)

        val failure = assertFailsWith<PasskeyVerificationException> { rp.finishAuthentication(registration.ceremonyId, "{}") }
        assertTrue(failure.message!!.contains("not a authentication ceremony"), failure.message)
        // The misused ceremony is consumed either way.
        assertFailsWith<PasskeyVerificationException> { rp.finishRegistration(registration.ceremonyId, "{}") }
    }

    @Test
    fun registration_ofSameCredentialTwice_isRejected() {
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin)
        rp.register(authenticator)

        assertFailsWith<PasskeyVerificationException> { rp.register(authenticator) }
        assertEquals(1, credentials.findByUsername("alice").size)
    }

    @Test
    fun registration_bindingUsernameToSecondHandle_isRejected() {
        val rp = relyingParty()
        rp.register(SoftwareAuthenticator(origin))

        // base64url("user-456")
        val otherHandle = "dXNlci00NTY"
        assertFailsWith<IllegalArgumentException> { rp.beginRegistration(PasskeyUser(otherHandle, "alice", "Alice")) }
        assertFailsWith<IllegalArgumentException> { rp.beginRegistration(PasskeyUser(userHandle, "mallory", "Mallory")) }
        // Same identity may enroll another authenticator.
        rp.register(SoftwareAuthenticator(origin))
        assertEquals(2, credentials.findByUsername("alice").size)
    }

    @Test
    fun response_withoutClientExtensionResults_isRejectedByTheParser() {
        // Documents why every client serializer must emit `clientExtensionResults`,
        // even when empty: the W3C JSON shape requires the member.
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin, includeExtensionResults = false)

        assertFailsWith<PasskeyVerificationException> { rp.register(authenticator) }
    }

    @Test
    fun register_withNameAndAaguid_recordsThemWithCreationTime() {
        val rp = relyingParty()
        // Google Password Manager's published AAGUID.
        val aaguid = UUID.fromString("EA9B8D66-4D01-1D21-3CE4-B6B48CB575D4")
        val aaguidBytes =
            ByteBuffer
                .allocate(16)
                .putLong(aaguid.mostSignificantBits)
                .putLong(aaguid.leastSignificantBits)
                .array()

        val stored = rp.register(SoftwareAuthenticator(origin, aaguid = aaguidBytes), name = "  Work laptop  ")

        assertEquals("Work laptop", stored.name)
        assertEquals("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4", stored.aaguid)
        assertEquals(now, stored.createdAt)
        assertNull(stored.lastUsedAt)
        assertEquals(stored.aaguid, credentials.find(stored.credentialId, userHandle)?.aaguid)
    }

    @Test
    fun register_withZeroAaguidAndNoName_storesNulls() {
        val rp = relyingParty()

        val stored = rp.register(SoftwareAuthenticator(origin), name = "   ")

        assertNull(stored.name)
        assertNull(stored.aaguid)
    }

    @Test
    fun register_withInvalidName_isRejectedBeforeTheCeremonyIsConsumed() {
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin)
        val registration = rp.beginRegistration(alice)
        val response = authenticator.register(registration.optionsJson)

        assertFailsWith<IllegalArgumentException> { rp.finishRegistration(registration.ceremonyId, response, "a".repeat(65)) }
        assertFailsWith<IllegalArgumentException> { rp.finishRegistration(registration.ceremonyId, response, "Work\u0007laptop") }

        val stored = rp.finishRegistration(registration.ceremonyId, response, "a".repeat(64))
        assertEquals(64, stored.name?.length)
    }

    @Test
    fun authenticate_recordsLastUsedAt() {
        val rp = relyingParty()
        val authenticator = SoftwareAuthenticator(origin)
        val stored = rp.register(authenticator)
        now = now.plusSeconds(3600)

        rp.authenticate(authenticator)

        assertEquals(now, credentials.find(stored.credentialId, userHandle)?.lastUsedAt)
    }

    @Test
    fun listPasskeys_returnsOnlyThatUsersPasskeysOldestFirst() {
        val rp = relyingParty()
        val first = rp.register(SoftwareAuthenticator(origin), name = "First")
        now = now.plusSeconds(60)
        val second = rp.register(SoftwareAuthenticator(origin), name = "Second")
        // base64url("user-456")
        val bob = PasskeyUser("dXNlci00NTY", "bob", "Bob")
        rp.register(SoftwareAuthenticator(origin), user = bob)

        val listed = rp.listPasskeys(userHandle)

        assertEquals(listOf(first.credentialId, second.credentialId), listed.map { it.credentialId })
        assertEquals(1, rp.listPasskeys(bob.handle).size)
        assertTrue(rp.listPasskeys("dW5rbm93bg").isEmpty())
    }

    @Test
    fun renamePasskey_trimsClearsAndValidates() {
        val rp = relyingParty()
        val stored = rp.register(SoftwareAuthenticator(origin), name = "Old")

        assertTrue(rp.renamePasskey(userHandle, stored.credentialId, "  New name "))
        assertEquals("New name", rp.listPasskeys(userHandle).single().name)
        assertTrue(rp.renamePasskey(userHandle, stored.credentialId, " "))
        assertNull(rp.listPasskeys(userHandle).single().name)
        assertFailsWith<IllegalArgumentException> { rp.renamePasskey(userHandle, stored.credentialId, "x".repeat(65)) }
        assertFailsWith<IllegalArgumentException> { rp.renamePasskey(userHandle, stored.credentialId, "line\nbreak") }
        assertFalse(rp.renamePasskey(userHandle, "unknown", "Name"))
    }

    @Test
    fun renameAndDelete_ofAnotherUsersPasskey_areRefused() {
        val rp = relyingParty()
        val alicePasskey = rp.register(SoftwareAuthenticator(origin), name = "Alice's phone")
        // base64url("user-456")
        val bobHandle = "dXNlci00NTY"
        rp.register(SoftwareAuthenticator(origin), user = PasskeyUser(bobHandle, "bob", "Bob"))

        assertFalse(rp.renamePasskey(bobHandle, alicePasskey.credentialId, "Mine now"))
        assertFalse(rp.deletePasskey(bobHandle, alicePasskey.credentialId))

        assertEquals("Alice's phone", rp.listPasskeys(userHandle).single().name)
        assertTrue(rp.deletePasskey(userHandle, alicePasskey.credentialId))
        assertTrue(rp.listPasskeys(userHandle).isEmpty())
        assertEquals(1, rp.listPasskeys(bobHandle).size)
    }
}
