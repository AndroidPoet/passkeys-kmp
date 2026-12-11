package io.github.androidpoet.passkeys.server

import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

class PasskeyStorageTest {
    private val usedAt = Instant.parse("2026-01-01T00:00:00Z")

    private fun passkey(id: String, handle: String = "h1", user: String = "alice", count: Long = 0) =
        StoredPasskey(
            credentialId = id,
            userHandle = handle,
            username = user,
            publicKeyCose = "cose-$id",
            signatureCount = count,
        )

    @Test
    fun credentialStore_saveLookupAndResolve() {
        val store = InMemoryPasskeyCredentialStore()
        store.save(passkey("cred1"))

        assertEquals(1, store.findByUsername("alice").size)
        assertTrue(store.findByUsername("bob").isEmpty())
        assertEquals("cred1", store.findByCredentialId("cred1").single().credentialId)
        assertEquals("alice", store.find("cred1", "h1")?.username)
        assertNull(store.find("cred1", "wrong-handle"))
        assertEquals("h1", store.userHandleForUsername("alice"))
        assertEquals("alice", store.usernameForUserHandle("h1"))
        assertNull(store.userHandleForUsername("nobody"))
    }

    @Test
    fun credentialStore_saveIsInsertOnly() {
        val store = InMemoryPasskeyCredentialStore()
        store.save(passkey("cred1"))

        assertFailsWith<IllegalStateException> { store.save(passkey("cred1", user = "mallory")) }
        assertEquals("alice", store.findByCredentialId("cred1").single().username)
    }

    @Test
    fun credentialStore_recordAssertionIsCompareAndSet() {
        val store = InMemoryPasskeyCredentialStore()
        store.save(passkey("cred1", count = 1))

        assertTrue(store.recordAssertion("cred1", expectedSignatureCount = 1, signatureCount = 9, backedUp = true, usedAt = usedAt))
        val updated = store.find("cred1", "h1")!!
        assertEquals(9, updated.signatureCount)
        assertTrue(updated.backedUp)
        assertEquals(usedAt, updated.lastUsedAt)

        // Stale expectation (a concurrent assertion already moved the counter) is refused.
        val later = usedAt.plusSeconds(60)
        assertFalse(store.recordAssertion("cred1", expectedSignatureCount = 1, signatureCount = 10, backedUp = false, usedAt = later))
        assertEquals(9, store.find("cred1", "h1")?.signatureCount)
        assertEquals(usedAt, store.find("cred1", "h1")?.lastUsedAt)
        // Unknown credentials are refused too.
        assertFalse(store.recordAssertion("missing", expectedSignatureCount = 0, signatureCount = 5, backedUp = false, usedAt = later))
    }

    @Test
    fun credentialStore_renameAndDeleteActOnlyForTheOwner() {
        val store = InMemoryPasskeyCredentialStore()
        store.save(passkey("cred1"))

        assertFalse(store.rename("cred1", "someone-else", "Stolen"))
        assertFalse(store.delete("cred1", "someone-else"))
        assertFalse(store.rename("missing", "h1", "Nope"))
        assertFalse(store.delete("missing", "h1"))
        assertNull(store.find("cred1", "h1")?.name)

        assertTrue(store.rename("cred1", "h1", "Work laptop"))
        assertEquals("Work laptop", store.find("cred1", "h1")?.name)
        assertTrue(store.rename("cred1", "h1", null))
        assertNull(store.find("cred1", "h1")?.name)

        assertTrue(store.delete("cred1", "h1"))
        assertTrue(store.findByCredentialId("cred1").isEmpty())
        assertFalse(store.delete("cred1", "h1"))
    }

    @Test
    fun credentialStore_updatesKeepEveryOtherField() {
        val store = InMemoryPasskeyCredentialStore()
        val createdAt = Instant.parse("2025-06-01T12:00:00Z")
        store.save(
            StoredPasskey(
                credentialId = "cred1",
                userHandle = "h1",
                username = "alice",
                publicKeyCose = "cose",
                signatureCount = 3,
                backupEligible = true,
                backedUp = false,
                transports = setOf("internal", "hybrid"),
                name = "Phone",
                aaguid = "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
                createdAt = createdAt,
            ),
        )

        store.recordAssertion("cred1", expectedSignatureCount = 3, signatureCount = 4, backedUp = true, usedAt = usedAt)
        store.rename("cred1", "h1", "Pixel")

        val stored = store.find("cred1", "h1")!!
        assertEquals("alice", stored.username)
        assertEquals("cose", stored.publicKeyCose)
        assertEquals(4, stored.signatureCount)
        assertTrue(stored.backupEligible)
        assertTrue(stored.backedUp)
        assertEquals(setOf("internal", "hybrid"), stored.transports)
        assertEquals("Pixel", stored.name)
        assertEquals("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4", stored.aaguid)
        assertEquals(createdAt, stored.createdAt)
        assertEquals(usedAt, stored.lastUsedAt)
    }

    @Test
    fun challengeStore_isSingleUse() {
        val store = InMemoryPasskeyChallengeStore()
        store.put("c1", "payload")

        assertEquals("payload", store.take("c1"))
        assertNull(store.take("c1"))
        assertNull(store.take("never-stored"))
    }

    @Test
    fun challengeStore_expiresEntriesAfterTtl() {
        var now = Instant.parse("2026-01-01T00:00:00Z")
        val clock =
            object : Clock() {
                override fun getZone() = ZoneOffset.UTC

                override fun withZone(zone: java.time.ZoneId) = this

                override fun instant() = now
            }
        val store = InMemoryPasskeyChallengeStore(ttl = 2.minutes, clock = clock)
        store.put("c1", "payload")

        now = now.plusSeconds(3 * 60)

        assertNull(store.take("c1"))
    }

    @Test
    fun challengeStore_evictsOldestBeyondMaxPending() {
        val store = InMemoryPasskeyChallengeStore(maxPending = 2)
        store.put("c1", "p1")
        store.put("c2", "p2")
        store.put("c3", "p3")

        assertNull(store.take("c1"))
        assertEquals("p2", store.take("c2"))
        assertEquals("p3", store.take("c3"))
    }
}
