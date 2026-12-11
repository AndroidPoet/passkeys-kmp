package io.github.androidpoet.passkeys.server

import org.h2.jdbcx.JdbcDataSource
import java.lang.reflect.Proxy
import java.sql.Connection
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.sql.DataSource
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

class JdbcPasskeyStoresTest {
    private var now: Instant = Instant.parse("2026-01-01T00:00:00Z")
    private val clock =
        object : Clock() {
            override fun getZone() = ZoneOffset.UTC

            override fun withZone(zone: java.time.ZoneId) = this

            override fun instant() = now
        }

    /** A fresh, private H2 in-memory database, optionally emulating another engine's dialect. */
    private fun database(mode: String? = null): DataSource =
        JdbcDataSource().apply {
            setURL("jdbc:h2:mem:${UUID.randomUUID()};DB_CLOSE_DELAY=-1" + mode?.let { ";MODE=$it" }.orEmpty())
        }

    private fun credentialStore(dataSource: DataSource = database()) =
        JdbcPasskeyCredentialStore(dataSource).apply { createTableIfMissing() }

    private fun challengeStore(dataSource: DataSource = database()) =
        JdbcPasskeyChallengeStore(dataSource, ttl = 2.minutes, clock = clock).apply { createTableIfMissing() }

    private fun passkey(id: String, handle: String = "h1", user: String = "alice", count: Long = 0) =
        StoredPasskey(
            credentialId = id,
            userHandle = handle,
            username = user,
            publicKeyCose = "cose-$id",
            signatureCount = count,
        )

    private fun countRows(dataSource: DataSource, table: String): Int =
        dataSource.connection.use { connection ->
            connection.createStatement().use { statement ->
                statement.executeQuery("SELECT COUNT(*) FROM $table").use { rows ->
                    rows.next()
                    rows.getInt(1)
                }
            }
        }

    /** Runs [action] on [threads] threads released at once; returns the results. */
    private fun <T> race(threads: Int, action: () -> T): List<T> {
        val executor = Executors.newFixedThreadPool(threads)
        try {
            val start = CountDownLatch(1)
            val futures =
                List(threads) {
                    executor.submit<T> {
                        start.await()
                        action()
                    }
                }
            start.countDown()
            return futures.map { it.get(30, TimeUnit.SECONDS) }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun credentialStore_roundTripsEveryField() {
        val store = credentialStore()
        val full =
            StoredPasskey(
                credentialId = "cred1",
                userHandle = "h1",
                username = "alice",
                publicKeyCose = "cose",
                signatureCount = 7,
                backupEligible = true,
                backedUp = true,
                transports = setOf("internal", "hybrid"),
                name = "Work laptop",
                aaguid = "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
                createdAt = Instant.parse("2025-06-01T12:00:00.123Z"),
                lastUsedAt = Instant.parse("2025-07-01T08:30:00Z"),
            )

        store.save(full)
        store.save(passkey("cred2"))

        val read = store.find("cred1", "h1")!!
        assertEquals("alice", read.username)
        assertEquals("cose", read.publicKeyCose)
        assertEquals(7, read.signatureCount)
        assertTrue(read.backupEligible)
        assertTrue(read.backedUp)
        assertEquals(setOf("internal", "hybrid"), read.transports)
        assertEquals("Work laptop", read.name)
        assertEquals("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4", read.aaguid)
        assertEquals(full.createdAt, read.createdAt)
        assertEquals(full.lastUsedAt, read.lastUsedAt)
        val bare = store.find("cred2", "h1")!!
        assertTrue(bare.transports.isEmpty())
        assertNull(bare.name)
        assertNull(bare.aaguid)
        assertNull(bare.createdAt)
        assertNull(bare.lastUsedAt)
    }

    @Test
    fun credentialStore_lookupsResolveUsersAndHandles() {
        val store = credentialStore()
        store.save(passkey("cred1"))
        store.save(passkey("cred2"))
        store.save(passkey("cred3", handle = "h2", user = "bob"))

        assertEquals(setOf("cred1", "cred2"), store.findByUsername("alice").map { it.credentialId }.toSet())
        assertTrue(store.findByUsername("nobody").isEmpty())
        assertEquals("bob", store.findByCredentialId("cred3").single().username)
        assertNull(store.find("cred3", "h1"))
        assertEquals("h1", store.userHandleForUsername("alice"))
        assertEquals("bob", store.usernameForUserHandle("h2"))
        assertNull(store.userHandleForUsername("nobody"))
        assertNull(store.usernameForUserHandle("unknown"))
    }

    @Test
    fun credentialStore_saveIsInsertOnly() {
        val store = credentialStore()
        store.save(passkey("cred1"))

        assertFailsWith<IllegalStateException> { store.save(passkey("cred1", user = "mallory")) }
        assertEquals("alice", store.findByCredentialId("cred1").single().username)
    }

    @Test
    fun credentialStore_recordAssertionIsCompareAndSet() {
        val store = credentialStore()
        store.save(passkey("cred1", count = 1))

        assertTrue(store.recordAssertion("cred1", expectedSignatureCount = 1, signatureCount = 9, backedUp = true, usedAt = now))
        val updated = store.find("cred1", "h1")!!
        assertEquals(9, updated.signatureCount)
        assertTrue(updated.backedUp)
        assertEquals(now, updated.lastUsedAt)

        val later = now.plusSeconds(60)
        assertFalse(store.recordAssertion("cred1", expectedSignatureCount = 1, signatureCount = 10, backedUp = false, usedAt = later))
        assertEquals(9, store.find("cred1", "h1")?.signatureCount)
        assertEquals(now, store.find("cred1", "h1")?.lastUsedAt)
        assertFalse(store.recordAssertion("missing", expectedSignatureCount = 0, signatureCount = 5, backedUp = false, usedAt = later))
    }

    @Test
    fun credentialStore_concurrentAssertionsWithTheSameExpectation_haveOneWinner() {
        val store = credentialStore()
        store.save(passkey("cred1", count = 1))

        val outcomes = race(threads = 8) { store.recordAssertion("cred1", 1, 2, backedUp = false, usedAt = now) }

        assertEquals(1, outcomes.count { it })
        assertEquals(2, store.find("cred1", "h1")?.signatureCount)
    }

    @Test
    fun credentialStore_renameAndDeleteActOnlyForTheOwner() {
        val store = credentialStore()
        store.save(passkey("cred1"))

        assertFalse(store.rename("cred1", "someone-else", "Stolen"))
        assertFalse(store.delete("cred1", "someone-else"))
        assertFalse(store.rename("missing", "h1", "Nope"))
        assertNull(store.find("cred1", "h1")?.name)

        assertTrue(store.rename("cred1", "h1", "Work laptop"))
        // Renaming to the current value still counts as found.
        assertTrue(store.rename("cred1", "h1", "Work laptop"))
        assertEquals("Work laptop", store.find("cred1", "h1")?.name)
        assertTrue(store.rename("cred1", "h1", null))
        assertNull(store.find("cred1", "h1")?.name)

        assertTrue(store.delete("cred1", "h1"))
        assertTrue(store.findByCredentialId("cred1").isEmpty())
        assertFalse(store.delete("cred1", "h1"))
    }

    @Test
    fun credentialStore_createTableIfMissing_isIdempotentAndKeepsRows() {
        val dataSource = database()
        val store = credentialStore(dataSource)
        store.save(passkey("cred1"))

        store.createTableIfMissing()

        assertEquals(1, store.findByUsername("alice").size)
    }

    @Test
    fun credentialStore_withoutAutoCommit_commitsEachCallAndRollsBackFailures() {
        val h2 = database()
        val manualCommit =
            object : DataSource by h2 {
                override fun getConnection() = h2.connection.apply { autoCommit = false }
            }
        val store = credentialStore(manualCommit)
        val observer = JdbcPasskeyCredentialStore(h2)

        store.save(passkey("cred1"))
        store.recordAssertion("cred1", expectedSignatureCount = 0, signatureCount = 3, backedUp = false, usedAt = now)
        assertFailsWith<IllegalStateException> { store.save(passkey("cred1")) }

        assertEquals(3, observer.find("cred1", "h1")?.signatureCount)
    }

    @Test
    fun stores_rejectTableNamesThatAreNotPlainIdentifiers() {
        val dataSource = database()
        val invalid = listOf("", "1table", "passkeys-creds", "creds; DROP TABLE users", "my table", "schema.creds", "créds")

        invalid.forEach { name ->
            assertFailsWith<IllegalArgumentException>(name) { JdbcPasskeyCredentialStore(dataSource, name) }
            assertFailsWith<IllegalArgumentException>(name) { JdbcPasskeyChallengeStore(dataSource, name) }
        }
        JdbcPasskeyCredentialStore(dataSource, "_Creds_2").createTableIfMissing()
        JdbcPasskeyChallengeStore(dataSource, "ceremonies").createTableIfMissing()
    }

    @Test
    fun challengeStore_isSingleUse() {
        val store = challengeStore()
        store.put("c1", "payload")

        assertEquals("payload", store.take("c1"))
        assertNull(store.take("c1"))
        assertNull(store.take("never-stored"))
    }

    @Test
    fun challengeStore_takeThatLosesTheDeleteRace_returnsNothing() {
        val h2 = database()
        val competitor = challengeStore(h2)
        var competitorTook: String? = null
        // Proxies each connection so that, just before this store deletes the
        // row it has already read, a competing take consumes it first.
        val interleaved =
            object : DataSource by h2 {
                override fun getConnection(): Connection {
                    val real = h2.connection
                    return Proxy.newProxyInstance(Connection::class.java.classLoader, arrayOf(Connection::class.java)) { _, method, args ->
                        val sql = args?.firstOrNull() as? String
                        if (method.name == "prepareStatement" && sql.orEmpty().startsWith("DELETE FROM passkey_ceremonies WHERE ceremony_id")) {
                            competitorTook = competitor.take("c1")
                        }
                        method.invoke(real, *args.orEmpty())
                    } as Connection
                }
            }
        val store = JdbcPasskeyChallengeStore(interleaved, clock = clock)
        store.put("c1", "payload")

        val taken = store.take("c1")

        assertNull(taken)
        assertEquals("payload", competitorTook)
    }

    @Test
    fun challengeStore_expiresEntriesAfterTtl() {
        val dataSource = database()
        val store = challengeStore(dataSource)
        store.put("c1", "payload")

        now = now.plusSeconds(3 * 60)

        assertNull(store.take("c1"))
        assertEquals(0, countRows(dataSource, "passkey_ceremonies"))
    }

    @Test
    fun challengeStore_putDropsExpiredRows() {
        val dataSource = database()
        val store = challengeStore(dataSource)
        store.put("old", "p1")
        now = now.plusSeconds(3 * 60)

        store.put("new", "p2")

        assertEquals(1, countRows(dataSource, "passkey_ceremonies"))
        assertEquals("p2", store.take("new"))
    }

    @Test
    fun challengeStore_rejectsNonPositiveTtl() {
        assertFailsWith<IllegalArgumentException> { JdbcPasskeyChallengeStore(database(), ttl = 0.minutes) }
    }

    @Test
    fun stores_lookupsWithOversizedIds_findNothing() {
        val credentials = credentialStore()
        val challenges = challengeStore()
        val huge = "x".repeat(70 * 1024)

        assertTrue(credentials.findByCredentialId(huge).isEmpty())
        assertNull(credentials.find(huge, "h1"))
        assertFalse(credentials.rename(huge, "h1", "x"))
        assertFalse(credentials.delete(huge, "h1"))
        assertNull(challenges.take(huge))
    }

    @Test
    fun stores_ddlAndStatementsRunInOtherEnginesDialects() {
        // H2's compatibility modes are a proxy, not a substitute, for the real engines.
        listOf("PostgreSQL", "MySQL", "MariaDB").forEach { mode ->
            val credentials = credentialStore(database(mode))
            val challenges = challengeStore(database(mode))

            credentials.save(StoredPasskey("cred1", "h1", "alice", "cose", signatureCount = 1, name = "n", createdAt = now))
            assertTrue(credentials.recordAssertion("cred1", 1, 2, backedUp = true, usedAt = now), mode)
            assertTrue(credentials.rename("cred1", "h1", null), mode)
            assertEquals("h1", credentials.userHandleForUsername("alice"), mode)
            assertTrue(credentials.delete("cred1", "h1"), mode)
            challenges.put("c1", "payload")
            assertEquals("payload", challenges.take("c1"), mode)
        }
    }

    @Test
    fun relyingParty_overJdbcStores_managesPasskeysEndToEnd() {
        val dataSource = database()
        val credentials = credentialStore(dataSource)
        val rp =
            PasskeyRelyingParty(
                config = PasskeyServerConfig(rpId = "localhost", rpName = "test", origins = setOf(ORIGIN)),
                credentials = credentials,
                challenges = JdbcPasskeyChallengeStore(dataSource, clock = clock).apply { createTableIfMissing() },
                clock = clock,
            )
        val authenticator = SoftwareAuthenticator(ORIGIN)
        // base64url("user-123")
        val handle = "dXNlci0xMjM"

        val registration = rp.beginRegistration(PasskeyUser(handle, "alice", "Alice"))
        val stored = rp.finishRegistration(registration.ceremonyId, authenticator.register(registration.optionsJson), "Work laptop")
        assertEquals(listOf("Work laptop"), rp.listPasskeys(handle).map { it.name })
        assertEquals(now, rp.listPasskeys(handle).single().createdAt)

        now = now.plusSeconds(60)
        val authentication = rp.beginAuthentication("alice")
        rp.finishAuthentication(authentication.ceremonyId, authenticator.authenticate(authentication.optionsJson, handle))
        assertEquals(now, rp.listPasskeys(handle).single().lastUsedAt)

        assertTrue(rp.renamePasskey(handle, stored.credentialId, "Phone"))
        assertEquals("Phone", rp.listPasskeys(handle).single().name)
        assertTrue(rp.deletePasskey(handle, stored.credentialId))
        assertTrue(rp.listPasskeys(handle).isEmpty())
    }

    private companion object {
        const val ORIGIN = "http://localhost:8080"
    }
}
