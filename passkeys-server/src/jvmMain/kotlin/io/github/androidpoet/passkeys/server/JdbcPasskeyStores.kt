package io.github.androidpoet.passkeys.server

import java.sql.Connection
import java.sql.PreparedStatement
import java.sql.ResultSet
import java.sql.SQLException
import java.sql.Types
import java.time.Clock
import java.time.Instant
import javax.sql.DataSource
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * A production [PasskeyCredentialStore] over plain JDBC: one row per credential
 * in [tableName], read and written through any [DataSource] (typically a
 * connection pool). Call [createTableIfMissing] once at startup, or create the
 * table with your migration tool using the same DDL:
 *
 * ```sql
 * CREATE TABLE passkey_credentials (
 *     credential_id   VARCHAR(768)  NOT NULL PRIMARY KEY,
 *     user_handle     VARCHAR(128)  NOT NULL,
 *     username        VARCHAR(255)  NOT NULL,
 *     public_key_cose VARCHAR(4096) NOT NULL,
 *     sign_count      BIGINT        NOT NULL,
 *     backup_eligible BOOLEAN       NOT NULL,
 *     backed_up       BOOLEAN       NOT NULL,
 *     transports      VARCHAR(255),           -- comma-joined
 *     name            VARCHAR(255),
 *     aaguid          VARCHAR(36),
 *     created_at      BIGINT,                 -- epoch millis
 *     last_used_at    BIGINT                  -- epoch millis
 * )
 * ```
 *
 * The DDL runs unchanged on PostgreSQL, MySQL/MariaDB, SQLite and H2. Notes:
 *
 * - Credential ids are capped at 768 base64url characters (576 bytes) so the
 *   primary key fits MySQL's 3072-byte index limit under `utf8mb4`; real
 *   authenticators use far shorter ids.
 * - Lookups by account (`username`, `user_handle`) scan the table. For large
 *   tables add indexes on both columns in your own migration — this class does
 *   not, because `CREATE INDEX IF NOT EXISTS` is not portable (MySQL lacks it).
 * - [recordAssertion], [rename] and [delete] trust the update count, so the
 *   driver must report *matched* rows: the default everywhere, but do not turn
 *   on MySQL Connector/J's `useAffectedRows`.
 * - The username ↔ user-handle mapping lives in these rows too, so deleting an
 *   account's last credential forgets the mapping.
 *
 * Each call borrows one connection. In auto-commit mode each statement commits
 * on its own; otherwise the call commits its work, or rolls it back on failure.
 *
 * @param dataSource where connections come from.
 * @param tableName the credentials table; must match `[A-Za-z_][A-Za-z0-9_]*`.
 */
public class JdbcPasskeyCredentialStore(
    private val dataSource: DataSource,
    private val tableName: String = "passkey_credentials",
) : PasskeyCredentialStore {
    init {
        requireTableName(tableName)
    }

    /** Creates [tableName] with the DDL shown on this class unless it already exists. */
    public fun createTableIfMissing() {
        dataSource.transaction {
            it.update(
                """
                CREATE TABLE IF NOT EXISTS $tableName (
                    credential_id VARCHAR(768) NOT NULL PRIMARY KEY,
                    user_handle VARCHAR(128) NOT NULL,
                    username VARCHAR(255) NOT NULL,
                    public_key_cose VARCHAR(4096) NOT NULL,
                    sign_count BIGINT NOT NULL,
                    backup_eligible BOOLEAN NOT NULL,
                    backed_up BOOLEAN NOT NULL,
                    transports VARCHAR(255),
                    name VARCHAR(255),
                    aaguid VARCHAR(36),
                    created_at BIGINT,
                    last_used_at BIGINT
                )
                """.trimIndent(),
            )
        }
    }

    override fun save(credential: StoredPasskey) {
        try {
            dataSource.transaction {
                it.update(
                    "INSERT INTO $tableName ($COLUMNS) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    credential.credentialId,
                    credential.userHandle,
                    credential.username,
                    credential.publicKeyCose,
                    credential.signatureCount,
                    credential.backupEligible,
                    credential.backedUp,
                    credential.transports.sorted().joinToString(","),
                    credential.name,
                    credential.aaguid,
                    credential.createdAt,
                    credential.lastUsedAt,
                )
            }
        } catch (e: SQLException) {
            // Drivers report a duplicate key differently (SQLState, exception
            // subclass, or — SQLite — neither), so confirm the cause by lookup.
            if (findByCredentialId(credential.credentialId).isNotEmpty()) {
                throw IllegalStateException("credential '${credential.credentialId}' is already registered", e)
            }
            throw e
        }
    }

    override fun findByUsername(username: String): List<StoredPasskey> = select("username = ?", username)

    override fun findByCredentialId(credentialId: String): List<StoredPasskey> = select("credential_id = ?", credentialId)

    override fun find(credentialId: String, userHandle: String): StoredPasskey? =
        select("credential_id = ? AND user_handle = ?", credentialId, userHandle).firstOrNull()

    override fun userHandleForUsername(username: String): String? =
        dataSource
            .transaction {
                it.query("SELECT user_handle FROM $tableName WHERE username = ?", username, maxRows = 1) { row -> row.getString(1) }
            }.firstOrNull()

    override fun usernameForUserHandle(userHandle: String): String? =
        dataSource
            .transaction {
                it.query("SELECT username FROM $tableName WHERE user_handle = ?", userHandle, maxRows = 1) { row -> row.getString(1) }
            }.firstOrNull()

    override fun recordAssertion(
        credentialId: String,
        expectedSignatureCount: Long,
        signatureCount: Long,
        backedUp: Boolean,
        usedAt: Instant,
    ): Boolean =
        dataSource.transaction {
            it.update(
                "UPDATE $tableName SET sign_count = ?, backed_up = ?, last_used_at = ? WHERE credential_id = ? AND sign_count = ?",
                signatureCount,
                backedUp,
                usedAt,
                credentialId,
                expectedSignatureCount,
            )
        } == 1

    override fun rename(credentialId: String, userHandle: String, name: String?): Boolean =
        dataSource.transaction {
            it.update("UPDATE $tableName SET name = ? WHERE credential_id = ? AND user_handle = ?", name, credentialId, userHandle)
        } == 1

    override fun delete(credentialId: String, userHandle: String): Boolean =
        dataSource.transaction {
            it.update("DELETE FROM $tableName WHERE credential_id = ? AND user_handle = ?", credentialId, userHandle)
        } == 1

    private fun select(where: String, vararg params: Any?): List<StoredPasskey> =
        dataSource.transaction { it.query("SELECT $COLUMNS FROM $tableName WHERE $where", *params) { row -> row.toStoredPasskey() } }

    private fun ResultSet.toStoredPasskey() =
        StoredPasskey(
            credentialId = getString("credential_id"),
            userHandle = getString("user_handle"),
            username = getString("username"),
            publicKeyCose = getString("public_key_cose"),
            signatureCount = getLong("sign_count"),
            backupEligible = getBoolean("backup_eligible"),
            backedUp = getBoolean("backed_up"),
            transports =
                getString("transports")
                    .orEmpty()
                    .split(',')
                    .filter(String::isNotEmpty)
                    .toSet(),
            name = getString("name"),
            aaguid = getString("aaguid"),
            createdAt = getInstant("created_at"),
            lastUsedAt = getInstant("last_used_at"),
        )
}

/**
 * A production [PasskeyChallengeStore] over plain JDBC: pending ceremonies are
 * rows in [tableName], so every server instance behind a load balancer sees
 * them. Call [createTableIfMissing] once at startup, or create the table with
 * your migration tool using the same DDL:
 *
 * ```sql
 * CREATE TABLE passkey_ceremonies (
 *     ceremony_id VARCHAR(128)   NOT NULL PRIMARY KEY,
 *     payload     VARCHAR(16000) NOT NULL,
 *     created_at  BIGINT         NOT NULL   -- epoch millis
 * )
 * ```
 *
 * The DDL runs unchanged on PostgreSQL, MySQL/MariaDB, SQLite and H2;
 * `VARCHAR(16000)` keeps the row inside MySQL's 65535-byte limit under
 * `utf8mb4`. A pending registration is about 800 characters plus about 120
 * per credential the account already has (they are listed in the options), so
 * the column fits accounts with over a hundred passkeys.
 *
 * [take] is single-use without the non-portable `DELETE ... RETURNING`: it
 * reads the row, deletes it by id, and returns it only when that delete removed
 * exactly one row, so of two concurrent takes at most one wins. Entries older
 * than [ttl] are never returned, and [put] deletes them as it goes. The update
 * count must report matched rows (see [JdbcPasskeyCredentialStore]).
 *
 * @param dataSource where connections come from.
 * @param tableName the ceremonies table; must match `[A-Za-z_][A-Za-z0-9_]*`.
 * @param ttl how long a pending ceremony is kept; keep it at least
 *   [PasskeyServerConfig.challengeTimeout].
 * @param clock the time source for [ttl] (injectable for tests).
 */
public class JdbcPasskeyChallengeStore(
    private val dataSource: DataSource,
    private val tableName: String = "passkey_ceremonies",
    private val ttl: Duration = 10.minutes,
    private val clock: Clock = Clock.systemUTC(),
) : PasskeyChallengeStore {
    init {
        requireTableName(tableName)
        require(ttl.isPositive()) { "ttl must be positive" }
    }

    /** Creates [tableName] with the DDL shown on this class unless it already exists. */
    public fun createTableIfMissing() {
        dataSource.transaction {
            it.update(
                """
                CREATE TABLE IF NOT EXISTS $tableName (
                    ceremony_id VARCHAR(128) NOT NULL PRIMARY KEY,
                    payload VARCHAR(16000) NOT NULL,
                    created_at BIGINT NOT NULL
                )
                """.trimIndent(),
            )
        }
    }

    override fun put(ceremonyId: String, json: String) {
        val now = clock.millis()
        dataSource.transaction {
            it.update("DELETE FROM $tableName WHERE created_at < ?", now - ttl.inWholeMilliseconds)
            it.update("INSERT INTO $tableName (ceremony_id, payload, created_at) VALUES (?, ?, ?)", ceremonyId, json, now)
        }
    }

    override fun take(ceremonyId: String): String? {
        val cutoff = clock.millis() - ttl.inWholeMilliseconds
        return dataSource.transaction {
            val pending =
                it
                    .query("SELECT payload, created_at FROM $tableName WHERE ceremony_id = ?", ceremonyId) { row ->
                        row.getString(1) to row.getLong(2)
                    }.firstOrNull() ?: return@transaction null
            // Expired rows are deleted too; only the caller whose delete removed the row may use it.
            val deleted = it.update("DELETE FROM $tableName WHERE ceremony_id = ?", ceremonyId)
            val (payload, createdAt) = pending
            payload.takeIf { deleted == 1 && createdAt >= cutoff }
        }
    }
}

private const val COLUMNS =
    "credential_id, user_handle, username, public_key_cose, sign_count, backup_eligible, backed_up, " +
        "transports, name, aaguid, created_at, last_used_at"

private val TABLE_NAME = Regex("[A-Za-z_][A-Za-z0-9_]*")

// The table name is spliced into SQL (identifiers cannot be bound as
// parameters), so only plain identifiers are accepted.
private fun requireTableName(tableName: String) {
    require(TABLE_NAME.matches(tableName)) { "tableName must match ${TABLE_NAME.pattern}" }
}

/**
 * Runs [block] on a connection borrowed from this data source: as-is in
 * auto-commit mode, otherwise in a transaction committed on success and rolled
 * back on failure.
 */
private inline fun <T> DataSource.transaction(block: (Connection) -> T): T =
    connection.use { connection ->
        if (connection.autoCommit) return@use block(connection)
        try {
            block(connection).also { connection.commit() }
        } catch (e: Throwable) {
            try {
                connection.rollback()
            } catch (rollbackFailure: SQLException) {
                e.addSuppressed(rollbackFailure)
            }
            throw e
        }
    }

private fun Connection.update(sql: String, vararg params: Any?): Int =
    prepareStatement(sql).use { statement ->
        statement.bind(params)
        statement.executeUpdate()
    }

private fun <T> Connection.query(
    sql: String,
    vararg params: Any?,
    maxRows: Int = 0,
    read: (ResultSet) -> T,
): List<T> =
    prepareStatement(sql).use { statement ->
        statement.bind(params)
        statement.maxRows = maxRows
        statement.executeQuery().use { rows -> buildList { while (rows.next()) add(read(rows)) } }
    }

private fun PreparedStatement.bind(params: Array<out Any?>) {
    params.forEachIndexed { index, param ->
        val position = index + 1
        when (param) {
            // An untyped NULL: every target driver infers the column type from
            // the statement (PostgreSQL binds it as "unspecified").
            null -> setNull(position, Types.NULL)
            is String -> setString(position, param)
            is Long -> setLong(position, param)
            is Boolean -> setBoolean(position, param)
            is Instant -> setLong(position, param.toEpochMilli())
            else -> throw IllegalArgumentException("unsupported SQL parameter type ${param::class}")
        }
    }
}

private fun ResultSet.getInstant(column: String): Instant? {
    val millis = getLong(column)
    return if (wasNull()) null else Instant.ofEpochMilli(millis)
}
