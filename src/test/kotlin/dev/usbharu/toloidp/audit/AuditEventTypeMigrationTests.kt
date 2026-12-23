package dev.usbharu.toloidp.audit

import org.flywaydb.core.Flyway
import org.junit.jupiter.api.Test
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.jdbc.datasource.DriverManagerDataSource
import java.util.UUID
import kotlin.test.assertEquals

class AuditEventTypeMigrationTests {
    @Test
    fun existingRowsAreClassifiedByTokenUseAndEdgeDevice() {
        val source = DriverManagerDataSource(
            "jdbc:h2:mem:audit-migration-${UUID.randomUUID()};DB_CLOSE_DELAY=-1;DATABASE_TO_UPPER=false", "sa", "",
        )
        Flyway.configure().dataSource(source).target("12").load().migrate()
        val jdbc = JdbcTemplate(source)
        val expected = listOf(
            Triple("event_access", null, "token_exchange"),
            Triple("event_access", "0123456789abcdef", "device_authorization_approved"),
            Triple("revocation", null, "token_revocation"),
            Triple("revocation", "0123456789abcdef", "device_authorization_revoked"),
            Triple("registration", null, "registration_token_issued"),
            Triple("something_else", null, "unknown"),
            Triple(null, null, "unknown"),
        )
        for ((tokenUse, edgeDeviceId, _) in expected) {
            jdbc.update(
                """
                INSERT INTO idp_audit_log (timestamp, requested_token_use, edge_device_id, result, payload)
                VALUES (CURRENT_TIMESTAMP, ?, ?, 'success', '{}')
                """.trimIndent(), tokenUse, edgeDeviceId,
            )
        }

        Flyway.configure().dataSource(source).load().migrate()

        assertEquals(
            expected.map { it.third },
            jdbc.queryForList("SELECT event_type FROM idp_audit_log ORDER BY id", String::class.java),
        )
    }
}
