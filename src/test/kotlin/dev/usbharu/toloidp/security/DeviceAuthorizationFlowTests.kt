package dev.usbharu.toloidp.security

import dev.usbharu.toloidp.audit.AuditLogRepository
import dev.usbharu.toloidp.devicegrant.DeviceGrantRepository
import dev.usbharu.toloidp.devicegrant.DeviceGrantService
import dev.usbharu.toloidp.relation.EventMembership
import dev.usbharu.toloidp.relation.RelationMembershipCache
import dev.usbharu.toloidp.relation.RelationMembershipCacheId
import dev.usbharu.toloidp.relation.RelationMembershipCacheRepository
import dev.usbharu.toloidp.relation.TenantMembership
import dev.usbharu.toloidp.scope.RelationRole
import dev.usbharu.toloidp.user.IdpUserDetailsManager
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.http.MediaType
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.core.userdetails.User
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.JwsHeader
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtEncoder
import org.springframework.security.oauth2.jwt.JwtEncoderParameters
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.web.util.UriComponentsBuilder

@SpringBootTest
@AutoConfigureMockMvc
open class DeviceAuthorizationFlowTests(
    @Autowired private val mockMvc: MockMvc,
    @Autowired private val jwtEncoder: JwtEncoder,
    @Autowired private val jwtDecoder: JwtDecoder,
    @Autowired private val jdbcClient: JdbcClient,
    @Autowired private val cacheRepository: RelationMembershipCacheRepository,
    @Autowired private val auditLogRepository: AuditLogRepository,
) {
    @Autowired private lateinit var clients: RegisteredClientRepository
    @Autowired private lateinit var users: IdpUserDetailsManager
    @Autowired private lateinit var deviceRepository: DeviceGrantRepository
    @Autowired private lateinit var authorizationService: OAuth2AuthorizationService

    @BeforeEach
    fun setUp() {
        jdbcClient.sql("DELETE FROM idp_device_grant_refresh_token").update()
        jdbcClient.sql("DELETE FROM idp_device_grant").update()
        jdbcClient.sql("DELETE FROM idp_revoked_edge_device").update()
        jdbcClient.sql("DELETE FROM idp_device_grant_lock").update()
        jdbcClient.sql("DELETE FROM oauth2_authorization").update()
        jdbcClient.sql("DELETE FROM idp_jti_denylist").update()
        auditLogRepository.deleteAll()
        cacheRepository.deleteAll()
        cacheRepository.save(
            RelationMembershipCache(
                cacheId = RelationMembershipCacheId("tenant-a", IdpUserDetailsManager.DEVELOPMENT_USER_ID),
                membership = TenantMembership(
                    tenantId = "tenant-a",
                    tenantRole = RelationRole.OWNER,
                    events = listOf(
                        EventMembership("event-1", RelationRole.OWNER),
                        EventMembership("event-staff", RelationRole.STAFF),
                    ),
                ),
                cachedAt = Instant.EPOCH,
                expiresAt = Instant.parse("2030-01-01T00:00:00Z"),
            ),
        )
    }

    @Test
    fun unapprovedCameraDeviceCodeWithoutGrantRemainsPending() {
        val code = startDeviceAuthorization()
        assertEquals(0L, jdbcClient.sql("SELECT COUNT(*) FROM idp_device_grant").query(Long::class.java).single())

        poll(code).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("authorization_pending"))
    }

    @Test
    fun expiredCameraDeviceCodeWithoutGrantReturnsExpiredToken() {
        val code = startDeviceAuthorization()
        jdbcClient.sql("UPDATE oauth2_authorization SET device_code_issued_at = ?, device_code_expires_at = ? WHERE device_code_value = ?")
            .param(java.sql.Timestamp.from(Instant.now().minusSeconds(600)))
            .param(java.sql.Timestamp.from(Instant.now().minusSeconds(1)))
            .param(code)
            .update()
        assertEquals(0L, jdbcClient.sql("SELECT COUNT(*) FROM idp_device_grant").query(Long::class.java).single())

        poll(code).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("expired_token"))
    }

    @Test
    fun unknownCameraDeviceCodeWithoutGrantReturnsInvalidGrant() {
        assertEquals(0L, jdbcClient.sql("SELECT COUNT(*) FROM idp_device_grant").query(Long::class.java).single())

        poll("unknown-device-code").andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("invalid_grant"))
    }

    @Test
    fun fullDeviceAuthorizationApprovalRefreshAndRevocationFlow() {
        val edgeDeviceId = "0123456789abcdef"
        val deviceCode = startDeviceAuthorization()
        poll(deviceCode).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("authorization_pending"))

        val userCode = userCodeFor(deviceCode)
        approve(userCode, "event-1", edgeDeviceId)
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.edge_device_id").value(edgeDeviceId))

        val initial = poll(deviceCode)
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.token_type").value("Bearer"))
            .andExpect(jsonPath("$.scope").value("events.stream"))
            .andReturn()
        val initialJson = json(initial.response.contentAsString)
        val initialAccessToken = initialJson["access_token"].asText()
        val initialRefreshToken = initialJson["refresh_token"].asText()
        assertEventAccess(initialAccessToken, edgeDeviceId, "event-1")

        val refreshed = refresh(initialRefreshToken)
            .andExpect(status().isOk)
            .andReturn()
        val refreshedJson = json(refreshed.response.contentAsString)
        val refreshedAccessToken = refreshedJson["access_token"].asText()
        val refreshedRefreshToken = refreshedJson["refresh_token"].asText()
        assertNotEquals(initialRefreshToken, refreshedRefreshToken)
        assertEventAccess(refreshedAccessToken, edgeDeviceId, "event-1")

        refresh(initialRefreshToken)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
        assertTrue(grant(edgeDeviceId).revokedAt != null)

        refresh(refreshedRefreshToken)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        revoke("event-1", edgeDeviceId).andExpect(status().isNoContent)
        revoke("event-1", edgeDeviceId).andExpect(status().isNoContent)

        val nextDeviceCode = startDeviceAuthorization()
        approve(userCodeFor(nextDeviceCode), "event-1", edgeDeviceId)
            .andExpect(status().isBadRequest)
    }

    @Test
    fun refreshRotationRejectsReuseAndRevokesTheGrant() {
        val edgeDeviceId = "fedcba9876543210"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val firstRefresh = json(poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString)["refresh_token"].asText()
        val grantId = grant(edgeDeviceId).id

        val secondRefresh = json(refresh(firstRefresh).andExpect(status().isOk).andReturn().response.contentAsString)["refresh_token"].asText()
        assertNotEquals(firstRefresh, secondRefresh)

        refresh(firstRefresh)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
        assertNotNull(grant(edgeDeviceId).revokedAt)
        val reuseAudit = assertNotNull(auditLogRepository.findAll().maxByOrNull { it.id ?: 0 })
        assertEquals("device_authorization_revoked", reuseAudit.eventType)
        assertEquals("refresh_token_reuse", reuseAudit.failureReason)
        val revokedAuthorization = assertNotNull(authorizationService.findById(grantId))
        assertTrue(revokedAuthorization.accessToken?.isInvalidated == true)

        refresh(secondRefresh)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
    }

    @Test
    fun reapprovalSupersedesTheExistingGrantAuthorization() {
        val edgeDeviceId = "abababababababae"
        val firstCode = startDeviceAuthorization()
        approve(userCodeFor(firstCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        poll(firstCode).andExpect(status().isOk)
        val firstGrantId = grant(edgeDeviceId).id

        val secondCode = startDeviceAuthorization()
        approve(userCodeFor(secondCode), "event-1", edgeDeviceId).andExpect(status().isOk)

        val firstAuthorization = assertNotNull(authorizationService.findById(firstGrantId))
        assertTrue(firstAuthorization.accessToken?.isInvalidated == true)
    }

    @Test
    fun refreshRejectsWhenApproverLosesEventRole() {
        val edgeDeviceId = "abababababababac"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val refreshToken = json(
            poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString,
        )["refresh_token"].asText()

        cacheRepository.deleteAll()
        cacheRepository.save(
            RelationMembershipCache(
                cacheId = RelationMembershipCacheId("tenant-a", IdpUserDetailsManager.DEVELOPMENT_USER_ID),
                membership = TenantMembership("tenant-a", RelationRole.OWNER, emptyList()),
                cachedAt = Instant.now(),
                expiresAt = Instant.now().plusSeconds(300),
            ),
        )

        refresh(refreshToken)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
    }

    @Test
    fun absoluteSevenDayCapLimitsRefreshAndAccessTokenExpiry() {
        val edgeDeviceId = "1111111111111111"
        val deviceCode = startDeviceAuthorization()
        val approveResult = approve(userCodeFor(deviceCode), "event-1", edgeDeviceId)
            .andExpect(status().isOk)
            .andReturn()
        val grantId = json(approveResult.response.contentAsString)["grant_id"].asText()
        val initial = poll(deviceCode).andExpect(status().isOk).andReturn()
        val initialJson = json(initial.response.contentAsString)
        val initialAccess = jwtDecoder.decode(initialJson["access_token"].asText())
        val grant = grant(edgeDeviceId)
        assertEquals(7 * 24 * 60 * 60L, ChronoUnit.SECONDS.between(grant.approvedAt, grant.absoluteExpiresAt))
        assertTrue(!initialAccess.expiresAt!!.isAfter(grant.absoluteExpiresAt))
        assertTrue(!refreshTokenExpiresAt(grantId).isAfter(grant.absoluteExpiresAt))

        val cappedAt = Instant.now().plusSeconds(120)
        jdbcClient.sql("UPDATE idp_device_grant SET absolute_expires_at = ? WHERE id = ?")
            .param(java.sql.Timestamp.from(cappedAt))
            .param(grantId)
            .update()

        val refreshed = refresh(initialJson["refresh_token"].asText())
            .andExpect(status().isOk)
            .andReturn()
        val refreshedJson = json(refreshed.response.contentAsString)
        val refreshedAccess = jwtDecoder.decode(refreshedJson["access_token"].asText())
        assertTrue(!refreshedAccess.expiresAt!!.isAfter(cappedAt))
        assertTrue(!refreshTokenExpiresAt(grantId).isAfter(cappedAt.plusSeconds(1)))

        jdbcClient.sql("UPDATE idp_device_grant SET absolute_expires_at = ? WHERE id = ?")
            .param(java.sql.Timestamp.from(Instant.now().minusSeconds(1)))
            .param(grantId)
            .update()
        refresh(refreshedJson["refresh_token"].asText())
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
    }

    @Test
    fun approvalRequiresVerifiedStaffEventRoleAndBffCredentials() {
        val edgeDeviceId = "2222222222222222"
        val userCode = userCodeFor(startDeviceAuthorization())
        val staffToken = staffToken()

        mockMvc.perform(
            post("/api/device-authorization/approve")
                .with(httpBasic("console-ui", "wrong-secret"))
                .header(STAFF_TOKEN_HEADER, staffToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(approvalBody(userCode, "event-1", edgeDeviceId)),
        )
            .andExpect(status().isUnauthorized)

        mockMvc.perform(
            post("/api/device-authorization/approve")
                .with(httpBasic("console-ui", "secret"))
                .header(STAFF_TOKEN_HEADER, staffToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(approvalBody(userCode, "event-3", edgeDeviceId)),
        )
            .andExpect(status().isForbidden)

        mockMvc.perform(
            post("/api/device-authorization/approve")
                .with(httpBasic("console-ui", "secret"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(approvalBody(userCode, "event-1", edgeDeviceId)),
        )
            .andExpect(status().isUnauthorized)
    }

    @Test
    fun revokedEdgeRejectsApprovalAndRefresh() {
        val edgeDeviceId = "3333333333333333"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val refreshToken = json(poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString)["refresh_token"].asText()

        revoke("event-1", edgeDeviceId).andExpect(status().isNoContent)
        val revokedAuthorization = assertNotNull(authorizationService.findById(grant(edgeDeviceId).id))
        assertTrue(revokedAuthorization.accessToken?.isInvalidated == true)
        refresh(refreshToken)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        val nextDeviceCode = startDeviceAuthorization()
        approve(userCodeFor(nextDeviceCode), "event-1", edgeDeviceId)
            .andExpect(status().isBadRequest)
    }

    @Test
    fun approvalAndRevocationRecordAuditEvents() {
        val edgeDeviceId = "8888888888888888"
        val deviceCode = startDeviceAuthorization()

        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val approval = assertNotNull(auditLogRepository.findAll().maxByOrNull { it.id ?: 0 })
        assertEquals("event_access", approval.requestedTokenUse)
        assertEquals("device_authorization_approved", approval.eventType)
        assertEquals("event-1", approval.eventId)
        assertEquals(edgeDeviceId, approval.edgeDeviceId)
        assertEquals("success", approval.result)

        revoke("event-1", edgeDeviceId).andExpect(status().isNoContent)
        val revocation = assertNotNull(auditLogRepository.findAll().maxByOrNull { it.id ?: 0 })
        assertEquals("revocation", revocation.requestedTokenUse)
        assertEquals("device_authorization_revoked", revocation.eventType)
        assertEquals("event-1", revocation.eventId)
        assertEquals(edgeDeviceId, revocation.edgeDeviceId)
        assertEquals("success", revocation.result)
    }

    @Test
    fun approvalAndRevocationRejectInvalidEventAndEdgeIds() {
        val deviceCode = startDeviceAuthorization()

        approve(userCodeFor(deviceCode), "invalid event id", "9999999999999999").andExpect(status().isBadRequest)
        approve(userCodeFor(deviceCode), "event-1", "short").andExpect(status().isBadRequest)

        revoke("invalid event id", "9999999999999999").andExpect(status().isBadRequest)
        revoke("event-1", "short").andExpect(status().isBadRequest)
    }

    @Test
    fun concurrentRefreshesWithTheSameTokenSucceedOnceAndRevokeOnReuse() {
        val edgeDeviceId = "5555555555555555"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val refreshToken = json(
            poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString,
        )["refresh_token"].asText()

        val responses = performConcurrently(
            { refresh(refreshToken).andReturn().response },
            { refresh(refreshToken).andReturn().response },
        )

        assertEquals(
            1,
            responses.count { it.status == 200 },
            "exactly one concurrent refresh must succeed: ${responses.map { it.status }}",
        )
        val rejected = responses.single { it.status != 200 }
        assertEquals(400, rejected.status)
        assertEquals("invalid_grant", json(rejected.contentAsString)["error"].asText())
        assertNotNull(grant(edgeDeviceId).revokedAt)
        assertEquals(1L, grantLockCount(edgeDeviceId))

        val winnerToken = json(responses.single { it.status == 200 }.contentAsString)["refresh_token"].asText()
        refresh(winnerToken)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
    }

    @Test
    fun refreshRacingWithRevocationLeavesTheDeviceRevoked() {
        val edgeDeviceId = "6666666666666666"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val refreshToken = json(
            poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString,
        )["refresh_token"].asText()

        val responses = performConcurrently(
            { refresh(refreshToken).andReturn().response },
            { revoke("event-1", edgeDeviceId).andReturn().response },
        )

        assertNotNull(grant(edgeDeviceId).revokedAt)
        assertEquals(204, responses[1].status)
        assertEquals(1L, grantLockCount(edgeDeviceId))
        val refreshResponse = responses[0]
        if (refreshResponse.status == 200) {
            val rotated = json(refreshResponse.contentAsString)["refresh_token"].asText()
            refresh(rotated)
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.error").value("invalid_grant"))
        } else {
            assertEquals(400, refreshResponse.status)
            assertEquals("invalid_grant", json(refreshResponse.contentAsString)["error"].asText())
        }
    }

    @Test
    fun refreshPersistenceFailureRevokesTheGrantAndTheOldToken() {
        val edgeDeviceId = "7777777777777777"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val refreshToken = json(
            poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString,
        )["refresh_token"].asText()
        val grantId = grant(edgeDeviceId).id

        // Make the next refresh-token history insert fail without relying on application hooks.
        jdbcClient.sql(
            """
            ALTER TABLE idp_device_grant_refresh_token
            ADD COLUMN persistence_fault varchar(1) NOT NULL DEFAULT 'x'
            """.trimIndent(),
        ).update()
        jdbcClient.sql(
            "ALTER TABLE idp_device_grant_refresh_token ALTER COLUMN persistence_fault DROP DEFAULT",
        ).update()
        try {
            refresh(refreshToken)
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.error").value("server_error"))
        } finally {
            jdbcClient.sql("ALTER TABLE idp_device_grant_refresh_token DROP COLUMN persistence_fault").update()
        }
        assertNotNull(grant(edgeDeviceId).revokedAt)
        assertTrue(revocation(edgeDeviceId)?.permanent == false)
        val failureAudit = assertNotNull(auditLogRepository.findAll().maxByOrNull { it.id ?: 0 })
        assertEquals("device_authorization_revoked", failureAudit.eventType)
        assertEquals("refresh_state_failed", failureAudit.failureReason)
        val failedAuthorization = assertNotNull(authorizationService.findById(grantId))
        assertTrue(failedAuthorization.accessToken?.isInvalidated == true)

        refresh(refreshToken)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
    }

    @Test
    fun temporaryRevocationRequiresExplicitReapproval() {
        val edgeDeviceId = "8888888888888888"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val issued = json(poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString)
        val refreshToken = issued["refresh_token"].asText()
        val oldGrantId = grant(edgeDeviceId).id

        revoke("event-1", edgeDeviceId, permanent = false).andExpect(status().isNoContent)
        assertEquals(false, revocation(edgeDeviceId)?.permanent)
        val temporaryAudit = assertNotNull(auditLogRepository.findAll().maxByOrNull { it.id ?: 0 })
        assertEquals("device_authorization_revoked", temporaryAudit.eventType)
        assertEquals("temporary_revocation", temporaryAudit.failureReason)
        refresh(refreshToken)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        val reapprovalCode = startDeviceAuthorization()
        val reapprovalUserCode = userCodeFor(reapprovalCode)
        approve(reapprovalUserCode, "event-1", edgeDeviceId)
            .andExpect(status().isBadRequest)
        approve(reapprovalUserCode, "event-1", edgeDeviceId, reapproval = true)
            .andExpect(status().isOk)
        assertNull(revocation(edgeDeviceId))
        val oldAuthorization = assertNotNull(authorizationService.findById(oldGrantId))
        assertTrue(oldAuthorization.accessToken?.isInvalidated == true)
        poll(reapprovalCode).andExpect(status().isOk)
    }

    @Test
    fun permanentRevocationRejectsApprovalEvenWithReapproval() {
        val edgeDeviceId = "9999999999999999"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        poll(deviceCode).andExpect(status().isOk).andReturn()

        revoke("event-1", edgeDeviceId, permanent = true).andExpect(status().isNoContent)
        assertEquals(true, revocation(edgeDeviceId)?.permanent)

        // A later temporary revocation must not downgrade the permanent marker.
        revoke("event-1", edgeDeviceId, permanent = false).andExpect(status().isNoContent)
        assertEquals(true, revocation(edgeDeviceId)?.permanent)
        val permanentAudit = assertNotNull(auditLogRepository.findAll().maxByOrNull { it.id ?: 0 })
        assertEquals("device_authorization_revoked", permanentAudit.eventType)
        assertEquals(null, permanentAudit.failureReason)

        val nextCode = startDeviceAuthorization()
        approve(userCodeFor(nextCode), "event-1", edgeDeviceId, reapproval = true)
            .andExpect(status().isBadRequest)
    }

    @Test
    fun refreshTokenReuseRevocationCanBeClearedByExplicitReapproval() {
        val edgeDeviceId = "aaaaaaaaaaaaaaaa"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val firstRefresh = json(
            poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString,
        )["refresh_token"].asText()
        val rotated = json(refresh(firstRefresh).andExpect(status().isOk).andReturn().response.contentAsString)["refresh_token"].asText()

        refresh(firstRefresh)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
        assertNotNull(grant(edgeDeviceId).revokedAt)
        assertEquals(false, revocation(edgeDeviceId)?.permanent)

        refresh(rotated)
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        val reapprovalCode = startDeviceAuthorization()
        val reapprovalUserCode = userCodeFor(reapprovalCode)
        approve(reapprovalUserCode, "event-1", edgeDeviceId)
            .andExpect(status().isBadRequest)
        approve(reapprovalUserCode, "event-1", edgeDeviceId, reapproval = true)
            .andExpect(status().isOk)
        poll(reapprovalCode).andExpect(status().isOk)
    }

    @Test
    fun revocationRequiresVerifiedStaffEventRoleAndBffCredentials() {
        val edgeDeviceId = "aaaaaaaaaaaaaaab"

        revoke("event-1", edgeDeviceId, staffToken = null)
            .andExpect(status().isUnauthorized)
        revoke("event-1", edgeDeviceId, staffToken = staffToken(tenantId = "tenant-b"))
            .andExpect(status().isForbidden)
        revoke("event-3", edgeDeviceId)
            .andExpect(status().isForbidden)
        revoke("event-1", edgeDeviceId)
            .andExpect(status().isNoContent)

        mockMvc.perform(
            post("/api/device-authorization/revoke")
                .with(httpBasic("console-ui", "wrong-secret"))
                .header(STAFF_TOKEN_HEADER, staffToken())
                .contentType(MediaType.APPLICATION_JSON)
                .content(revocationBody("event-1", edgeDeviceId, null)),
        )
            .andExpect(status().isUnauthorized)
    }

    @Test
    fun deviceAuthorizationRejectsCameraSuppliedEventAndEdgeBindings() {
        mockMvc.perform(
            post("/oauth2/device_authorization")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("client_id", "esp-camera")
                .param("scope", "events.stream")
                .param("event_id", "event-1"),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))

        mockMvc.perform(
            post("/oauth2/device_authorization")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("client_id", "esp-camera")
                .param("scope", "events.stream")
                .param("edge_device_id", "0123456789abcdef"),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
    }

    @Test
    fun introspectionExposesEdgeDeviceId() {
        val edgeDeviceId = "4444444444444444"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val accessToken = json(poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString)["access_token"].asText()

        mockMvc.perform(
            post("/oauth2/introspect")
                .with(httpBasic("service-gateway", "gateway-secret"))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("token", accessToken),
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.active").value(true))
            .andExpect(jsonPath("$.token_use").value(TOKEN_USE_EVENT_ACCESS))
            .andExpect(jsonPath("$.edge_device_id").value(edgeDeviceId))
    }

    @Test
    fun approvedButExpiredCodeRetainsTheDeviceFlowError() {
        val code = startDeviceAuthorization()
        approve(userCodeFor(code), "event-1", "bdbdbdbdbdbdbdbd").andExpect(status().isOk)
        jdbcClient.sql("UPDATE oauth2_authorization SET device_code_issued_at = ?, device_code_expires_at = ? WHERE device_code_value = ?")
            .param(java.sql.Timestamp.from(Instant.now().minusSeconds(600)))
            .param(java.sql.Timestamp.from(Instant.now().minusSeconds(60))).param(code).update()
        poll(code).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("expired_token"))
    }

    @Test
    fun initialCodeCanOnlyBeExchangedOnceUnderConcurrency() {
        val edge = "dddddddddddddddd"
        val code = startDeviceAuthorization()
        approve(userCodeFor(code), "event-1", edge).andExpect(status().isOk)
        val responses = performConcurrently({ poll(code).andReturn().response }, { poll(code).andReturn().response })
        assertEquals(listOf(200, 400), responses.map { it.status }.sorted())
        assertEquals("invalid_grant", json(responses.single { it.status == 400 }.contentAsString)["error"].stringValue())
        assertEquals(1L, jdbcClient.sql("SELECT COUNT(*) FROM idp_device_grant_refresh_token").query(Long::class.java).single())
    }

    @Test
    fun initialExchangeRacingWithRevokeLeavesNoUsableTokens() {
        val edge = "eeeeeeeeeeeeeeee"
        val code = startDeviceAuthorization()
        approve(userCodeFor(code), "event-1", edge).andExpect(status().isOk)
        val responses = performConcurrently({ poll(code).andReturn().response }, { revoke("event-1", edge).andReturn().response })
        assertEquals(204, responses[1].status)
        assertNotNull(grant(edge).revokedAt)
        if (responses[0].status == 200) {
            val tokens = json(responses[0].contentAsString)
            val jti = jwtDecoder.decode(tokens["access_token"].stringValue()).id!!
            assertEquals(1L, jdbcClient.sql("SELECT COUNT(*) FROM idp_jti_denylist WHERE jti = ?").param(jti).query(Long::class.java).single())
            refresh(tokens["refresh_token"].stringValue()).andExpect(status().isBadRequest)
        } else {
            assertEquals(400, responses[0].status)
            assertEquals("invalid_grant", json(responses[0].contentAsString)["error"].stringValue())
        }
    }

    @Test
    fun initialHistoryFailureRollsBackCodeConsumptionAndAuthorization() {
        val edge = "ffffffffffffffff"
        val code = startDeviceAuthorization()
        approve(userCodeFor(code), "event-1", edge).andExpect(status().isOk)
        jdbcClient.sql("ALTER TABLE idp_device_grant_refresh_token ADD COLUMN persistence_fault varchar(1) NOT NULL").update()
        try {
            poll(code).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("server_error"))
            assertEquals(0L, jdbcClient.sql("SELECT COUNT(*) FROM oauth2_authorization WHERE access_token_value IS NOT NULL OR refresh_token_value IS NOT NULL").query(Long::class.java).single())
            assertEquals(0L, jdbcClient.sql("SELECT COUNT(*) FROM idp_device_grant_refresh_token").query(Long::class.java).single())
        } finally {
            jdbcClient.sql("ALTER TABLE idp_device_grant_refresh_token DROP COLUMN persistence_fault").update()
        }
        poll(code).andExpect(status().isOk)
        poll(code).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("invalid_grant"))
    }

    @Test
    fun removedCameraScopeRejectsRefreshAndInitialIssuance() {
        val code = startDeviceAuthorization()
        approve(userCodeFor(code), "event-1", "abababababababab").andExpect(status().isOk)
        val rt = json(poll(code).andExpect(status().isOk).andReturn().response.contentAsString)["refresh_token"].stringValue()
        val next = startDeviceAuthorization()
        approve(userCodeFor(next), "event-1", "acacacacacacacac").andExpect(status().isOk)
        val original = clients.findByClientId("esp-camera")!!
        try {
            clients.save(RegisteredClient.from(original).scopes { it.clear() }.build())
            refresh(rt).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("invalid_scope"))
            poll(next).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("invalid_scope"))
        } finally {
            clients.save(original)
        }
    }

    @Test
    fun staffTokenWithoutJtiCannotApproveOrRevoke() {
        val token = staffToken(jti = null)
        val code = startDeviceAuthorization()
        approve(userCodeFor(code), "event-1", "babababababababa", token = token).andExpect(status().isUnauthorized)
        revoke("event-1", "babababababababa", staffToken = token).andExpect(status().isUnauthorized)
    }

    @Test
    fun staffTokenRequiresEventsManageForApprovalAndRevocation() {
        val code = startDeviceAuthorization()
        val edge = "abababababababab"
        val insufficient = staffToken(scope = "openid tenant.read events.read")
        approve(userCodeFor(code), "event-1", edge, token = insufficient).andExpect(status().isForbidden)
        revoke("event-1", edge, staffToken = insufficient).andExpect(status().isForbidden)
        approve(userCodeFor(code), "event-1", edge, token = staffToken(scope = null)).andExpect(status().isForbidden)
        poll(code).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("authorization_pending"))
        assertNull(revocation(edge))
        approve(userCodeFor(code), "event-1", edge, token = staffToken(scope = "events.manage"))
            .andExpect(status().isOk)
        revoke("event-1", edge, staffToken = staffToken(scope = "events.manage"))
            .andExpect(status().isNoContent)
    }

    @Test
    fun staffTokenAudienceMustBeAllowed() {
        val edgeDeviceId = "bababababababab0"
        for (audience in listOf(emptyList(), listOf("other-api"))) {
            val token = staffToken(audience = audience)
            val deviceCode = startDeviceAuthorization()
            approve(userCodeFor(deviceCode), "event-1", edgeDeviceId, token = token)
                .andExpect(status().isUnauthorized)
            revoke("event-1", edgeDeviceId, staffToken = token)
                .andExpect(status().isUnauthorized)
        }
    }

    @Test
    fun staffTokenWithInvalidTenantIdIsRejected() {
        val token = staffToken(tenantId = "tenant a")
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", "bababababababab1", token = token)
            .andExpect(status().isUnauthorized)
        revoke("event-1", "bababababababab1", staffToken = token)
            .andExpect(status().isUnauthorized)
    }

    @Test
    fun revokedIssuedStaffAccessTokenCannotApproveOrRevoke() {
        val redirect = "http://127.0.0.1:8080/login/oauth2/code/client-123"
        val challenge = mockMvc.challengeFrom(
            get("/oauth2/authorize")
                .queryParam("client_id", "client-123").queryParam("response_type", "code").queryParam("redirect_uri", redirect)
                .queryParam("scope", "events.manage").queryParam("resource", "https://api.example.com/tenants/tenant-a").queryParam("audience", "backend-api")
                .queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").queryParam("code_challenge_method", "S256"),
        )
        val session = mockMvc.loginWithChallengeSession(challenge)
        val location = mockMvc.perform(resumeAuthorization(challenge, session))
            .andExpect(status().isFound).andReturn().response.redirectedUrl!!
        val authCode = UriComponentsBuilder.fromUriString(location).build().queryParams.getFirst("code")!!
        val tokens = json(mockMvc.perform(post("/oauth2/token").with(httpBasic("client-123", "secret"))
            .param("grant_type", "authorization_code").param("code", authCode).param("redirect_uri", redirect)
            .param("code_verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
            .andExpect(status().isOk).andReturn().response.contentAsString)
        val token = tokens["access_token"].stringValue()
        val edge = "adadadadadadadad"
        revoke("event-1", edge, permanent = false, staffToken = token).andExpect(status().isNoContent)
        mockMvc.perform(post("/oauth2/revoke").with(httpBasic("client-123", "secret")).param("token", token)).andExpect(status().isOk)
        revoke("event-1", edge, staffToken = token).andExpect(status().isUnauthorized)
        val code = startDeviceAuthorization()
        approve(userCodeFor(code), "event-1", edge, reapproval = true, token = token).andExpect(status().isUnauthorized)
    }

    @Test
    fun lifecycleRevocationRequiresExactServiceResourceAndSurvivesMembershipRemoval() {
        val edge = "aeaeaeaeaeaeaeae"
        val code = startDeviceAuthorization()
        approve(userCodeFor(code), "event-1", edge).andExpect(status().isOk)
        val rt = json(poll(code).andExpect(status().isOk).andReturn().response.contentAsString)["refresh_token"].stringValue()
        // A valid tenant membership without any event membership represents an archived event.
        cacheRepository.deleteAll()
        cacheRepository.save(RelationMembershipCache(
            cacheId = RelationMembershipCacheId("tenant-a", IdpUserDetailsManager.DEVELOPMENT_USER_ID),
            membership = TenantMembership("tenant-a", RelationRole.OWNER, emptyList()),
            cachedAt = Instant.now(), expiresAt = Instant.now().plusSeconds(300),
        ))
        revoke("event-1", edge).andExpect(status().isForbidden)
        val original = clients.findByClientId("console-ui")!!
        fun serviceRevoke(tenant: String = "tenant-a", event: String = "event-1", permanent: Boolean = true) =
            mockMvc.perform(post("/api/device-authorization/revoke").with(httpBasic("console-ui", "secret"))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"tenant_id":"$tenant","event_id":"$event","edge_device_id":"$edge","permanent":$permanent}"""))
        serviceRevoke().andExpect(status().isForbidden)
        try {
            val settings = ClientSettings.withSettings(original.clientSettings.settings)
                .setting(DeviceGrantService.LIFECYCLE_RESOURCES_SETTING,
                    listOf("https://api.example.com/tenants/tenant-a/events/event-1")).build()
            clients.save(RegisteredClient.from(original).clientSettings(settings).build())
            serviceRevoke(tenant = "tenant-b").andExpect(status().isForbidden)
            serviceRevoke(event = "event-2").andExpect(status().isForbidden)
            serviceRevoke(permanent = false).andExpect(status().isForbidden)
            serviceRevoke().andExpect(status().isNoContent)
            serviceRevoke().andExpect(status().isNoContent)
            assertEquals(true, revocation(edge)?.permanent)
            refresh(rt).andExpect(status().isBadRequest).andExpect(jsonPath("$.error").value("invalid_grant"))
        } finally {
            clients.save(original)
        }
    }

    @Test
    fun sameEventAndEdgeInTwoTenantsRemainIndependent() {
        val edge = "afafafafafafafaf"
        users.createUser("tenant-b", User.withUsername("camera-staff").password("{noop}password").roles("USER").build())
        try {
            val subject = users.loadUserByUsername("tenant-b", "camera-staff").id
            cacheRepository.save(RelationMembershipCache(
                cacheId = RelationMembershipCacheId("tenant-b", subject),
                membership = TenantMembership("tenant-b", RelationRole.OWNER, listOf(EventMembership("event-1", RelationRole.OWNER))),
                cachedAt = Instant.now(), expiresAt = Instant.now().plusSeconds(300),
            ))
            val tokenB = staffToken("tenant-b", subject)
            val codeA = startDeviceAuthorization()
            approve(userCodeFor(codeA), "event-1", edge).andExpect(status().isOk)
            val rtA = json(poll(codeA).andExpect(status().isOk).andReturn().response.contentAsString)["refresh_token"].stringValue()
            val codeB = startDeviceAuthorization()
            approve(userCodeFor(codeB), "event-1", edge, token = tokenB).andExpect(status().isOk)
            val rtB = json(poll(codeB).andExpect(status().isOk).andReturn().response.contentAsString)["refresh_token"].stringValue()
            refresh(rtA).andExpect(status().isOk)
            val replaceA = startDeviceAuthorization()
            approve(userCodeFor(replaceA), "event-1", edge).andExpect(status().isOk)
            revoke("event-1", edge, permanent = false).andExpect(status().isNoContent)
            assertNull(deviceRepository.findRevocation("tenant-b", "event-1", edge))
            refresh(rtB).andExpect(status().isOk)
            revoke("event-1", edge, staffToken = tokenB).andExpect(status().isNoContent)
            val reapproveA = startDeviceAuthorization()
            approve(userCodeFor(reapproveA), "event-1", edge, reapproval = true).andExpect(status().isOk)
            assertNull(deviceRepository.findRevocation("tenant-a", "event-1", edge))
            assertEquals(true, deviceRepository.findRevocation("tenant-b", "event-1", edge)?.permanent)
            poll(reapproveA).andExpect(status().isOk)
            val replacementA = startDeviceAuthorization()
            approve(userCodeFor(replacementA), "event-1", edge).andExpect(status().isOk)
            val nextB = startDeviceAuthorization()
            approve(userCodeFor(nextB), "event-1", edge, reapproval = true, token = tokenB).andExpect(status().isBadRequest)
            assertEquals(2L, grantLockCount(edge))
        } finally {
            users.deleteUser("tenant-b", "camera-staff")
        }
    }

    @Test
    fun statusReportsUnapprovedActiveSuspendedExpiredAndRevokedEdges() {
        val unapproved = "b000000000000001"
        val active = "b000000000000002"
        val suspended = "b000000000000003"
        val expired = "b000000000000004"
        val revoked = "b000000000000005"
        listOf(active, suspended, expired, revoked).forEach { edge ->
            val deviceCode = startDeviceAuthorization()
            approve(userCodeFor(deviceCode), "event-1", edge).andExpect(status().isOk)
        }
        revoke("event-1", suspended, permanent = false).andExpect(status().isNoContent)
        revoke("event-1", revoked, permanent = true).andExpect(status().isNoContent)
        jdbcClient.sql("UPDATE idp_device_grant SET absolute_expires_at = ? WHERE edge_device_id = ?")
            .param(java.sql.Timestamp.from(Instant.now().minusSeconds(1)))
            .param(expired)
            .update()

        deviceStatus("event-1", listOf(unapproved, active, suspended, expired, revoked, active))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.devices.length()").value(5))
            .andExpect(jsonPath("$.devices[0].edge_device_id").value(unapproved))
            .andExpect(jsonPath("$.devices[0].state").value("unapproved"))
            .andExpect(jsonPath("$.devices[1].edge_device_id").value(active))
            .andExpect(jsonPath("$.devices[1].state").value("active"))
            .andExpect(jsonPath("$.devices[2].state").value("suspended"))
            .andExpect(jsonPath("$.devices[3].state").value("expired"))
            .andExpect(jsonPath("$.devices[4].state").value("revoked"))
    }

    @Test
    fun statusFollowsAutomaticSuspensionAndReapproval() {
        val edgeDeviceId = "b000000000000006"
        val deviceCode = startDeviceAuthorization()
        approve(userCodeFor(deviceCode), "event-1", edgeDeviceId).andExpect(status().isOk)
        val firstRefresh = json(
            poll(deviceCode).andExpect(status().isOk).andReturn().response.contentAsString,
        )["refresh_token"].asText()
        refresh(firstRefresh).andExpect(status().isOk)
        refresh(firstRefresh).andExpect(status().isBadRequest)

        deviceStatus("event-1", listOf(edgeDeviceId))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.devices[0].state").value("suspended"))

        val reapprovalCode = startDeviceAuthorization()
        approve(userCodeFor(reapprovalCode), "event-1", edgeDeviceId, reapproval = true)
            .andExpect(status().isOk)
        deviceStatus("event-1", listOf(edgeDeviceId))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.devices[0].state").value("active"))
    }

    @Test
    fun statusIsScopedToTheStaffTenant() {
        val edge = "b000000000000007"
        users.createUser("tenant-b", User.withUsername("status-staff").password("{noop}password").roles("USER").build())
        try {
            val subject = users.loadUserByUsername("tenant-b", "status-staff").id
            cacheRepository.save(RelationMembershipCache(
                cacheId = RelationMembershipCacheId("tenant-b", subject),
                membership = TenantMembership("tenant-b", RelationRole.OWNER, listOf(EventMembership("event-1", RelationRole.OWNER))),
                cachedAt = Instant.now(), expiresAt = Instant.now().plusSeconds(300),
            ))
            val deviceCode = startDeviceAuthorization()
            approve(userCodeFor(deviceCode), "event-1", edge).andExpect(status().isOk)

            deviceStatus("event-1", listOf(edge), staffToken = staffToken("tenant-b", subject))
                .andExpect(status().isOk)
                .andExpect(jsonPath("$.devices[0].state").value("unapproved"))
        } finally {
            users.deleteUser("tenant-b", "status-staff")
        }
    }

    @Test
    fun statusRequiresVerifiedStaffEventRoleBffCredentialsAndValidIds() {
        val edgeDeviceId = "b000000000000008"

        deviceStatus("event-1", listOf(edgeDeviceId), staffToken = null)
            .andExpect(status().isUnauthorized)
        deviceStatus("event-3", listOf(edgeDeviceId))
            .andExpect(status().isForbidden)
        deviceStatus("event-1", listOf(edgeDeviceId), staffToken = staffToken(scope = "events.read"))
            .andExpect(status().isForbidden)
        deviceStatus("event-1", listOf("not-a-device-id"))
            .andExpect(status().isBadRequest)
        deviceStatus("event-1", emptyList())
            .andExpect(status().isBadRequest)
        deviceStatus("event-1", List(101) { "%016x".format(it) })
            .andExpect(status().isBadRequest)
        mockMvc.perform(
            post("/api/device-authorization/status")
                .with(httpBasic("console-ui", "wrong-secret"))
                .header(STAFF_TOKEN_HEADER, staffToken())
                .contentType(MediaType.APPLICATION_JSON)
                .content(statusBody("event-1", listOf(edgeDeviceId))),
        )
            .andExpect(status().isUnauthorized)
        deviceStatus("event-1", listOf(edgeDeviceId))
            .andExpect(status().isOk)
    }

    protected fun startDeviceAuthorization(): String {
        val result = mockMvc.perform(
            post("/oauth2/device_authorization")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("client_id", "esp-camera")
                .param("scope", "events.stream"),
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.device_code").exists())
            .andExpect(jsonPath("$.user_code").exists())
            .andExpect(jsonPath("$.verification_uri").exists())
            .andExpect(jsonPath("$.expires_in").isNumber)
            .andExpect(jsonPath("$.interval").value(5))
            .andReturn()
        return json(result.response.contentAsString)["device_code"].asText()
    }

    protected fun poll(deviceCode: String) =
        mockMvc.perform(
            post("/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("client_id", "esp-camera")
                .param("grant_type", AuthorizationGrantType.DEVICE_CODE.value)
                .param("device_code", deviceCode),
        )

    protected fun refresh(refreshToken: String) =
        mockMvc.perform(
            post("/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("client_id", "esp-camera")
                .param("grant_type", AuthorizationGrantType.REFRESH_TOKEN.value)
                .param("refresh_token", refreshToken),
        )

    protected fun approve(
        userCode: String,
        eventId: String,
        edgeDeviceId: String,
        reapproval: Boolean? = null,
        token: String = staffToken(),
    ) =
        mockMvc.perform(
            post("/api/device-authorization/approve")
                .with(httpBasic("console-ui", "secret"))
                .header(STAFF_TOKEN_HEADER, token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(approvalBody(userCode, eventId, edgeDeviceId, reapproval)),
        )

    protected fun revoke(
        eventId: String,
        edgeDeviceId: String,
        permanent: Boolean? = null,
        staffToken: String? = staffToken(),
    ) = mockMvc.perform(
        post("/api/device-authorization/revoke")
            .with(httpBasic("console-ui", "secret"))
            .apply { if (staffToken != null) header(STAFF_TOKEN_HEADER, staffToken) }
            .contentType(MediaType.APPLICATION_JSON)
            .content(revocationBody(eventId, edgeDeviceId, permanent)),
    )

    protected fun deviceStatus(
        eventId: String,
        edgeDeviceIds: List<String>,
        staffToken: String? = staffToken(),
    ) = mockMvc.perform(
        post("/api/device-authorization/status")
            .with(httpBasic("console-ui", "secret"))
            .apply { if (staffToken != null) header(STAFF_TOKEN_HEADER, staffToken) }
            .contentType(MediaType.APPLICATION_JSON)
            .content(statusBody(eventId, edgeDeviceIds)),
    )

    private fun performConcurrently(
        vararg requests: () -> MockHttpServletResponse,
    ): List<MockHttpServletResponse> {
        val executor = Executors.newFixedThreadPool(requests.size)
        val ready = CountDownLatch(requests.size)
        val start = CountDownLatch(1)
        return try {
            val futures = requests.map { request ->
                executor.submit(
                    Callable {
                        ready.countDown()
                        start.await(10, TimeUnit.SECONDS)
                        request()
                    },
                )
            }
            ready.await(10, TimeUnit.SECONDS)
            start.countDown()
            futures.map { it.get(30, TimeUnit.SECONDS) }
        } finally {
            executor.shutdownNow()
        }
    }

    protected fun userCodeFor(deviceCode: String): String =
        jdbcClient.sql("SELECT user_code_value FROM oauth2_authorization WHERE device_code_value = ?")
            .param(deviceCode)
            .query(String::class.java)
            .single()

    private fun grant(edgeDeviceId: String): GrantRow =
        jdbcClient.sql(
            """
            SELECT id, approved_at, absolute_expires_at, revoked_at
            FROM idp_device_grant WHERE edge_device_id = ?
            ORDER BY created_at DESC
            """.trimIndent(),
        )
            .param(edgeDeviceId)
            .query { rs, _ ->
                GrantRow(
                    id = rs.getString("id"),
                    approvedAt = rs.getTimestamp("approved_at").toInstant(),
                    absoluteExpiresAt = rs.getTimestamp("absolute_expires_at").toInstant(),
                    revokedAt = rs.getTimestamp("revoked_at")?.toInstant(),
                )
            }
            .single()

    private fun revocation(edgeDeviceId: String): RevocationRow? =
        jdbcClient.sql(
            "SELECT permanent FROM idp_revoked_edge_device WHERE event_id = ? AND edge_device_id = ?",
        )
            .param("event-1")
            .param(edgeDeviceId)
            .query { rs, _ -> RevocationRow(rs.getBoolean("permanent")) }
            .optional()
            .orElse(null)

    private fun refreshTokenExpiresAt(grantId: String): Instant =
        jdbcClient.sql("SELECT refresh_token_expires_at FROM oauth2_authorization WHERE id = ?")
            .param(grantId)
            .query { rs, _ -> rs.getTimestamp("refresh_token_expires_at").toInstant() }
            .single()

    private fun grantLockCount(edgeDeviceId: String): Long =
        jdbcClient.sql("SELECT COUNT(*) FROM idp_device_grant_lock WHERE edge_device_id = ?")
            .param(edgeDeviceId)
            .query(Long::class.java)
            .single()

    private fun assertEventAccess(accessToken: String, edgeDeviceId: String, eventId: String) {
        val jwt = jwtDecoder.decode(accessToken)
        assertEquals(IdpUserDetailsManager.DEVELOPMENT_USER_ID, jwt.subject)
        assertEquals("esp-camera", jwt.getClaimAsString("client_id"))
        assertEquals("events.stream", jwt.getClaimAsString("scope"))
        assertEquals(TOKEN_USE_EVENT_ACCESS, jwt.getClaimAsString("token_use"))
        assertEquals("tenant-a", jwt.getClaimAsString("tenant_id"))
        assertEquals(eventId, jwt.getClaimAsString("event_id"))
        assertEquals("https://api.example.com/tenants/tenant-a/events/$eventId", jwt.getClaimAsString("resource"))
        assertEquals(edgeDeviceId, jwt.getClaimAsString("edge_device_id"))
        assertEquals(listOf("backend-api"), jwt.audience)
        assertTrue(!jwt.expiresAt!!.isAfter(Instant.now().plusSeconds(601)))
    }

    private fun staffToken(
        tenantId: String = "tenant-a",
        subject: String = IdpUserDetailsManager.DEVELOPMENT_USER_ID,
        jti: String? = UUID.randomUUID().toString(),
        scope: String? = "events.manage",
        audience: List<String> = listOf("backend-api"),
    ): String {
        val now = Instant.now()
        val claims = JwtClaimsSet.builder()
            .issuer("http://localhost:8080")
            .subject(subject)
            .audience(audience)
            .issuedAt(now)
            .notBefore(now)
            .expiresAt(now.plusSeconds(300))
            .apply { if (jti != null) id(jti) }
            .claim("client_id", "console-ui")
            .claim("tenant_id", tenantId)
            .apply { if (scope != null) claim("scope", scope) }
            .claim("token_use", TOKEN_USE_TENANT_ACCESS)
            .build()
        return jwtEncoder.encode(
            JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(), claims),
        ).tokenValue
    }

    private fun approvalBody(
        userCode: String,
        eventId: String,
        edgeDeviceId: String,
        reapproval: Boolean? = null,
    ): String {
        val reapprovalField = reapproval?.let { ""","reapproval":$it""" }.orEmpty()
        return """{"user_code":"$userCode","event_id":"$eventId","edge_device_id":"$edgeDeviceId"$reapprovalField}"""
    }

    private fun revocationBody(eventId: String, edgeDeviceId: String, permanent: Boolean?): String {
        val permanentField = permanent?.let { ""","permanent":$it""" }.orEmpty()
        return """{"event_id":"$eventId","edge_device_id":"$edgeDeviceId"$permanentField}"""
    }

    private fun statusBody(eventId: String, edgeDeviceIds: List<String>): String =
        """{"event_id":"$eventId","edge_device_ids":[${edgeDeviceIds.joinToString(",") { "\"$it\"" }}]}"""

    protected fun json(body: String) = tools.jackson.databind.json.JsonMapper.builder().build().readTree(body)

    private data class GrantRow(
        val id: String,
        val approvedAt: Instant,
        val absoluteExpiresAt: Instant,
        val revokedAt: Instant?,
    )

    private data class RevocationRow(
        val permanent: Boolean,
    )
}
