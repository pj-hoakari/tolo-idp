package dev.usbharu.toloidp.security

import dev.usbharu.toloidp.audit.AuditEventType
import dev.usbharu.toloidp.audit.AuditService
import dev.usbharu.toloidp.audit.TokenAuditEvent
import dev.usbharu.toloidp.user.IdpUserDetailsManager
import dev.usbharu.toloidp.client.ClientPolicy
import dev.usbharu.toloidp.devicegrant.DeviceGrantService
import dev.usbharu.toloidp.client.ClientType
import dev.usbharu.toloidp.logging.structuredDebug
import dev.usbharu.toloidp.logging.structuredTrace
import dev.usbharu.toloidp.logging.structuredWarn
import dev.usbharu.toloidp.relation.RelationLookupException
import dev.usbharu.toloidp.relation.RelationService
import dev.usbharu.toloidp.resource.ResourceParser
import dev.usbharu.toloidp.scope.IdpScopes
import dev.usbharu.toloidp.scope.ScopeNotAllowedException
import dev.usbharu.toloidp.scope.ScopePolicy
import org.slf4j.LoggerFactory
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer
import org.springframework.stereotype.Component
import java.time.Duration
import java.time.Instant
import java.util.UUID

/**
 * access token JWT に仕様で定義した claim を追加する customizer。
 *
 * Authorization Code / Refresh Token grant では tenant access token（scope が tenant.join だけなら registration token）、Token Exchange grant では event access
 * token を生成する。role claim は意図的に入れず、Resource Server が token context と自身の
 * policy から最終認可を行う。
 */
@Component
class ToloJwtCustomizer(
    private val users: IdpUserDetailsManager,
    private val resourceParser: ResourceParser,
    private val relationService: RelationService,
    private val scopePolicy: ScopePolicy,
    private val deviceGrantService: DeviceGrantService,
    private val auditService: AuditService,
) : OAuth2TokenCustomizer<JwtEncodingContext> {
    /**
     * access token だけを対象にし、grant type ごとの claim 付与処理へ委譲する。
     */
    override fun customize(context: JwtEncodingContext) {
        val grantType = context.requireAuthorizationGrantType()
        if (context.tokenType != OAuth2TokenType.ACCESS_TOKEN) {
            if (context.tokenType.value == "id_token") {
                if (grantType == AuthorizationGrantType.AUTHORIZATION_CODE) {
                    val request = context.authorization
                        ?.getAttribute<OAuth2AuthorizationRequest>(OAuth2AuthorizationRequest::class.java.name)
                    val nonce = request?.additionalParameters?.get("nonce") as? String
                    // Nonce is opaque: the framework's hasText check drops whitespace values.
                    if (!nonce.isNullOrEmpty()) context.claims.claim("nonce", nonce)
                }
                val principal = context.requirePrincipal()
                OidcAuthenticationRequestValidator.authenticationTime(principal)?.let {
                    context.claims.claim("auth_time", java.util.Date.from(Instant.ofEpochSecond(it)))
                }
            }
            return
        }
        when (grantType) {
            AuthorizationGrantType.AUTHORIZATION_CODE -> customizeTenantAccess(context)
            AuthorizationGrantType.REFRESH_TOKEN -> {
                if (deviceGrantService.findByAuthorizationId(context.authorization?.id) != null) {
                    customizeDeviceAccess(context)
                } else {
                    customizeTenantAccess(context)
                }
            }
            AuthorizationGrantType.DEVICE_CODE -> customizeDeviceAccess(context)
            AuthorizationGrantType.TOKEN_EXCHANGE -> customizeEventAccess(context)
        }
    }

    private fun customizeDeviceAccess(context: JwtEncodingContext) {
        val clientId = context.registeredClient.clientId
        val policy = ClientPolicy.from(context.registeredClient)
            ?: throw OAuth2AuthenticationException("invalid_request")
        val grant = deviceGrantService.requireActiveGrant(context.authorization?.id, clientId)
        if (context.authorizedScopes != setOf(IdpScopes.EVENTS_STREAM) ||
            !policy.allowedScopes.containsAll(context.authorizedScopes)
        ) {
            throw OAuth2AuthenticationException(OAuth2Error("invalid_scope"))
        }
        val now = Instant.now()
        val expiresAt = minOf(now.plus(policy.eventAccessTtl), grant.absoluteExpiresAt)
        if (!expiresAt.isAfter(now)) {
            throw OAuth2AuthenticationException(OAuth2Error("invalid_grant"))
        }
        val audience = policy.allowedAudiences.singleOrNull()
            ?: throw OAuth2AuthenticationException(OAuth2Error("invalid_target"))
        context.claims
            .subject(grant.approverSubject)
            .audience(listOf(audience))
            .issuedAt(now)
            .notBefore(now)
            .expiresAt(expiresAt)
            .id(UUID.randomUUID().toString())
            .claim("client_id", clientId)
            .claim("scope", context.authorizedScopes.joinToString(" "))
            .claim("token_use", TOKEN_USE_EVENT_ACCESS)
            .claim("tenant_id", grant.tenantId)
            .claim("event_id", grant.eventId)
            .claim("edge_device_id", grant.edgeDeviceId)
            .claim("resource", resourceParser.tenantResource(grant.tenantId) + "/events/${grant.eventId}")
        log.structuredDebug(
            "Device event access JWT claims customized",
            "event" to "device_event_access_jwt_claims_customized",
            "client_id" to clientId,
            "tenant_id" to grant.tenantId,
            "event_id" to grant.eventId,
            "edge_device_id" to grant.edgeDeviceId,
            "audience" to audience,
            "result" to "success",
        )
    }

    private fun customizeTenantAccess(context: JwtEncodingContext) {
        val clientId = context.registeredClient.clientId
        log.structuredTrace(
            "Tenant access JWT customization started",
            "event" to "tenant_access_jwt_customization_started",
            "client_id" to clientId,
            "scope_count" to context.authorizedScopes.size,
        )
        val policy = ClientPolicy.from(context.registeredClient)
            ?: throw OAuth2AuthenticationException("invalid_request")
        val grantType = context.requireAuthorizationGrantType()
        if (grantType.value !in policy.allowedGrantTypes) {
            throw OAuth2AuthenticationException(OAuth2Error("unauthorized_client"))
        }
        log.structuredDebug(
            "Tenant access client policy loaded",
            "event" to "tenant_access_client_policy_loaded",
            "client_id" to clientId,
            "allowed_audience_count" to policy.allowedAudiences.size,
            "allowed_scope_count" to policy.allowedScopes.size,
        )
        val authorizationRequest = context.authorization
            ?.getAttribute<OAuth2AuthorizationRequest>(OAuth2AuthorizationRequest::class.java.name)
            ?: throw OAuth2AuthenticationException("invalid_grant")
        val resource = authorizationRequest.additionalParameters[OAuth2ParameterNames.RESOURCE] as? String
            ?: throw OAuth2AuthenticationException("invalid_grant")
        val tenantResource = try {
            resourceParser.parseTenant(resource)
        } catch (ex: RuntimeException) {
            log.structuredWarn(
                "Tenant access JWT customization rejected",
                ex,
                "event" to "tenant_access_jwt_customization_rejected",
                "client_id" to clientId,
                "failure_reason" to "invalid_resource",
            )
            throw OAuth2AuthenticationException(OAuth2Error("invalid_target"))
        }
        val audienceParameter = authorizationRequest.additionalParameters[OAuth2ParameterNames.AUDIENCE]
        val audience = when (audienceParameter) {
            null -> policy.allowedAudiences.singleOrNull()
                ?: throw OAuth2AuthenticationException(OAuth2Error("invalid_target"))
            is String -> audienceParameter
            else -> throw OAuth2AuthenticationException(OAuth2Error("invalid_target"))
        }
        if (audience !in policy.allowedAudiences) {
            throw OAuth2AuthenticationException(OAuth2Error("invalid_target"))
        }
        if (scopePolicy.isRegistrationRequest(authorizationRequest.scopes)) {
            return customizeRegistration(context, tenantResource.tenantId, audience, policy)
        }

        try {
            val principal = context.requirePrincipal()
            val membership = relationService.getMembership(tenantResource.tenantId, users.requireTenantUser(tenantResource.tenantId, principal.name).id)
            log.structuredDebug(
                "Tenant access membership loaded",
                "event" to "tenant_access_membership_loaded",
                "client_id" to clientId,
                "tenant_id" to tenantResource.tenantId,
                "subject" to principal.name,
                "tenant_role" to membership.tenantRole,
            )
            scopePolicy.requireAllowed(context.authorizedScopes, policy.allowedScopes, "scope_not_allowed_for_client")
            scopePolicy.requireTenantAccessScopes(context.authorizedScopes, membership.tenantRole, "scope_not_allowed_for_role")
        } catch (ex: ScopeNotAllowedException) {
            log.structuredWarn(
                "Tenant access scope validation failed",
                ex,
                "event" to "tenant_access_scope_validation_failed",
                "client_id" to clientId,
                "tenant_id" to tenantResource.tenantId,
                "scope_count" to context.authorizedScopes.size,
                "failure_reason" to ex.reason,
            )
            throw OAuth2AuthenticationException(OAuth2Error("invalid_scope"))
        } catch (ex: RelationLookupException) {
            log.structuredWarn(
                "Tenant access relation lookup failed",
                ex,
                "event" to "tenant_access_relation_lookup_failed",
                "client_id" to clientId,
                "tenant_id" to tenantResource.tenantId,
                "failure_reason" to ex.reason,
            )
            throw OAuth2AuthenticationException(OAuth2Error("invalid_grant"))
        }

        bindDPoPIfPresent(context, policy)

        val now = Instant.now()
        context.claims
            .audience(listOf(audience))
            .issuedAt(now)
            .notBefore(now)
            .expiresAt(now.plus(policy.tenantAccessTtl))
            .id(UUID.randomUUID().toString())
            .claim("client_id", clientId)
            .claim("scope", context.authorizedScopes.joinToString(" "))
            .claim("token_use", TOKEN_USE_TENANT_ACCESS)
            .claim("resource", tenantResource.value)
            .claim("tenant_id", tenantResource.tenantId)
        log.structuredDebug(
            "Tenant access JWT claims customized",
            "event" to "tenant_access_jwt_claims_customized",
            "client_id" to clientId,
            "tenant_id" to tenantResource.tenantId,
            "audience" to audience,
            "scope_count" to context.authorizedScopes.size,
            "result" to "success",
        )
        log.structuredTrace("Tenant access JWT customization completed", "event" to "tenant_access_jwt_customization_completed", "client_id" to clientId, "tenant_id" to tenantResource.tenantId)
    }

    /**
     * Adds `cnf.jkt` to tokens issued to public clients when a DPoP proof is present.
     * The framework has already verified the proof before it reaches the token context.
     * Refresh tokens for public clients are issued only when the proof is present, so a
     * public-client Refresh Token grant without a DPoP proof is rejected here.
     */
    private fun bindDPoPIfPresent(context: JwtEncodingContext, policy: ClientPolicy) {
        if (policy.clientType != ClientType.PUBLIC) return
        val proof = context.get<Jwt>(OAuth2TokenContext.DPOP_PROOF_KEY)
        if (proof == null) {
            if (context.authorizationGrantType == AuthorizationGrantType.REFRESH_TOKEN) {
                log.structuredWarn(
                    "Public client access token rejected without DPoP proof",
                    "event" to "public_client_dpop_proof_missing",
                    "client_id" to context.registeredClient.clientId,
                    "failure_reason" to "invalid_dpop_proof",
                )
                throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_DPOP_PROOF))
            }
            return
        }
        val jkt = DPoPProofs.thumbprint(proof)
        context.claims.claim("cnf", linkedMapOf("jkt" to jkt))
    }

    private fun customizeRegistration(
        context: JwtEncodingContext,
        tenantId: String,
        audience: String,
        policy: ClientPolicy,
    ) {
        val clientId = context.registeredClient.clientId
        val subject = context.requirePrincipal().name
        if (IdpScopes.TENANT_JOIN !in policy.allowedScopes) {
            log.structuredWarn(
                "Registration JWT customization rejected",
                "event" to "registration_jwt_customization_rejected",
                "client_id" to clientId,
                "tenant_id" to tenantId,
                "failure_reason" to "scope_not_allowed_for_client",
            )
            throw OAuth2AuthenticationException(OAuth2Error("invalid_scope"))
        }
        val rejection = when {
            context.authorizationGrantType != AuthorizationGrantType.AUTHORIZATION_CODE -> "registration_not_refreshable"
            context.authorizedScopes != ScopePolicy.REGISTRATION_SCOPES -> "scope_not_allowed_for_token_use"
            else -> try {
                users.requireTenantUser(tenantId, subject)
                null
            } catch (ex: RelationLookupException) {
                ex.reason
            }
        }
        if (rejection != null) {
            log.structuredWarn(
                "Registration JWT customization rejected",
                "event" to "registration_jwt_customization_rejected",
                "client_id" to clientId,
                "tenant_id" to tenantId,
                "failure_reason" to rejection,
            )
            throw OAuth2AuthenticationException(OAuth2Error("invalid_grant"))
        }
        val now = Instant.now()
        val jti = UUID.randomUUID().toString()
        context.claims
            .audience(listOf(audience))
            .issuedAt(now)
            .notBefore(now)
            .expiresAt(now.plus(REGISTRATION_TTL))
            .id(jti)
            .claim("client_id", clientId)
            .claim("scope", IdpScopes.TENANT_JOIN)
            .claim("token_use", TOKEN_USE_REGISTRATION)
        auditService.record(
            TokenAuditEvent(
                eventType = AuditEventType.REGISTRATION_TOKEN_ISSUED,
                clientId = clientId,
                subject = subject,
                requestedTokenUse = TOKEN_USE_REGISTRATION,
                requestedAudience = audience,
                requestedScope = context.authorizedScopes.toList(),
                issuedScope = listOf(IdpScopes.TENANT_JOIN),
                tenantId = tenantId,
                result = "success",
                issuedJti = jti,
            ),
        )
    }

    private fun customizeEventAccess(context: JwtEncodingContext) {
        log.structuredTrace(
            "Event access JWT customization started",
            "event" to "event_access_jwt_customization_started",
            "client_id" to context.registeredClient.clientId,
            "scope_count" to context.authorizedScopes.size,
        )
        val tokenExchange = context.getAuthorizationGrant<OAuth2TokenExchangeAuthenticationToken>()
            ?: throw OAuth2AuthenticationException(OAuth2Error("invalid_request"))
        val policy = ClientPolicy.from(context.registeredClient)
            ?: throw OAuth2AuthenticationException("invalid_request")
        val resource = tokenExchange.resources.singleOrNull()
            ?: throw OAuth2AuthenticationException(OAuth2Error("invalid_target"))
        val eventResource = try {
            resourceParser.parseEvent(resource)
        } catch (ex: RuntimeException) {
            log.structuredWarn(
                "Event access JWT customization rejected",
                ex,
                "event" to "event_access_jwt_customization_rejected",
                "client_id" to context.registeredClient.clientId,
                "failure_reason" to "invalid_resource",
            )
            throw OAuth2AuthenticationException(OAuth2Error("invalid_target"))
        }
        val audience = tokenExchange.audiences.singleOrNull()
            ?: throw OAuth2AuthenticationException(OAuth2Error("invalid_target"))

        bindDPoPIfPresent(context, policy)

        val now = Instant.now()
        context.claims
            .audience(listOf(audience))
            .issuedAt(now)
            .notBefore(now)
            .expiresAt(now.plus(policy.eventAccessTtl))
            .id(UUID.randomUUID().toString())
            .claim("client_id", context.registeredClient.clientId)
            .claim("scope", context.authorizedScopes.joinToString(" "))
            .claim("token_use", TOKEN_USE_EVENT_ACCESS)
            .claim("resource", eventResource.value)
            .claim("tenant_id", eventResource.tenantId)
            .claim("event_id", eventResource.eventId)
            .apply {
                val edgeDeviceId = tokenExchange.additionalParameters[EDGE_DEVICE_ID_PARAMETER] as? String
                if (!edgeDeviceId.isNullOrEmpty()) {
                    claim("edge_device_id", edgeDeviceId)
                }
            }
        log.structuredDebug(
            "Event access JWT claims customized",
            "event" to "event_access_jwt_claims_customized",
            "client_id" to context.registeredClient.clientId,
            "tenant_id" to eventResource.tenantId,
            "event_id" to eventResource.eventId,
            "audience" to audience,
            "scope_count" to context.authorizedScopes.size,
            "result" to "success",
        )
        log.structuredTrace(
            "Event access JWT customization completed",
            "event" to "event_access_jwt_customization_completed",
            "client_id" to context.registeredClient.clientId,
            "tenant_id" to eventResource.tenantId,
            "event_id" to eventResource.eventId,
        )
    }

    private fun JwtEncodingContext.requirePrincipal(): Authentication =
        getPrincipal<Authentication>() ?: throw OAuth2AuthenticationException(OAuth2Error("invalid_request"))

    private fun JwtEncodingContext.requireAuthorizationGrantType(): AuthorizationGrantType =
        authorizationGrantType ?: throw OAuth2AuthenticationException(OAuth2Error("invalid_request"))

    companion object {
        private val log = LoggerFactory.getLogger(ToloJwtCustomizer::class.java)
        val REGISTRATION_TTL: Duration = Duration.ofMinutes(5)
    }
}
