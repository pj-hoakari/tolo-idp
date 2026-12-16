package dev.usbharu.toloidp.security

import dev.usbharu.toloidp.client.ClientPolicy
import dev.usbharu.toloidp.client.ClientType
import dev.usbharu.toloidp.devicegrant.DeviceGrantRepository
import dev.usbharu.toloidp.scope.ScopePolicy
import org.springframework.security.crypto.keygen.Base64StringKeyGenerator
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.OAuth2Token
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator
import java.time.Clock
import java.util.Base64

/**
 * Issues DPoP-bound refresh tokens for public clients using the Authorization Code
 * and Refresh Token grants.
 *
 * Spring Authorization Server's default generator refuses to issue refresh tokens to
 * public clients on the Authorization Code grant, regardless of DPoP. The project
 * specification requires public-client refresh tokens to be bound to the same DPoP
 * key as the access token, so this generator issues them only when the framework has
 * verified a DPoP proof and stored it in the token context. During the migration
 * period a public client without a DPoP proof keeps its existing bearer-only flow
 * with no refresh token.
 */
class PublicClientRefreshTokenGenerator(
    private val delegate: OAuth2TokenGenerator<OAuth2Token>,
    private val deviceGrants: DeviceGrantRepository,
    private val clock: Clock = Clock.systemUTC(),
) : OAuth2TokenGenerator<OAuth2Token> {
    private val refreshTokenGenerator = Base64StringKeyGenerator(
        Base64.getUrlEncoder().withoutPadding(),
        96,
    )

    override fun generate(context: OAuth2TokenContext): OAuth2Token? {
        if (context.tokenType != OAuth2TokenType.REFRESH_TOKEN) {
            return delegate.generate(context)
        }
        if (context.authorizedScopes == ScopePolicy.REGISTRATION_SCOPES) {
            return null
        }
        val policy = ClientPolicy.from(context.registeredClient) ?: return delegate.generate(context)
        if (policy.clientType != ClientType.PUBLIC) {
            return delegate.generate(context)
        }
        val grantType = context.authorizationGrantType
        if (grantType != AuthorizationGrantType.AUTHORIZATION_CODE &&
            grantType != AuthorizationGrantType.REFRESH_TOKEN
        ) {
            return delegate.generate(context)
        }
        // Device Authorization Grant refresh tokens are not DPoP-bound and retain
        // the camera client's existing behavior (including the 7-day absolute cap).
        if (context.authorization?.id?.let(deviceGrants::findById) != null) {
            return delegate.generate(context)
        }
        val proof: Jwt? = context.get(OAuth2TokenContext.DPOP_PROOF_KEY)
        if (proof == null) return null
        val issuedAt = clock.instant()
        val expiresAt = issuedAt.plus(context.registeredClient.tokenSettings.refreshTokenTimeToLive)
        return OAuth2RefreshToken(refreshTokenGenerator.generateKey(), issuedAt, expiresAt)
    }
}
