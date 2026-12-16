package dev.usbharu.toloidp.security

import com.nimbusds.jose.jwk.JWK
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.jwt.DPoPProofContext
import org.springframework.security.oauth2.jwt.DPoPProofJwtDecoderFactory
import org.springframework.security.oauth2.jwt.Jwt

/**
 * Shared DPoP proof verification and JWK thumbprint helpers.
 *
 * Spring Authorization Server verifies DPoP proofs for the standard token endpoint
 * grants, but the custom Token Exchange provider replaces the standard provider and
 * must verify proofs itself. Both paths use the same decoder factory and thumbprint
 * calculation so `cnf.jkt` has one definition.
 */
internal object DPoPProofs {
    private val decoderFactory = DPoPProofJwtDecoderFactory()

    fun verify(proof: String, method: String, targetUri: String): Jwt =
        try {
            val decoder = decoderFactory.createDecoder(
                DPoPProofContext.withDPoPProof(proof)
                    .method(method)
                    .targetUri(targetUri)
                    .build(),
            )
            decoder.decode(proof)
        } catch (ex: OAuth2AuthenticationException) {
            throw ex
        } catch (ex: Exception) {
            throw invalidProof(ex)
        }

    fun verifyIfPresent(parameters: Map<String, Any?>): Jwt? {
        val proof = parameters["dpop_proof"] as? String
        if (proof.isNullOrBlank()) return null
        val method = parameters["dpop_method"] as? String ?: throw invalidProof()
        val targetUri = parameters["dpop_target_uri"] as? String ?: throw invalidProof()
        return verify(proof, method, targetUri)
    }

    fun thumbprint(proof: Jwt): String {
        val jwkMap = proof.headers["jwk"] as? Map<*, *> ?: throw invalidProof()
        val jwk = try {
            JWK.parse(jwkMap.entries.associate { it.key.toString() to it.value })
        } catch (ex: Exception) {
            throw invalidProof(ex)
        }
        return try {
            jwk.computeThumbprint().toString()
        } catch (ex: Exception) {
            throw invalidProof(ex)
        }
    }

    private fun invalidProof(cause: Throwable? = null): OAuth2AuthenticationException =
        if (cause == null) {
            OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_DPOP_PROOF))
        } else {
            OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_DPOP_PROOF), cause)
        }
}
