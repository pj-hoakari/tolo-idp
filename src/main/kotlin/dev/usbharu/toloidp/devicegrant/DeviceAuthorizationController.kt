package dev.usbharu.toloidp.devicegrant

import com.fasterxml.jackson.annotation.JsonProperty
import dev.usbharu.toloidp.security.STAFF_TOKEN_HEADER
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

@RestController
@RequestMapping("/api/device-authorization")
class DeviceAuthorizationController(
    private val bffClientAuthenticator: BffClientAuthenticator,
    private val deviceGrantService: DeviceGrantService,
) {
    @PostMapping("/approve")
    fun approve(
        @RequestHeader(HttpHeaders.AUTHORIZATION, required = false) authorization: String?,
        @RequestHeader(STAFF_TOKEN_HEADER, required = false) staffToken: String?,
        @RequestBody request: DeviceAuthorizationApprovalRequest,
    ): ResponseEntity<DeviceAuthorizationApprovalResponse> {
        val bffClient = try {
            bffClientAuthenticator.authenticate(authorization)
        } catch (_: BffAuthenticationException) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        }
        return try {
            val grant = deviceGrantService.approve(
                userCode = request.userCode,
                eventId = request.eventId,
                edgeDeviceId = request.edgeDeviceId,
                staffToken = staffToken,
                bffClient = bffClient,
                reapproval = request.reapproval ?: false,
            )
            ResponseEntity.ok(
                DeviceAuthorizationApprovalResponse(
                    grantId = grant.id,
                    eventId = grant.eventId,
                    edgeDeviceId = grant.edgeDeviceId,
                    approvedAt = grant.approvedAt,
                    expiresAt = grant.absoluteExpiresAt,
                ),
            )
        } catch (_: StaffTokenInvalidException) {
            ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        } catch (_: StaffNotAuthorizedException) {
            ResponseEntity.status(HttpStatus.FORBIDDEN).build()
        } catch (_: DeviceGrantRejectedException) {
            ResponseEntity.status(HttpStatus.BAD_REQUEST).build()
        }
    }

    @PostMapping("/revoke")
    fun revoke(
        @RequestHeader(HttpHeaders.AUTHORIZATION, required = false) authorization: String?,
        @RequestHeader(STAFF_TOKEN_HEADER, required = false) staffToken: String?,
        @RequestBody request: DeviceAuthorizationRevocationRequest,
    ): ResponseEntity<Void> {
        val bffClient = try {
            bffClientAuthenticator.authenticate(authorization)
        } catch (_: BffAuthenticationException) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        }
        return try {
            deviceGrantService.revoke(
                request.eventId,
                request.edgeDeviceId,
                staffToken = staffToken,
                bffClient = bffClient,
                permanent = request.permanent ?: true,
                serviceTenantId = request.tenantId,
            )
            ResponseEntity.noContent().build()
        } catch (_: StaffTokenInvalidException) {
            ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        } catch (_: StaffNotAuthorizedException) {
            ResponseEntity.status(HttpStatus.FORBIDDEN).build()
        } catch (_: DeviceGrantRejectedException) {
            ResponseEntity.status(HttpStatus.BAD_REQUEST).build()
        }
    }

    @PostMapping("/status")
    fun status(
        @RequestHeader(HttpHeaders.AUTHORIZATION, required = false) authorization: String?,
        @RequestHeader(STAFF_TOKEN_HEADER, required = false) staffToken: String?,
        @RequestBody request: DeviceAuthorizationStatusRequest,
    ): ResponseEntity<DeviceAuthorizationStatusResponse> {
        val bffClient = try {
            bffClientAuthenticator.authenticate(authorization)
        } catch (_: BffAuthenticationException) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        }
        return try {
            val states = deviceGrantService.states(
                eventId = request.eventId,
                edgeDeviceIds = request.edgeDeviceIds,
                staffToken = staffToken,
                bffClient = bffClient,
            )
            ResponseEntity.ok(
                DeviceAuthorizationStatusResponse(
                    devices = states.map { (edgeDeviceId, state) ->
                        DeviceAuthorizationStatus(edgeDeviceId = edgeDeviceId, state = state.value)
                    },
                ),
            )
        } catch (_: StaffTokenInvalidException) {
            ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        } catch (_: StaffNotAuthorizedException) {
            ResponseEntity.status(HttpStatus.FORBIDDEN).build()
        } catch (_: DeviceGrantRejectedException) {
            ResponseEntity.status(HttpStatus.BAD_REQUEST).build()
        }
    }
}

data class DeviceAuthorizationApprovalRequest(
    @JsonProperty("user_code")
    val userCode: String = "",
    @JsonProperty("event_id")
    val eventId: String = "",
    @JsonProperty("edge_device_id")
    val edgeDeviceId: String = "",
    /**
     * Explicit staff intent to restore a temporarily revoked edge device.
     * Old callers omit this field and therefore cannot reapprove by accident.
     */
    @JsonProperty("reapproval")
    val reapproval: Boolean? = null,
)

data class DeviceAuthorizationApprovalResponse(
    @JsonProperty("grant_id")
    val grantId: String,
    @JsonProperty("event_id")
    val eventId: String,
    @JsonProperty("edge_device_id")
    val edgeDeviceId: String,
    @JsonProperty("approved_at")
    val approvedAt: java.time.Instant,
    @JsonProperty("expires_at")
    val expiresAt: java.time.Instant,
)

data class DeviceAuthorizationRevocationRequest(
    @JsonProperty("tenant_id")
    val tenantId: String? = null,
    @JsonProperty("event_id")
    val eventId: String = "",
    @JsonProperty("edge_device_id")
    val edgeDeviceId: String = "",
    /**
     * `true` for unregister, event end or archive. `false` for a management stop that an
     * explicit reapproval may reverse. Old callers omit this field and get the permanent
     * behaviour.
     */
    @JsonProperty("permanent")
    val permanent: Boolean? = null,
)

data class DeviceAuthorizationStatusRequest(
    @JsonProperty("event_id")
    val eventId: String = "",
    @JsonProperty("edge_device_ids")
    val edgeDeviceIds: List<String> = emptyList(),
)

data class DeviceAuthorizationStatusResponse(
    @JsonProperty("devices")
    val devices: List<DeviceAuthorizationStatus>,
)

data class DeviceAuthorizationStatus(
    @JsonProperty("edge_device_id")
    val edgeDeviceId: String,
    @JsonProperty("state")
    val state: String,
)
