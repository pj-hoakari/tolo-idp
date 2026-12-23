ALTER TABLE idp_audit_log ADD COLUMN event_type varchar(50) DEFAULT 'unknown' NOT NULL;
UPDATE idp_audit_log
SET event_type = CASE
    WHEN requested_token_use = 'event_access' AND edge_device_id IS NULL THEN 'token_exchange'
    WHEN requested_token_use = 'event_access' THEN 'device_authorization_approved'
    WHEN requested_token_use = 'revocation' AND edge_device_id IS NULL THEN 'token_revocation'
    WHEN requested_token_use = 'revocation' THEN 'device_authorization_revoked'
    WHEN requested_token_use = 'registration' THEN 'registration_token_issued'
    ELSE 'unknown'
END;
