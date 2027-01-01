-- Phase 12: OIDC Core 1.0 `auth_time` tracking on authorization codes
ALTER TABLE authorization_codes ADD COLUMN auth_time TIMESTAMPTZ;
