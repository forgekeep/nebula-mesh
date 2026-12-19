-- The origin of outstanding tokens is unknown. Protect them until expiry.
ALTER TABLE enrollment_tokens ADD COLUMN automatic_rekey BOOLEAN NOT NULL DEFAULT 0;
