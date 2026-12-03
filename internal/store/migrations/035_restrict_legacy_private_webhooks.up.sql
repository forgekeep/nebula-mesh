-- Older versions did not record who authorized a private subscription.
UPDATE webhook_subscriptions
SET allow_private = 0
WHERE allow_private <> 0 AND NOT EXISTS (
    SELECT 1 FROM operators
    WHERE id = webhook_subscriptions.owner_operator_id AND role = 'admin'
);
