-- Refresh predecessor peers even when the successor revocations predate this upgrade.
WITH predecessors(id) AS (
    SELECT parent.id FROM cas child JOIN cas parent ON child.predecessor_id = parent.id
    WHERE child.status = 'active' AND child.owner_operator_id = parent.owner_operator_id
)
UPDATE networks SET config_version = config_version + 1
WHERE ca_id IN (SELECT id FROM predecessors)
   OR ((ca_id IS NULL OR ca_id = '') AND EXISTS (
       SELECT 1 FROM hosts WHERE network_id = networks.id AND ca_id IN (SELECT id FROM predecessors)
   ));