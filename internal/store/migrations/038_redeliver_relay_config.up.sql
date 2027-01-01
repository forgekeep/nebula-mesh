-- Force one config delivery to existing managed standalone relays after the
-- renderer started emitting lighthouse.advertise_addrs (#458). Advance the
-- network generation so a delayed acknowledgement of the previous generation
-- cannot mark the relay as current. Other agents in the same network may
-- re-fetch unchanged YAML; unrelated networks and pending agent
-- acknowledgements stay untouched.
UPDATE networks SET config_version = config_version + 1
WHERE EXISTS (
    SELECT 1 FROM hosts
    WHERE hosts.network_id = networks.id
      AND hosts.is_relay = 1
      AND hosts.is_lighthouse = 0
      AND hosts.kind IN ('agent', '')
      AND hosts.public_ip IS NOT NULL
      AND TRIM(hosts.public_ip) <> ''
      AND hosts.listen_port > 0
);
