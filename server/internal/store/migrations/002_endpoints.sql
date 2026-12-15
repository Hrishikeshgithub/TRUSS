-- How reachable a device is: the addresses other devices can try for a direct connection.
ALTER TABLE devices ADD COLUMN nat_mapping TEXT NOT NULL DEFAULT 'unknown';

CREATE TABLE device_endpoints (
    device_id   BIGINT      NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    addr        TEXT        NOT NULL,           -- "ip:port"
    kind        TEXT        NOT NULL,           -- "local" or "stun"
    reported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, addr)
);
