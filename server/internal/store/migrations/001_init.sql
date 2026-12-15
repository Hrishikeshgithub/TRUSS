-- Networks: one private network per owner. v1 uses a single "default" network.
CREATE TABLE networks (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT        NOT NULL UNIQUE,
    cidr       CIDR        NOT NULL DEFAULT '100.64.0.0/10',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO networks (name) VALUES ('default');

-- Devices: the control server stores PUBLIC keys only. Private keys never leave the device.
CREATE TABLE devices (
    id            BIGSERIAL PRIMARY KEY,
    network_id    BIGINT      NOT NULL REFERENCES networks (id),
    name          TEXT        NOT NULL,
    node_pubkey   TEXT        NOT NULL UNIQUE,
    virtual_ip    INET        NOT NULL,
    os            TEXT        NOT NULL,
    agent_version TEXT        NOT NULL DEFAULT '',
    status        TEXT        NOT NULL DEFAULT 'registered',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ,
    UNIQUE (network_id, virtual_ip),
    UNIQUE (network_id, name)
);

CREATE INDEX devices_network_id_idx ON devices (network_id);
