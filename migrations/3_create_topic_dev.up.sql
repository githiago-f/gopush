
CREATE TABLE topic_devices (
    id TEXT PRIMARY KEY,
    topic_id VARCHAR(255) NOT NULL,
    public_key TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at DATETIME,

    FOREIGN KEY (topic_id)
        REFERENCES topics(id)
        ON DELETE CASCADE,
    UNIQUE (topic_id, public_key)
);

CREATE INDEX idx_topic_devices_topic_id
    ON topic_devices(topic_id);

-- Existing topics predate devices. Register each owner as its first device.
INSERT INTO topic_devices (id, topic_id, public_key)
SELECT lower(hex(randomblob(16))), id, owner_public_key
FROM topics
WHERE owner_public_key IS NOT NULL;


CREATE TABLE topic_device_access_codes (
    id TEXT PRIMARY KEY,
    topic_id VARCHAR(255) NOT NULL,
    created_by_device_id TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at DATETIME NOT NULL,
    consumed_at DATETIME,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (topic_id)
        REFERENCES topics(id)
        ON DELETE CASCADE,

    FOREIGN KEY (created_by_device_id)
        REFERENCES topic_devices(id),

    UNIQUE (code_hash)
);

CREATE INDEX idx_topic_device_access_codes_topic_id
    ON topic_device_access_codes(topic_id);

CREATE INDEX idx_topic_device_access_codes_expires_at
    ON topic_device_access_codes(expires_at);
