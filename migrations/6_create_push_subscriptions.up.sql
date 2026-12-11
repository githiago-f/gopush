-- Web Push subscriptions (RFC 8030/8291): a topic device asks the server to wake its
-- browser when the topic gets a notification. The server forwards the notification's
-- ciphertext; only the browser holds the topic key.
CREATE TABLE push_subscriptions (
    id TEXT PRIMARY KEY,
    topic_id VARCHAR(255) NOT NULL,
    device_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (topic_id) REFERENCES topics(id) ON DELETE CASCADE,
    FOREIGN KEY (device_id) REFERENCES topic_devices(id) ON DELETE CASCADE,
    UNIQUE (device_id, endpoint)
);

CREATE INDEX idx_push_subscriptions_topic_id ON push_subscriptions(topic_id);
