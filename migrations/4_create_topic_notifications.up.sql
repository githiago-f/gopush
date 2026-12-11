CREATE TABLE topic_notifications (
    id TEXT PRIMARY KEY,
    topic_id VARCHAR(255) NOT NULL,
    sender_device_id TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (topic_id) REFERENCES topics(id) ON DELETE CASCADE,
    FOREIGN KEY (sender_device_id) REFERENCES topic_devices(id),
    UNIQUE (topic_id, sequence)
);

CREATE INDEX idx_topic_notifications_topic_sequence
    ON topic_notifications(topic_id, sequence);
