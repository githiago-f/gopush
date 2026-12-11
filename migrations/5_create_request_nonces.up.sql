CREATE TABLE request_nonces (
    nonce TEXT PRIMARY KEY,
    expires_at DATETIME NOT NULL
);
CREATE INDEX idx_request_nonces_expires_at ON request_nonces(expires_at);
