package topic

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"
)

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) Create(ctx context.Context, t *TopicRequest) (*Topic, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO topics (id, owner_public_key)
		VALUES (?, ?)
	`, t.ID, t.OwnerPublicKey)
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO topic_devices (id, topic_id, public_key)
		VALUES (?, ?, ?)
	`, rand.Text(), t.ID, t.OwnerPublicKey)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return r.FindByID(ctx, t.ID)
}

func (r *Repository) FindByID(ctx context.Context, id string) (*Topic, error) {
	var topic Topic

	err := r.db.QueryRowContext(ctx, `
        SELECT t.id, t.created_at, t.updated_at,
               (SELECT d.id FROM topic_devices d WHERE d.topic_id=t.id ORDER BY d.created_at LIMIT 1)
        FROM topics t
        WHERE t.id = ?
    `, id).Scan(
		&topic.ID,
		&topic.CreatedAt,
		&topic.UpdatedAt,
		&topic.DeviceID,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}

	if err != nil {
		return nil, err
	}

	return &topic, nil
}

func (r *Repository) FindAll(ctx context.Context) ([]Topic, error) {
	rows, err := r.db.QueryContext(ctx, `
        SELECT id, created_at, updated_at
        FROM topics
        ORDER BY created_at DESC
    `)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	topics := make([]Topic, 0)

	for rows.Next() {
		var topic Topic

		if err := rows.Scan(
			&topic.ID,
			&topic.CreatedAt,
			&topic.UpdatedAt,
		); err != nil {
			return nil, err
		}

		topics = append(topics, topic)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return topics, nil
}

func (r *Repository) Touch(ctx context.Context, id string) error {
	result, err := r.db.ExecContext(ctx, `
        UPDATE topics
        SET updated_at = ?
        WHERE id = ?
    `, time.Now().UTC(), id)
	if err != nil {
		return err
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if affected == 0 {
		return ErrNotFound
	}

	return nil
}

func (r *Repository) Delete(ctx context.Context, id string) error {
	result, err := r.db.ExecContext(ctx, `
        DELETE FROM topics WHERE id = ?
    `, id)
	if err != nil {
		return err
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if affected == 0 {
		return ErrNotFound
	}

	return nil
}

func (r *Repository) CreateInvite(
	ctx context.Context,
	invite *DeviceInvite,
) error {
	res, err := r.db.ExecContext(ctx, `
        INSERT INTO topic_device_access_codes (
            id,
            topic_id,
            created_by_device_id,
            code_hash,
            expires_at
        )
        SELECT ?, ?, ?, ?, ?
        WHERE EXISTS (
            SELECT 1
            FROM topic_devices
            WHERE id = ?
              AND topic_id = ?
              AND revoked_at IS NULL
        )
    `,
		invite.ID,
		invite.TopicID,
		invite.CreatedByDeviceID,
		invite.CodeHash,
		invite.ExpiresAt,
		invite.CreatedByDeviceID,
		invite.TopicID,
	)

	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrDeviceNotFound
	}
	return nil
}

func (r *Repository) CreateDevice(
	ctx context.Context,
	device *TopicDevice,
) (*TopicDevice, error) {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO topic_devices (id, topic_id, public_key)
		VALUES (?, ?, ?)
	`, device.ID, device.TopicID, device.PublicKey)
	if err != nil {
		return nil, err
	}

	return r.FindDeviceByID(ctx, device.ID)
}

func (r *Repository) FindDeviceByID(
	ctx context.Context,
	id string,
) (*TopicDevice, error) {
	var device TopicDevice
	var revokedAt sql.NullTime

	err := r.db.QueryRowContext(ctx, `
		SELECT id, topic_id, public_key, created_at, revoked_at
		FROM topic_devices
		WHERE id = ?
	`, id).Scan(
		&device.ID,
		&device.TopicID,
		&device.PublicKey,
		&device.CreatedAt,
		&revokedAt,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceNotFound
	}
	if err != nil {
		return nil, err
	}

	if revokedAt.Valid {
		device.RevokedAt = &revokedAt.Time
	}

	return &device, nil
}

func (r *Repository) FindDevicesByTopicID(
	ctx context.Context,
	topicID string,
) ([]TopicDevice, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, topic_id, public_key, created_at, revoked_at
		FROM topic_devices
		WHERE topic_id = ?
		ORDER BY created_at ASC
	`, topicID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	devices := make([]TopicDevice, 0)

	for rows.Next() {
		var device TopicDevice
		var revokedAt sql.NullTime

		if err := rows.Scan(
			&device.ID,
			&device.TopicID,
			&device.PublicKey,
			&device.CreatedAt,
			&revokedAt,
		); err != nil {
			return nil, err
		}

		if revokedAt.Valid {
			device.RevokedAt = &revokedAt.Time
		}

		devices = append(devices, device)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return devices, nil
}

func (r *Repository) RevokeDevice(
	ctx context.Context,
	id string,
) error {
	result, err := r.db.ExecContext(ctx, `
		UPDATE topic_devices
		SET revoked_at = ?
		WHERE id = ?
		  AND revoked_at IS NULL
	`, time.Now().UTC(), id)
	if err != nil {
		return err
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if affected == 0 {
		return ErrDeviceNotFound
	}

	return nil
}

func (r *Repository) ConsumeInvite(
	ctx context.Context,
	topicID string,
	codeHash string,
	device *TopicDevice,
) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `
        UPDATE topic_device_access_codes
        SET consumed_at = ?
        WHERE topic_id = ?
          AND code_hash = ?
          AND consumed_at IS NULL
          AND julianday(expires_at) > julianday(?)
          AND EXISTS (
              SELECT 1
              FROM topic_devices creator
              WHERE creator.id = created_by_device_id
                AND creator.topic_id = topic_device_access_codes.topic_id
                AND creator.revoked_at IS NULL
          )
    `,
		time.Now().UTC(),
		topicID,
		codeHash,
		time.Now().UTC(),
	)
	if err != nil {
		return err
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if affected == 0 {
		return ErrInvalidInvite
	}

	_, err = tx.ExecContext(ctx, `
        INSERT INTO topic_devices (id, topic_id, public_key)
        VALUES (?, ?, ?)
    `, device.ID, device.TopicID, device.PublicKey)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (r *Repository) FindActiveDeviceByPublicKey(ctx context.Context, topicID, publicKey string) (*TopicDevice, error) {
	var d TopicDevice
	err := r.db.QueryRowContext(ctx, `SELECT id, topic_id, public_key, created_at FROM topic_devices WHERE topic_id = ? AND public_key = ? AND revoked_at IS NULL`, topicID, publicKey).Scan(&d.ID, &d.TopicID, &d.PublicKey, &d.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceNotFound
	}
	return &d, err
}

// PublishNotification stores the ciphertext as the topic's next sequence and returns it.
func (r *Repository) PublishNotification(ctx context.Context, id, topicID, senderID, payload string) (int64, error) {
	var sequence int64
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO topic_notifications(id, topic_id, sender_device_id, ciphertext, sequence)
		SELECT ?, ?, ?, ?, COALESCE((SELECT MAX(sequence) + 1 FROM topic_notifications WHERE topic_id = ?), 1)
	WHERE EXISTS (SELECT 1 FROM topic_devices WHERE id=? AND topic_id=? AND revoked_at IS NULL)
	RETURNING sequence`, id, topicID, senderID, payload, topicID, senderID, topicID).Scan(&sequence)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrDeviceNotFound
	}
	return sequence, err
}

func (r *Repository) NotificationsAfter(ctx context.Context, topicID string, after int64, limit int) ([]Notification, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, topic_id, sender_device_id, ciphertext, created_at, sequence FROM topic_notifications WHERE topic_id=? AND sequence>? ORDER BY sequence LIMIT ?`, topicID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Notification{}
	for rows.Next() {
		var m Notification
		if err := rows.Scan(&m.ID, &m.TopicID, &m.SenderDeviceID, &m.Ciphertext, &m.CreatedAt, &m.Sequence); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *Repository) ConsumeNonce(ctx context.Context, nonce string, expiresAt time.Time) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM request_nonces WHERE julianday(expires_at) <= julianday(?)`, time.Now().UTC())
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, `INSERT INTO request_nonces(nonce, expires_at) VALUES(?, ?)`, nonce, expiresAt)
	return err
}
