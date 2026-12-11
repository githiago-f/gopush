package topic

import (
	"context"
	"errors"
)

// MaxPushSubscriptionsPerDevice bounds how many browsers one topic device can register.
const MaxPushSubscriptionsPerDevice = 10

var ErrTooManySubscriptions = errors.New("too many push subscriptions for this device")

// PushSubscription is a browser's Web Push endpoint and its RFC 8291 keys.
type PushSubscription struct {
	ID       string `json:"id"`
	TopicID  string `json:"topic_id"`
	DeviceID string `json:"device_id"`
	Endpoint string `json:"endpoint"`
	P256dh   string `json:"p256dh"`
	Auth     string `json:"auth"`
}

type PushSubscriptionKeys struct {
	P256dh string `json:"p256dh"`
	Auth   string `json:"auth"`
}

type PushSubscriptionRequest struct {
	Endpoint string               `json:"endpoint"`
	Keys     PushSubscriptionKeys `json:"keys"`
}

type DeletePushSubscriptionRequest struct {
	Endpoint string `json:"endpoint"`
}

// UpsertPushSubscription stores (or refreshes the keys of) a device's subscription. The
// device must be an active member of the topic.
func (r *Repository) UpsertPushSubscription(ctx context.Context, s *PushSubscription) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM topic_devices WHERE id=? AND topic_id=? AND revoked_at IS NULL`, s.DeviceID, s.TopicID).Scan(&active); err != nil {
		return err
	}
	if active == 0 {
		return ErrDeviceNotFound
	}
	var count, existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(endpoint = ?), 0) FROM push_subscriptions WHERE device_id=?`, s.Endpoint, s.DeviceID).Scan(&count, &existing); err != nil {
		return err
	}
	if existing == 0 && count >= MaxPushSubscriptionsPerDevice {
		return ErrTooManySubscriptions
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO push_subscriptions(id, topic_id, device_id, endpoint, p256dh, auth)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id, endpoint) DO UPDATE SET
			p256dh = excluded.p256dh, auth = excluded.auth, updated_at = CURRENT_TIMESTAMP`,
		s.ID, s.TopicID, s.DeviceID, s.Endpoint, s.P256dh, s.Auth); err != nil {
		return err
	}
	return tx.Commit()
}

// DeletePushSubscription removes one of the device's subscriptions (no error when absent).
func (r *Repository) DeletePushSubscription(ctx context.Context, deviceID, endpoint string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE device_id=? AND endpoint=?`, deviceID, endpoint)
	return err
}

// DeletePushSubscriptionByID drops a subscription the push service reported as gone.
func (r *Repository) DeletePushSubscriptionByID(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE id=?`, id)
	return err
}

// PushSubscriptionsForTopic lists the subscriptions of the topic's active devices, except
// the sender's own (it already knows what it sent).
func (r *Repository) PushSubscriptionsForTopic(ctx context.Context, topicID, exceptDeviceID string) ([]PushSubscription, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.id, s.topic_id, s.device_id, s.endpoint, s.p256dh, s.auth
		FROM push_subscriptions s
		JOIN topic_devices d ON d.id = s.device_id
		WHERE s.topic_id = ? AND d.topic_id = s.topic_id AND d.revoked_at IS NULL AND s.device_id <> ?
		ORDER BY s.created_at`, topicID, exceptDeviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PushSubscription{}
	for rows.Next() {
		var s PushSubscription
		if err := rows.Scan(&s.ID, &s.TopicID, &s.DeviceID, &s.Endpoint, &s.P256dh, &s.Auth); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
