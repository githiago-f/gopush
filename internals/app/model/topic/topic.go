package topic

import "time"

type TopicDevice struct {
	ID        string     `json:"id"`
	TopicID   string     `json:"topic_id"`
	PublicKey string     `json:"public_key"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at"`
}

type Topic struct {
	ID             string    `json:"id"`
	DeviceID       string    `json:"device_id"`
	OwnerPublicKey string    `json:"owner_public_key"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type TopicRequest struct {
	ID             string `json:"id" validate:"required"`
	OwnerPublicKey string `json:"owner_public_key" validate:"required"`
}

type TopicResponse struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"device_id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type DeviceInvite struct {
	ID                string
	TopicID           string
	CreatedByDeviceID string
	CodeHash          string
	ExpiresAt         time.Time
	ConsumedAt        *time.Time
	CreatedAt         time.Time
}

type CreateInviteResponse struct {
	AccessCode string    `json:"access_code"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type RegisterDeviceRequest struct {
	AccessCode string `json:"access_code" validate:"required"`
	PublicKey  string `json:"public_key" validate:"required"`
}

type Notification struct {
	ID             string    `json:"id"`
	TopicID        string    `json:"topic_id"`
	SenderDeviceID string    `json:"sender_device_id"`
	Ciphertext     string    `json:"ciphertext"`
	CreatedAt      time.Time `json:"created_at"`
	Sequence       int64     `json:"-"`
}
type PublishNotificationRequest struct {
	Ciphertext string `json:"ciphertext" validate:"required"`
}
