package topic

import "errors"

var (
	ErrNotFound       = errors.New("topic not found")
	ErrDeviceNotFound = errors.New("topic device not found")
	ErrInvalidInvite  = errors.New("invalid or expired invite")
)
