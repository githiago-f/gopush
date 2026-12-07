package errors

type InternalErrors int

const (
	IdempotencyKeyRequired InternalErrors = iota
)
