package authdns

import (
	"errors"

	"github.com/djylb/authdns/internal/configerr"
)

var (
	// ErrConfig identifies invalid service configuration.
	ErrConfig = configerr.ErrInvalid
	// ErrCompacted means that the reader must resume from a checkpoint.
	ErrCompacted = errors.New("authdns: history compacted")
	// ErrName identifies an invalid DNS presentation-format name.
	ErrName = errors.New("authdns: invalid name")
	// ErrZone identifies an invalid or internally inconsistent zone.
	ErrZone = errors.New("authdns: invalid zone")
	// ErrRevision identifies a stale or inconsistent catalog update.
	ErrRevision = errors.New("authdns: catalog revision conflict")
	// ErrUnavailable means a declared RRset currently cannot be served.
	ErrUnavailable = errors.New("authdns: answer unavailable")
	// ErrPacket identifies an invalid or unsupported DNS query envelope.
	ErrPacket = errors.New("authdns: invalid query")
	// ErrLimited means a response was dropped by the configured resource budget.
	ErrLimited = errors.New("authdns: response limited")
)
