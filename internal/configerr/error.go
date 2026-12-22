// Package configerr shares a configuration error category across packages.
package configerr

import "errors"

// ErrInvalid marks invalid service configuration.
var ErrInvalid = errors.New("authdns: invalid configuration")
