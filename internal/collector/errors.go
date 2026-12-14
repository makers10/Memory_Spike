package collector

import "errors"

// ErrNotImplemented indicates a collector capability planned for a later phase or platform.
var ErrNotImplemented = errors.New("collector capability not implemented")
