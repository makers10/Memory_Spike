package storage

import "errors"

// ErrNotFound indicates a queried record (such as a baseline or incident) does not exist.
var ErrNotFound = errors.New("record not found")
