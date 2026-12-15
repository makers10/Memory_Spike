#!/usr/bin/env sh
set -eu

echo "Checking gofmt..."
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "Unformatted files:"
  echo "$unformatted"
  exit 1
fi

echo "Running go vet..."
go vet ./...

echo "Running tests with race detector..."
go test -race -count=1 ./...

echo "Verifying cross-platform builds (linux, windows, darwin)..."
GOOS=linux GOARCH=amd64 go build ./...
GOOS=windows GOARCH=amd64 go build ./...
GOOS=darwin GOARCH=amd64 go build ./...

echo "All verification checks passed."
