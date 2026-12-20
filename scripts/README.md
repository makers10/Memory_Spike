# Scripts

Cross-platform verification scripts matching `.github/workflows/ci.yml`:

- **`scripts/verify.sh`** (Linux / macOS): runs `gofmt -l .`, `go vet ./...`, `go test -race -count=1 -v ./...`, and cross-platform `go vet` / `go build` for `linux/amd64`, `windows/amd64`, and `darwin/amd64`.
- **`scripts/verify.ps1`** (Windows PowerShell): runs `gofmt -l .`, `go vet ./...`, `go test -count=1 ./...`, and cross-platform `go vet` / `go build` for `linux/amd64`, `windows/amd64`, and `darwin/amd64`, restoring `GOOS`/`GOARCH` in a `finally` block.
