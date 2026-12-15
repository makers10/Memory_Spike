$ErrorActionPreference = "Stop"

Write-Host "Checking gofmt..."
$unformatted = gofmt -l .
if ($unformatted) {
    Write-Error "Unformatted files:`n$unformatted"
}

Write-Host "Running go vet..."
go vet ./...

Write-Host "Running unit and integration tests..."
go test -count=1 ./...

Write-Host "Verifying cross-platform builds (linux, windows, darwin)..."
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go vet ./...
go build ./...
$env:GOOS = "windows"
go build ./...
$env:GOOS = "darwin"
go build ./...
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue

Write-Host "All verification checks passed."
