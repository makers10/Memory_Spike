$ErrorActionPreference = "Stop"

Write-Host "Checking gofmt..."
$unformatted = gofmt -l .
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
if ($unformatted) {
    Write-Error "Unformatted files:`n$unformatted"
}

Write-Host "Running go vet..."
go vet ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Running unit and integration tests..."
go test -count=1 ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Verifying cross-platform builds (linux, windows, darwin)..."
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go vet ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
go build ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:GOOS = "windows"
go build ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:GOOS = "darwin"
go build ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue

Write-Host "All verification checks passed."
