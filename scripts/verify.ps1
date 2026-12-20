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
$origGOOS = $env:GOOS
$origGOARCH = $env:GOARCH
try {
    $env:GOOS = "linux"; $env:GOARCH = "amd64"
    go vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go build ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $env:GOOS = "windows"
    go vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go build ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $env:GOOS = "darwin"
    go vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go build ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    if ($null -eq $origGOOS) {
        Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    } else {
        $env:GOOS = $origGOOS
    }
    if ($null -eq $origGOARCH) {
        Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    } else {
        $env:GOARCH = $origGOARCH
    }
}

Write-Host "All verification checks passed."
