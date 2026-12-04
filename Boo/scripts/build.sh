#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
go test ./...
go vet ./...
mkdir -p bin/linux-amd64 bin/windows-amd64
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o bin/linux-amd64/boo ./cmd/boo
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o bin/windows-amd64/boo.exe ./cmd/boo
