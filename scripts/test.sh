#!/usr/bin/env bash
set -euo pipefail

go test -race -shuffle=on -count=1 -covermode=atomic -coverprofile=profile.cov ./...
go tool cover -func=profile.cov | tail -n 1
