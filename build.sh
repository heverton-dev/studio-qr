#!/usr/bin/env bash
set -euo pipefail
echo "Compilando QR Studio Pro (binario unico sem dependencias)..."
CGO_ENABLED=0 go build -ldflags="-s -w" -o qr-studio .
echo "Pronto! Execute ./qr-studio"
