# Stage 1: Compilação estática em Go (zero CGO)
FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod main.go ./
COPY web ./web
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/qr-studio .

# Stage 2: Imagem final minimalista (~12 MB)
FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/qr-studio /app/qr-studio
RUN mkdir -p /data
ENV PORT=8080
ENV DATA_DIR=/data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["/app/qr-studio", "--headless", "--port", "8080"]
