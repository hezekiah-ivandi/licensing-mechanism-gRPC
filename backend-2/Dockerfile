# # --- Stage 1: Builder ---
#     FROM golang:1.23 as builder

#     WORKDIR /app
    
#     COPY go.mod go.sum ./
#     RUN go mod download
    
#     COPY . .
    
#     # Force static build for Linux (Alpine-compatible)
#     RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o client .
    
#     # --- Stage 2: Final image ---
#     FROM alpine:latest
    
#     WORKDIR /app
    
#     COPY --from=builder /app/client .
    
#     CMD ["./client"]
    
# --- Step 1: builder ---
    FROM golang:1.23 as builder

    WORKDIR /app
    
    # Install garble
    RUN go install mvdan.cc/garble@latest
    
    # Copy and download deps
    COPY go.mod go.sum ./
    RUN go mod download
    
    # Copy source code
    COPY . .
    
    # Build with Garble (static Linux binary)
    RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        $GOPATH/bin/garble -literals build -o client .
    
    # --- Steo 2: Final image ---
    FROM alpine:latest
    
    WORKDIR /app
    
    # Copy only the final binary (no source, no Go compiler)
    COPY --from=builder /app/client .
    
    CMD ["./client"]
    