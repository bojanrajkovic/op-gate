FROM docker.io/library/golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /op-gate .

# Pinned by digest: op-gate's allowlist depends on op's subcommand names, so
# op upgrades arrive as reviewed Renovate PRs, never silently.
FROM docker.io/1password/op:2.43.0@sha256:8e751969bdf5aa4e809486b1c49f5aff7ef342e0e4eabe7abbfc233c22543524
COPY --from=build /op-gate /usr/local/bin/op-gate
EXPOSE 18340 8080
ENTRYPOINT ["/usr/local/bin/op-gate"]
