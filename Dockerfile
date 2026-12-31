FROM docker.io/library/golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /op-gate .

# Pinned by digest so that a person reviews each op upgrade. op-gate's list of
# allowed commands depends on op's subcommand names, which an upgrade can change.
FROM docker.io/1password/op:2.44.0@sha256:c10e5bcacebcfe076103a1346db6844b40951ddefb6c9c74b0f54ef7c0892a53
COPY --from=build /op-gate /usr/local/bin/op-gate
EXPOSE 18340 8080
ENTRYPOINT ["/usr/local/bin/op-gate"]
