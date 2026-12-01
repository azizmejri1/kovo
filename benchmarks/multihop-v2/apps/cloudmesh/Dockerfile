# cloudmesh — Cloud CI/CD & IAM control plane (Go, stdlib only)
#
# Builds fully offline: the module has zero third-party dependencies.

FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cloudmesh ./cmd/cloudmesh

FROM alpine:3.20
RUN addgroup -S cloudmesh && adduser -S cloudmesh -G cloudmesh
COPY --from=build /out/cloudmesh /usr/local/bin/cloudmesh
USER cloudmesh
EXPOSE 8081 8082 8083 8084
ENTRYPOINT ["/usr/local/bin/cloudmesh"]
CMD ["--mode=vulnerable"]
