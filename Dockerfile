# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags no_fs_access -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /portcullis ./cmd/portcullis

# The final image holds one program and the public certificate list: no shell,
# no package manager, nothing else to patch or misuse.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /portcullis /portcullis
ENV PUID=99 PGID=100
VOLUME /data
EXPOSE 8080 8443 8181
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["/portcullis", "healthcheck"]
ENTRYPOINT ["/portcullis"]
