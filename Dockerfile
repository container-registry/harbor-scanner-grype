# Three stages: one downloads the pinned Grype and Syft releases, one builds the
# adapter, and the last copies the three static binaries into the base image.
#
# Every choice below is deliberate; see the comment above it before changing it.

ARG BASE_IMAGE=gcr.io/distroless/static-debian13:nonroot
ARG BASE_IMAGE_DIGEST=sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

# Runs on the native runner too: it only downloads and unpacks for TARGETARCH.
# The digest is the one of the image index. Both golang lines need the same one.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS scanners

ARG TARGETARCH

COPY versions.env /tmp/versions.env

# Versions and checksums come from versions.env. An archive that does not match
# its checksum stops the build before anything is unpacked from it. The licence
# texts go into the image with the binaries.
RUN set -eu; \
    . /tmp/versions.env; \
    case "${TARGETARCH}" in \
        amd64) grype_sha="${GRYPE_SHA256_LINUX_AMD64}"; syft_sha="${SYFT_SHA256_LINUX_AMD64}" ;; \
        arm64) grype_sha="${GRYPE_SHA256_LINUX_ARM64}"; syft_sha="${SYFT_SHA256_LINUX_ARM64}" ;; \
        *) echo "No Grype and Syft checksums for '${TARGETARCH}'" >&2; exit 1 ;; \
    esac; \
    mkdir -p /rootfs/usr/local/bin /rootfs/home/scanner/.cache; \
    fetch() { \
        archive="/tmp/$1.tar.gz"; \
        wget -q -O "${archive}" "https://github.com/anchore/$1/releases/download/v$2/$1_$2_linux_${TARGETARCH}.tar.gz"; \
        echo "$3  ${archive}" | sha256sum -c -; \
        tar -xzf "${archive}" -C /rootfs/usr/local/bin "$1"; \
        licenses="/rootfs/usr/share/licenses/$1"; \
        mkdir -p "${licenses}"; \
        tar -xzf "${archive}" -C "${licenses}" LICENSE; \
        if tar -tzf "${archive}" | grep -qx NOTICE; then tar -xzf "${archive}" -C "${licenses}" NOTICE; fi; \
        chmod 0444 "${licenses}"/*; \
        rm "${archive}"; \
    }; \
    fetch grype "${GRYPE_VERSION}" "${grype_sha}"; \
    fetch syft "${SYFT_VERSION}" "${syft_sha}"; \
    chown -R root:root /rootfs; \
    chmod 0555 /rootfs/usr/local/bin/grype /rootfs/usr/local/bin/syft; \
    mkdir -p -m 0700 /writable/grype /writable/reports

# --platform=$BUILDPLATFORM keeps the compiler on the native runner and lets Go
# cross-compile. Without it a linux/arm64 build runs the whole Go toolchain
# under QEMU, which is minutes slower for no benefit.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

WORKDIR /src

# Copy the manifests first so `go mod download` is cached independently of the
# source. go.sum is copied with a glob because a project with no external
# dependencies has none, and a missing file would fail the COPY.
COPY go.mod go.su[m] ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH

# -trimpath strips local filesystem paths so two builds of the same commit
# produce the same binary. The version is stamped in so the binary can report
# which release it came from.
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/app .

# hadolint ignore=DL3006
FROM ${BASE_IMAGE}@${BASE_IMAGE_DIGEST}

# Repeated because ARGs do not cross stage boundaries.
ARG VERSION=dev

# Consumed by tooling and by GitHub to link the image back to this repository.
LABEL org.opencontainers.image.title="harbor-scanner-grype" \
      org.opencontainers.image.description="Harbor Scanner Adapter for Grype" \
      org.opencontainers.image.source="https://github.com/container-registry/harbor-scanner-grype" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="8gears AG"

COPY --from=scanners /rootfs/ /
# The only two paths the adapter writes to. The parent directories stay owned by
# root, so the image also runs with a read-only root filesystem.
COPY --from=scanners --chown=65532:65532 /writable/ /home/scanner/.cache/
COPY --from=builder /out/app /app
COPY LICENSE NOTICE /usr/share/licenses/harbor-scanner-grype/

# The paths are the defaults of pkg/etc, repeated so that they are visible in
# the image and stay next to the VOLUME line.
ENV SCANNER_GRYPE_CACHE_DIR=/home/scanner/.cache/grype \
    SCANNER_GRYPE_REPORTS_DIR=/home/scanner/.cache/reports

# grype: the vulnerability database, about 4 GB, and as much again during an
# update. The image does not contain one. Keep this volume between restarts.
# reports: one directory per running scan, up to the unpacked size of the image
# being scanned. Nothing in it is needed after a restart.
VOLUME ["/home/scanner/.cache/grype", "/home/scanner/.cache/reports"]

# The distroless nonroot tag already runs as 65532. Stated explicitly so it
# survives a base image change.
USER 65532:65532

ENTRYPOINT ["/app"]
