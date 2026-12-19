# The build context contains one release archive and its expected SHA-256.
FROM --platform=$BUILDPLATFORM alpine:3.25 AS unpack
ARG TARGETARCH
ARG ROLE
COPY package.tar.gz SHA256SUMS /tmp/
WORKDIR /tmp
RUN set -eu; \
    sha256sum -c SHA256SUMS; \
    case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac; \
    dir="pathchord-$ROLE-$arch-unknown-linux-musl"; \
    tar -xzf package.tar.gz "$dir/pathchord-${ROLE}d" "$dir/pathchordctl" "$dir/LICENSE"; \
    mkdir /payload; \
    cp "$dir/pathchord-${ROLE}d" "$dir/pathchordctl" /payload/; \
    chmod 755 /payload/*; \
    cp "$dir/LICENSE" /LICENSE

FROM alpine:3.25 AS base
ARG ROLE
RUN addgroup -S -g 10001 pathchord && \
    adduser -S -D -H -s /sbin/nologin -u 10001 -G pathchord pathchord && \
    mkdir -p "/etc/pathchord/$ROLE" "/var/lib/pathchord/$ROLE" /run/pathchord && \
    chown pathchord:pathchord "/var/lib/pathchord/$ROLE" /run/pathchord && \
    chmod 700 "/var/lib/pathchord/$ROLE" /run/pathchord
COPY --from=unpack /payload/ /usr/local/bin/
COPY --from=unpack /LICENSE /usr/share/licenses/pathchord/LICENSE
USER 10001:10001

FROM base AS egress
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s CMD ["pathchordctl", "--role", "egress", "is-ready"]
ENTRYPOINT ["pathchord-egressd"]

FROM base AS ingress
USER root
RUN apk add --no-cache iproute2 iproute2-tc nftables bpftool
USER 10001:10001
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s CMD ["pathchordctl", "--role", "ingress", "is-ready"]
ENTRYPOINT ["pathchord-ingressd"]
