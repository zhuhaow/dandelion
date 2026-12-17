# Build with the Linux release archives in the build context.
FROM gcr.io/distroless/static-debian13:nonroot

ARG TARGETARCH
ADD --chown=0:0 dandelion-gateway-linux-${TARGETARCH}-musl.tar.gz /opt/dandelion/

WORKDIR /etc/dandelion
EXPOSE 8443/tcp 8443/udp
ENTRYPOINT ["/opt/dandelion/dandelion-gateway"]
