# Build with the Linux release archives in the build context.
FROM gcr.io/distroless/static-debian13:nonroot

ARG TARGETARCH
ADD --chown=0:0 dandelion-linux-${TARGETARCH}-musl.tar.gz /opt/dandelion/

WORKDIR /etc/dandelion
EXPOSE 8080/tcp 1080/tcp
ENTRYPOINT ["/opt/dandelion/dandelion"]
