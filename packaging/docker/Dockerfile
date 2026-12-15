# The pacwiz image: Wolfi with the release's static binary for the image's architecture.
# The release job puts pacwiz-amd64 and pacwiz-arm64 next to this file.
#   docker run --rm -it ghcr.io/rootcoder007/pacwiz up
# Languages are added as needed, as root: apk add python-3.13 nodejs R ...
FROM cgr.dev/chainguard/wolfi-base@sha256:cfff18f50a493b2187d38f35387a4ba2c906ecbc9fc80c3434fdb526837ed063
ARG TARGETARCH
COPY pacwiz-${TARGETARCH} /usr/bin/pacwiz
# wolfi-base points apk at apk.cgr.dev/chainguard, which wants an account for packages: the open
# Wolfi repository (packages.wolfi.dev/os, signed by the wolfi key the image carries) is used
RUN echo https://packages.wolfi.dev/os > /etc/apk/repositories \
 && apk add --no-cache ca-certificates-bundle && pacwiz version
# not root (CWE-250): Wolfi's nonroot user. An image built on this one that adds languages
# switches with USER root for its apk add, then back.
USER 65532:65532
ENTRYPOINT ["/usr/bin/pacwiz"]
