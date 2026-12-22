FROM scratch

ARG TARGETOS
ARG TARGETARCH

LABEL org.opencontainers.image.source=https://github.com/rknightion/openbao-plugin-secrets-grafana
LABEL org.opencontainers.image.licenses=Apache-2.0
LABEL org.opencontainers.image.description="OpenBao secrets engine for short-lived Grafana service account and Cloud access policy tokens"

COPY dist/openbao-plugin-secrets-grafana_${TARGETOS}_${TARGETARCH} /openbao-plugin-secrets-grafana
COPY LICENSE NOTICE /

ENTRYPOINT ["/openbao-plugin-secrets-grafana"]
