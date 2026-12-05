FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS gateway

ARG MYSTVPN_VERSION=0.3.1
ARG MYSTVPN_SHA256=ab227bac4ab655f9cdfe9f84d05e113506ac281e1f8bce30f4732766075134e6
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 XDG_CONFIG_HOME=/state MYSTVPN_DEBUG=false
COPY packages.lock /usr/share/vpn-dependencies.lock
RUN apt-get update && xargs -r apt-get install -y --no-install-recommends < /usr/share/vpn-dependencies.lock \
    && curl -fL --retry 3 "https://github.com/mysteriumnetwork/mysteriumvpncli/releases/download/${MYSTVPN_VERSION}/mystvpn_${MYSTVPN_VERSION}_amd64.deb" -o /tmp/mystvpn.deb \
    && echo "${MYSTVPN_SHA256}  /tmp/mystvpn.deb" | sha256sum -c - \
    && apt-get install -y --no-install-recommends /tmp/mystvpn.deb \
    && dpkg-query -W > /usr/share/vpn-packages.lock \
    && rm -rf /var/lib/apt/lists/* /tmp/mystvpn.deb
COPY gateway/ /opt/vpn/
RUN chmod 755 /opt/vpn/wg-quick /opt/vpn/vpnctl.py \
    && ln -s /opt/vpn/wg-quick /usr/local/bin/wg-quick \
    && ln -s /opt/vpn/vpnctl.py /usr/local/bin/vpnctl \
    && mkdir -p /state /run/vpn \
    && chmod 700 /state /run/vpn
WORKDIR /opt/vpn
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python3", "/opt/vpn/server.py"]
HEALTHCHECK --interval=15s --timeout=5s --retries=2 CMD ["vpnctl", "status", "--health"]

FROM gateway AS test
COPY tests/ /opt/vpn/tests/
