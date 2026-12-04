# satmux ground relay. Stream + fetch mode run unprivileged; packet mode (--tun, for the iOS/macOS
# apps) needs: --cap-add NET_ADMIN --device /dev/net/tun and host networking (see deploy/README.md).
FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl iproute2 iptables procps \
 && rm -rf /var/lib/apt/lists/*
COPY satmux.py VERSION /app/
ENV SATMUX_STATE_DIR=/data \
    SATMUX_KEYRING=/data/keyring.txt \
    PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8444 8445
ENTRYPOINT ["python3", "/app/satmux.py"]
CMD ["server", "--health-host", "0.0.0.0", "--health-port", "8445"]
