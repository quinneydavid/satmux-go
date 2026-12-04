# satmuxctl: the home-side controller for satmux. DNS for the relay names, the key authority (device
# keys, signed keyring pushes to the home relay, region certificates), cloud relays per region and an
# internal page behind your login proxy. Runs unprivileged on a read-only root filesystem; its data
# (keys) lives on the volume at /data. /app/release is the relay release it puts into cloud VMs.
FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl qrencode \
 && rm -rf /var/lib/apt/lists/*
COPY satmuxctl.py satmuxctl.html VERSION /app/
COPY scripts/relay-userdata.py /app/relay_userdata.py
COPY satmux.py VERSION /app/release/
COPY deploy/ground-relay.sh deploy/satmux.service deploy/relay-vm.sh /app/release/deploy/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 SATMUX_RELEASE_DIR=/app/release
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["python3", "/app/satmuxctl.py"]
CMD ["ddns"]
