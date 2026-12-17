FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemd-sysv udev && rm -rf /var/lib/apt/lists/*
COPY mortise.service /etc/systemd/system/
COPY ca.crt /etc/mortise/
RUN truncate -s 0 /etc/machine-id && rm -f /var/lib/dbus/machine-id && \
    printf 'server_name = "tenon-api.tenon.svc"\nca = "/etc/mortise/ca.crt"\n' >/etc/mortise/tenon.toml && \
    systemctl enable mortise.service && systemctl mask getty.target systemd-networkd.service
COPY mortise /usr/local/bin/mortise
