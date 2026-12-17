FROM ubuntu:24.04 AS base
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates e2fsprogs python3 systemd-sysv udev systemd-resolved && \
    rm -rf /var/lib/apt/lists/* && mkdir -p /work
FROM base AS guest
RUN truncate -s 0 /etc/machine-id && rm -f /var/lib/dbus/machine-id && \
    echo 'L+! /etc/resolv.conf - - - - ../run/systemd/resolve/stub-resolv.conf' >/etc/tmpfiles.d/systemd-resolve.conf
COPY units/ /etc/systemd/system/
COPY blip-init blip-boot /usr/local/bin/
COPY 10-guest.network /etc/systemd/network/
# Don't copy boot journals into saved images or run package maintenance in
# every clone. Install updates once in the sandbox that publishes the image.
RUN mkdir -p /etc/systemd/journald.conf.d && \
    printf '[Journal]\nStorage=volatile\n' >/etc/systemd/journald.conf.d/blip.conf && \
    systemctl disable apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer motd-news.timer
RUN ln -sf /usr/local/bin/blip-boot /sbin/init && \
    cd /etc/systemd/system && cp acp@.service acp-work@.service && \
    systemctl enable blip-init.service systemd-networkd.service systemd-resolved.service && \
    systemctl disable systemd-networkd-wait-online.service && \
    systemctl mask getty.target e2scrub_reap.service systemd-update-utmp.service systemd-update-utmp-runlevel.service
# Populate the caches once rather than competing with setup on first boot.
RUN ldconfig && journalctl --update-catalog && /usr/lib/systemd/systemd-update-done

FROM guest AS agent
# Read the large standalone executable in fewer virtio requests on first use.
COPY 90-root.rules /etc/udev/rules.d/
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git ripgrep && \
    rm -rf /var/lib/apt/lists/* && \
    printf '#!/bin/sh\nexec /usr/local/bin/opencode acp\n' >/usr/local/bin/acp-agent && \
    chmod +x /usr/local/bin/acp-agent && systemctl enable acp.socket acp-work.socket
COPY opencode /usr/local/bin/opencode
RUN opencode --version && /usr/lib/systemd/systemd-update-done
COPY opencode.json /root/.config/opencode/
