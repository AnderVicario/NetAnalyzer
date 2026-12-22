#!/bin/sh
set -eu

if [ -n "${MDNS_SERVICES:-}" ]; then
    HOST_NAME="${DEVICE_HOSTNAME:-lab-device}"
    cat > /etc/avahi/avahi-daemon.conf <<EOF
[server]
host-name=${HOST_NAME}
domain-name=local
use-ipv4=yes
use-ipv6=no
allow-interfaces=eth0
enable-dbus=no
ratelimit-interval-usec=1000000
ratelimit-burst=1000

[publish]
publish-addresses=yes
publish-hinfo=no
publish-workstation=no
publish-domain=yes
EOF

    rm -f /etc/avahi/services/*.service
    idx=0
    OLD_IFS="$IFS"
    IFS=';'
    for entry in $MDNS_SERVICES; do
        IFS="$OLD_IFS"
        [ -z "$entry" ] && continue
        svc_name=$(printf '%s' "$entry" | cut -d'|' -f1)
        svc_type=$(printf '%s' "$entry" | cut -d'|' -f2)
        svc_port=$(printf '%s' "$entry" | cut -d'|' -f3)
        svc_txt=$(printf '%s' "$entry" | cut -d'|' -f4-)

        txt_block=""
        if [ -n "$svc_txt" ] && [ "$svc_txt" != "$entry" ]; then
            txt_block="    <txt-record>${svc_txt}</txt-record>"
        fi

        cat > "/etc/avahi/services/svc_${idx}.service" <<EOF
<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name replace-wildcards="no">${svc_name}</name>
  <service>
    <type>${svc_type}</type>
    <port>${svc_port}</port>
${txt_block}
  </service>
</service-group>
EOF
        idx=$((idx + 1))
        IFS=';'
    done
    IFS="$OLD_IFS"

    mkdir -p /run/avahi-daemon /var/run/avahi-daemon
    echo "[entrypoint] Starting avahi-daemon for ${HOST_NAME} with ${idx} service(s)"
    avahi-daemon --no-chroot --no-rlimits --no-drop-root -f /etc/avahi/avahi-daemon.conf &
fi

exec python3 -u /app/device_sim.py
