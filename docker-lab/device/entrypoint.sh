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

# Generate self-signed TLS cert when TLS HTTP ports are enabled
NEED_TLS="${ENABLE_TLS_HTTP:-false}"
case ",${TCP_PORTS:-}," in
    *,443,*|*,8443,*) NEED_TLS="true" ;;
esac
if [ "$NEED_TLS" = "true" ] && [ ! -f /tmp/lab_cert.pem ]; then
    HOST_NAME="${DEVICE_HOSTNAME:-lab-device}"
    CERT_IP="${DEVICE_IP:-127.0.0.1}"
    echo "[entrypoint] Generating self-signed TLS certificate for ${HOST_NAME}.lan (${CERT_IP})"
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -keyout /tmp/lab_key.pem \
        -out /tmp/lab_cert.pem \
        -subj "/CN=${HOST_NAME}.lan/O=NetAnalyzer Lab" \
        -addext "subjectAltName=IP:${CERT_IP},DNS:${HOST_NAME}.lan" >/dev/null 2>&1
fi

# Real OpenSSH server for ssh-auth-methods probing
if [ "${ENABLE_REAL_SSH:-false}" = "true" ]; then
    SSH_PORT="${SSH_PORT:-22}"
    SSH_AUTH_PUBKEY="${SSH_AUTH_PUBKEY:-yes}"
    SSH_AUTH_PASSWORD="${SSH_AUTH_PASSWORD:-no}"
    SSH_AUTH_KBDINT="${SSH_AUTH_KBDINT:-no}"

    mkdir -p /etc/ssh /run/sshd
    ssh-keygen -A >/dev/null 2>&1

    cat > /etc/ssh/sshd_config <<EOF
Port ${SSH_PORT}
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
PubkeyAuthentication ${SSH_AUTH_PUBKEY}
PasswordAuthentication ${SSH_AUTH_PASSWORD}
KbdInteractiveAuthentication ${SSH_AUTH_KBDINT}
PermitRootLogin no
PermitEmptyPasswords no
UsePAM no
MaxAuthTries 3
LogLevel INFO
Subsystem sftp internal-sftp
EOF

    if [ -n "${SSH_BANNER_TEXT:-}" ]; then
        printf '%s\n' "$SSH_BANNER_TEXT" > /etc/ssh/lab_banner
        echo "Banner /etc/ssh/lab_banner" >> /etc/ssh/sshd_config
    fi

    echo "[entrypoint] Starting sshd on 0.0.0.0:${SSH_PORT} (pubkey=${SSH_AUTH_PUBKEY}, password=${SSH_AUTH_PASSWORD}, kbdint=${SSH_AUTH_KBDINT})"
    /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config &
fi

# Announce macvlan MAC to the LAN switch/router immediately on startup
GW_IP=$(ip route 2>/dev/null | awk '/^default/ {print $3; exit}')
if [ -n "${GW_IP:-}" ]; then
    ping -c 1 -W 1 "$GW_IP" >/dev/null 2>&1 &
fi

exec python3 -u /app/device_sim.py
