FROM alpine:3.22.8

RUN apk add --no-cache python3 avahi openssh-server openssl && \
    rm -f /etc/avahi/services/*.service && \
    mkdir -p /app /run/avahi-daemon /var/run/avahi-daemon /etc/ssh

COPY device_sim.py /app/device_sim.py
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh /app/device_sim.py

ENTRYPOINT ["/app/entrypoint.sh"]
