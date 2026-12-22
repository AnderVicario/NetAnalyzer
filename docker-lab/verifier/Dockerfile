FROM alpine:3.22.8

RUN apk add --no-cache nmap nmap-scripts python3 iputils

COPY verify_lab.py /app/verify_lab.py
RUN chmod +x /app/verify_lab.py

ENTRYPOINT ["python3", "-u", "/app/verify_lab.py"]
