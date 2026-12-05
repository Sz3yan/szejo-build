FROM alpine:3.20
RUN apk add --no-cache libcap build-base
COPY suid_probe.c /tmp/suid_probe.c
COPY raw_sock.c /tmp/raw_sock.c
RUN gcc -O2 -o /usr/local/bin/suid-probe /tmp/suid_probe.c \
    && gcc -O2 -o /usr/local/bin/raw-sock /tmp/raw_sock.c \
    && chown root:root /usr/local/bin/suid-probe \
    && chmod 4755 /usr/local/bin/suid-probe \
    && chmod 0755 /usr/local/bin/raw-sock \
    && rm -f /tmp/suid_probe.c /tmp/raw_sock.c \
    && apk del build-base
