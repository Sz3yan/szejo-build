FROM gcc:14 AS probes
COPY suid_probe.c raw_sock.c /src/
RUN mkdir /out \
    && gcc -O2 -static -o /out/suid-probe /src/suid_probe.c \
    && gcc -O2 -static -o /out/raw-sock /src/raw_sock.c

FROM alpine:3.20.3
COPY --from=probes /out/suid-probe /out/raw-sock /usr/local/bin/
RUN chown root:root /usr/local/bin/suid-probe /usr/local/bin/raw-sock \
    && chmod 4755 /usr/local/bin/suid-probe \
    && chmod 0755 /usr/local/bin/raw-sock
