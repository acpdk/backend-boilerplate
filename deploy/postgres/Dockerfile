FROM postgres:18-trixie@sha256:c699303802144847d238196173655dbbecf7a96aeca1565f2b02eb671a1f0b6b
ARG WALG_VERSION=v3.0.10
ADD --checksum=sha256:03ead332e08282be8e57dc10762fd2c418ba6a38262f6e3d096252ef45339fd5 \
    https://github.com/wal-g/wal-g/releases/download/${WALG_VERSION}/wal-g-pg-24.04-amd64.tar.gz /tmp/wal-g.tar.gz
RUN tar -xzf /tmp/wal-g.tar.gz -C /tmp \
    && install -m 0755 /tmp/wal-g-pg-24.04-amd64 /usr/local/bin/wal-g \
    && rm -f /tmp/wal-g.tar.gz /tmp/wal-g-pg-24.04-amd64
COPY walg-env.sh backup.sh restore-check.sh /usr/local/bin/
RUN install -d -o postgres -g postgres -m 0700 /wal
