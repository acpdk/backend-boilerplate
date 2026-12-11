FROM postgres:19-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e
ARG WALG_VERSION=v3.0.10
ADD --checksum=sha256:03ead332e08282be8e57dc10762fd2c418ba6a38262f6e3d096252ef45339fd5 \
    https://github.com/wal-g/wal-g/releases/download/${WALG_VERSION}/wal-g-pg-24.04-amd64.tar.gz /tmp/wal-g.tar.gz
RUN tar -xzf /tmp/wal-g.tar.gz -C /tmp \
    && install -m 0755 /tmp/wal-g-pg-24.04-amd64 /usr/local/bin/wal-g \
    && rm -f /tmp/wal-g.tar.gz /tmp/wal-g-pg-24.04-amd64
COPY walg-env.sh backup.sh restore-check.sh /usr/local/bin/
RUN install -d -o postgres -g postgres -m 0700 /wal
