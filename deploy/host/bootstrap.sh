#!/bin/sh
set -eu

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"

apt-get update
apt-get -y full-upgrade
apt-get -y install docker.io docker-compose nftables unattended-upgrades openssl

install -m 0644 "$here/sysctl.conf" /etc/sysctl.d/90-backend.conf
sysctl --system >/dev/null

install -m 0644 "$here/sshd.conf" /etc/ssh/sshd_config.d/90-backend.conf
systemctl reload ssh

install -m 0644 "$here/nftables.conf" /etc/nftables.conf
systemctl enable --now nftables
nft -f /etc/nftables.conf

dpkg-reconfigure -f noninteractive unattended-upgrades
systemctl enable --now docker

echo "host ready"
