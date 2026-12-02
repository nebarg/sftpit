#!/bin/sh
# Runs the example in examples/compose with a stand-in application that
# reaches sftpit over the compose network, then checks that the host reaches
# the API on loopback only. Along the way, an sftpit passes sessions through
# to an atmoz/sftp server standing in for a staging server. It needs the
# sftpit:local image, from make image.
set -eu
cd "$(dirname "$0")/../.."

# Your user, so that sftpit can write the host keys into the example's
# directory. Free ports keep the check off a local sftpit's.
export SFTPIT_UID="$(id -u)" SFTPIT_GID="$(id -g)" SFTPIT_PORT=0 SFTPIT_CONTROL_PORT=0
compose="docker compose --project-name sftpit-container-check --file examples/compose/docker-compose.yml --file test/container/docker-compose.yml"
SFTPIT_KEYS_DIR="$(mktemp -d)" SFTPIT_UPLOAD_DIR="$(mktemp -d)"
export SFTPIT_KEYS_DIR SFTPIT_UPLOAD_DIR
trap '$compose down --volumes --remove-orphans; rm -rf "$SFTPIT_KEYS_DIR" "$SFTPIT_UPLOAD_DIR"' EXIT

# A throwaway key pair, readable by the containers' users, whose IDs are not
# yours.
ssh-keygen -q -t ed25519 -N '' -C sftpit-container-check -f "$SFTPIT_KEYS_DIR/id"
chmod 755 "$SFTPIT_KEYS_DIR"
chmod 644 "$SFTPIT_KEYS_DIR/id" "$SFTPIT_KEYS_DIR/id.pub"

# sftpit trusts the staging server's host key by its fingerprint, as it would
# a real one's after confirming it with whoever runs it.
$compose up --detach --wait staging
STAGING_HOST_KEY="$($compose exec -T staging ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d ' ' -f 2)"
export STAGING_HOST_KEY

$compose run --rm client

if [ "$(cat "$SFTPIT_UPLOAD_DIR/report.csv")" = report ]; then
	echo "ok: the upload is in the folder mounted from the host"
else
	echo "FAIL: the upload is not in the folder mounted from the host" >&2
	exit 1
fi

for port in 22 8122; do
	published="$($compose port sftpit "$port")"
	case "$published" in
	127.0.0.1:*) echo "ok: port $port is published on $published" ;;
	*) echo "FAIL: port $port is published on $published, want host loopback" >&2; exit 1 ;;
	esac
done
status="$(curl --fail --silent --show-error "http://$($compose port sftpit 8122)/api/status")"
echo "ok: the host reaches the API: $status"
