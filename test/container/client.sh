#!/bin/sh
# Checks, from a stand-in for an application's container, that it reaches
# sftpit as the compose service sftpit: the control API on sftpit:8122, and
# SFTP on sftpit:22. With the fault "Uploads stop partway" on for the
# first upload, the first upload fails part way and the retry succeeds.
# Then checks that the user foo of the service listed logs in with the key
# mounted for it, and not without, and that the user bar of the service
# mounted writes to the folder mounted in their home and keeps what they
# wrote across a reset. The owners are checked in bar's folder in, which is
# in the container's own file system, since a folder mounted from macOS shows
# every file as root's, whatever owner the container gives it. Last, checks
# that the service passthrough passes sessions through to the staging
# server, that faults change what is on it, and that a reset leaves it as
# it is.
set -eu

api=http://sftpit:8122/api
login='--insecure --user test:test'
url=sftp://sftpit:22/incoming/orders.csv

ok() { echo "ok: $1"; }
fail() {
	echo "FAIL: $1" >&2
	exit 1
}
control() {
	curl --fail --silent --show-error --header 'Sftpit-Control: 1' "$@"
}

# Compose starts the services first, but not necessarily listening yet.
await() {
	i=0
	until control "http://$1:8122/api/status" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt 50 ] || fail "the control API does not answer as $1:8122"
		sleep 0.2
	done
	ok "the control API answers as $1:8122"
}
await sftpit

case "$(control --request POST --data '{"preset": "upload_stops_partway", "folder": "/incoming", "first": 1}' "$api/faults")" in
*'"id":"uploads-stop-partway-1"'*) ok 'a fault is turned on' ;;
*) fail 'the fault was not turned on' ;;
esac

head -c 65536 /dev/urandom >/tmp/orders.csv
# shellcheck disable=SC2086 # login is two options.
if curl --silent $login --quote 'mkdir /incoming' --upload-file /tmp/orders.csv "$url"; then
	fail 'the first upload succeeded'
fi
ok 'the first upload fails'
# shellcheck disable=SC2086
curl --silent --show-error $login --upload-file /tmp/orders.csv "$url" || fail 'the retry failed'
ok 'the retry succeeds'
# shellcheck disable=SC2086
curl --silent --show-error $login --output /tmp/stored.csv "$url"
cmp -s /tmp/orders.csv /tmp/stored.csv || fail 'the stored file is not the one uploaded'
ok 'the stored file is the one uploaded'
case "$(control "$api/faults/uploads-stop-partway-1")" in
*'"happened":1'*) ok 'the fault happened once' ;;
*) fail 'the fault did not happen once' ;;
esac

await listed
if curl --silent --insecure --user foo: sftp://listed:22/ >/dev/null; then
	fail 'foo logged in without a key'
fi
ok 'foo cannot log in without a key'
curl --silent --show-error --insecure --user foo: --key /keys/id --pubkey /keys/id.pub sftp://listed:22/ >/dev/null ||
	fail 'foo could not log in with the mounted key'
ok 'foo logs in with the mounted key'

await mounted
bar='--insecure --user bar:pass'
printf report >/tmp/report.csv
# shellcheck disable=SC2086
curl --silent --show-error $bar --upload-file /tmp/report.csv sftp://mounted:22/upload/report.csv ||
	fail 'bar could not upload to the mounted folder'
ok 'bar uploads to the mounted folder'
control --request POST http://mounted:8122/api/reset >/dev/null || fail 'the reset failed'
# shellcheck disable=SC2086
[ "$(curl --silent --show-error $bar sftp://mounted:22/upload/report.csv)" = report ] ||
	fail 'the upload is gone after a reset'
ok 'the upload is kept across a reset'
# shellcheck disable=SC2086
curl --silent --show-error $bar sftp://mounted:22/ | grep -Eq '^d.* 1001 +100 .* in$' ||
	fail "bar's folder in does not belong to uid 1001 and group 100: $(curl --silent $bar sftp://mounted:22/)"
ok "bar's folder in belongs to uid 1001 and group 100"
# shellcheck disable=SC2086
curl --silent --show-error $bar --upload-file /tmp/report.csv sftp://mounted:22/in/report.csv ||
	fail 'bar could not upload to the folder in'
# shellcheck disable=SC2086
curl --silent --show-error $bar sftp://mounted:22/in/ | grep -Eq '^-.* 1001 +100 .* report\.csv$' ||
	fail "the upload does not belong to uid 1001 and group 100: $(curl --silent $bar sftp://mounted:22/in/)"
ok 'the upload belongs to uid 1001 and group 100'

await passthrough
passthrough=http://passthrough:8122/api
case "$(control "$passthrough/server")" in
*'"upstream":{"address":"staging:22","user":"deploy"'*) ok 'the API names the staging server' ;;
*) fail "the API does not name the staging server: $(control "$passthrough/server")" ;;
esac
code="$(curl --silent --output /dev/null --write-out '%{http_code}' "$passthrough/files")"
[ "$code" = 409 ] || fail "the files API answered $code, want 409"
ok 'the files API answers 409'

through='--insecure --user test:test'
staging='--insecure --user deploy:staging'
control --request POST --data '{"preset": "upload_stops_partway", "folder": "/upload", "first": 1}' "$passthrough/faults" >/dev/null ||
	fail 'the fault was not turned on'
# shellcheck disable=SC2086
if curl --silent $through --upload-file /tmp/orders.csv sftp://passthrough:22/upload/orders.csv; then
	fail 'the first upload through sftpit succeeded'
fi
# shellcheck disable=SC2086
size="$(curl --silent --show-error $staging sftp://staging:22/upload/orders.csv | wc -c)"
[ "$size" -gt 0 ] && [ "$size" -lt 65536 ] || fail "staging holds $size bytes after the upload stopped partway"
ok "the upload that stopped partway left $size bytes on staging"
# shellcheck disable=SC2086
curl --silent --show-error $through --upload-file /tmp/orders.csv sftp://passthrough:22/upload/orders.csv ||
	fail 'the retry through sftpit failed'
# shellcheck disable=SC2086
curl --silent --show-error $staging --output /tmp/staged.csv sftp://staging:22/upload/orders.csv
cmp -s /tmp/orders.csv /tmp/staged.csv || fail 'staging does not hold the file uploaded through sftpit'
ok 'staging holds the file uploaded through sftpit'

control --request POST --data '{"preset": "deletes_fail"}' "$passthrough/faults" >/dev/null || fail 'the fault was not turned on'
# shellcheck disable=SC2086
if curl --silent $through --quote 'rm /upload/orders.csv' sftp://passthrough:22/upload/ >/dev/null; then
	fail 'a delete through sftpit succeeded despite the fault'
fi
# shellcheck disable=SC2086
curl --silent --show-error $staging --output /dev/null sftp://staging:22/upload/orders.csv ||
	fail 'the file is gone from staging though the delete was refused'
ok 'a refused delete leaves the file on staging'

control --request POST "$passthrough/reset" >/dev/null || fail 'the reset failed'
# shellcheck disable=SC2086
curl --silent --show-error $staging --output /tmp/staged.csv sftp://staging:22/upload/orders.csv
cmp -s /tmp/orders.csv /tmp/staged.csv || fail 'the reset changed the file on staging'
ok 'a reset leaves the files on staging as they are'
# shellcheck disable=SC2086
curl --silent --show-error $through --quote 'rm /upload/orders.csv' sftp://passthrough:22/upload/ >/dev/null ||
	fail 'a delete through sftpit failed after the reset'
# shellcheck disable=SC2086
if curl --silent $staging --output /dev/null sftp://staging:22/upload/orders.csv; then
	fail 'the file is still on staging after the delete'
fi
ok 'a delete through sftpit removes the file from staging'
