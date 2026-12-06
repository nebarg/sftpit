# sftpit

sftpit is an SFTP server for testing code that transfers files over SFTP. It runs on your machine or in a container, and any SFTP client in any language can connect to it. You can turn faults on at any time, from its dashboard or with an HTTP request: refuse deletes, stop uploads partway, slow every request down, take the server offline, and more. Its dashboard shows every request clients make and which ones a fault acted on.

With every fault off, sftpit is a normal SFTP server.

sftpit is pre-alpha. There are no releases yet, and its configuration and API may change. See [Limitations](#limitations).

## Quickstart

Build sftpit from a clone. You need Go 1.26 or later.

```bash
git clone https://github.com/nebarg/sftpit.git
```

```bash
cd sftpit && make build
```

Start it with the example files, which include `/outgoing/report.csv`:

```bash
./bin/sftpit serve --seed-dir examples/quickstart/seed
```

Open the dashboard at http://127.0.0.1:8122/. In another terminal, turn on the "Deletes fail" fault for `/outgoing`, from the dashboard or with this request:

```bash
curl -X POST -H 'Sftpit-Control: 1' http://127.0.0.1:8122/api/faults \
  -d '{"preset": "deletes_fail", "folder": "/outgoing"}'
```

Then connect as `test` with the password `test`, and try to delete the file:

```bash
sftp -P 2122 test@127.0.0.1
```

```text
sftp> rm outgoing/report.csv
remote delete /outgoing/report.csv: Permission denied
```

The dashboard's activity shows the refused delete, marked as caused by the fault. Turn the fault off and the delete succeeds. Stop sftpit with Ctrl+C.

## Faults

A fault is a preset, or a custom fault built from the requests it acts on and what it does to them. A fault applies from the moment it is turned on, to every connected client, including connections that are already open.

### Presets

| Preset | What happens | Setting |
|---|---|---|
| `deletes_fail` | Delete requests are refused with "permission denied". | |
| `renames_fail` | Rename requests are refused with "permission denied". | |
| `upload_stops_partway` | The connection closes once an upload reaches 32 KB. | `kb` |
| `download_stops_partway` | The connection closes once a download reaches 32 KB. | `kb` |
| `download_corrupted` | The first 64 bytes of each download are changed. The client gets no error. | |
| `file_goes_missing` | Files still appear in listings, but opening or checking one returns "no such file". | |
| `slow_responses` | Every request except reading and writing data waits 3 seconds. | `seconds` |
| `connection_drops` | The connection closes when a request arrives. | |
| `server_goes_down` | Open connections close, and new ones are refused for 30 seconds. | `seconds` |
| `logins_fail` | The connection closes just after a successful login. | |

Any preset can be narrowed to some files, a user, and how often it happens, as [below](#which-files-which-user-and-how-often):

```json
{"preset": "slow_responses", "seconds": 1.5, "names": "*.csv", "percent": 25}
```

### Custom faults

A custom fault gives `steps`, the requests it acts on, and `do`, what it does to them:

```json
{"name": "Uploads to /incoming freeze", "steps": ["open_write"], "do": "freeze", "seconds": 20, "folder": "/incoming", "first": 1}
```

<details>
<summary><b>Steps, actions and their settings</b></summary>

**Steps:** `connect`, `authenticate` (logging in), `list`, `stat` (checking a file), `open_read` (starting a download), `read` (reading file data), `open_write` (starting an upload), `write` (writing file data), `close`, `rename`, `remove`, `mkdir`, `rmdir`, `setstat` (changing permissions or times).

| `do` | What happens | Settings |
|---|---|---|
| `refuse` | The request is refused with an error. | `error`: `failure` (default), `permission_denied`, `no_such_file` or `unsupported` |
| `wait` | The reply is delayed. | `seconds`, default 3 |
| `hold` | The request is held until released from the dashboard or with `POST /api/release`. The connection stays open. | `seconds`: the longest it is held, default 600 |
| `drop` | The connection closes. | `abrupt`: `true` for a TCP reset instead of a normal close |
| `freeze` | The server stops responding, keepalives included, then closes the connection. | `seconds`: how long, default 60 |
| `stop_partway` | The connection closes once a transfer reaches a size, or, with `error`, the transfer is answered with that error there. Needs `write` or `read` as its only step. | `kb`, default 32; `abrupt`; `error` |
| `corrupt` | The first 64 bytes of each upload or download are changed. Needs `write` or `read` as its only step. | |
| `truncate` | An upload is stored, or a download served, only up to a size. Every reply reports success. Needs `write` or `read` as its only step. | `kb`, default 32 |
| `wrong_size` | File sizes in checks and listings are reported wrongly. Steps: `stat`, `list`. | `size_off_by`, default -1024 |
| `hide` | The file seems not to exist. Steps: `open_read`, `stat`, `list`, `remove`, `rename`. | |
| `down` | Open connections close and new ones are refused. With no steps, the server goes down at once. | `seconds`, default 30 |

`"after": true` makes `refuse`, `wait`, `hold`, `drop`, `freeze` and `down` act after the server has carried out the request. For example, the file is deleted, but the client is told the delete failed.

`connect` and `authenticate` cannot be combined with other steps, have no files, and take only `wait`, `drop`, `freeze` and `down`.

</details>

### Which files, which user and how often

Every fault can be narrowed:
- **Files:** one of `folder` (a folder and everything in it), `file` (one path) or `names` (a pattern for the file name in any folder, such as `*.csv`). Without any, it acts on every file.
- **User:** `user` limits it to one user's requests.
- **How often:** one of `first` (only the first N times), `only` (only time number N), `percent` (that share of the time, chosen at random) or `minutes` (for the next N minutes). Without any, it acts every time.
- **Limits:** `seconds` is at most 86400 (a day), `minutes` at most 10080 (a week), `kb` at most 1073741824 (a terabyte), and `first` and `only` at most 1000000.

For `stop_partway`, `corrupt` and `truncate`, `only` counts the uploads or downloads of each file, so `"only": 2` acts on the second upload of each file.

## Scenarios

A scenario is a named group of faults that are turned on and off together. Turning one on adds its faults; turning it off removes them. A reset turns every scenario off.

```bash
curl -X PATCH -H 'Sftpit-Control: 1' http://127.0.0.1:8122/api/scenarios/unreliable-moderate -d '{"on": true}'
```

sftpit has three built-in scenarios:

| Scenario | Faults |
|---|---|
| `unreliable-light` | 5% of commands wait 2 seconds, and 1% fail. |
| `unreliable-moderate` | 10% of commands wait 2 seconds, 3% fail, and 2% of uploads and downloads stop partway. |
| `unreliable-heavy` | 20% of commands wait 2 seconds, 8% fail, 5% of uploads and downloads stop partway, and 0.5% of commands stop responding for 15 seconds. |

"Commands" are every request except connecting, logging in and reading or writing file data.

Scenarios of your own are saved as YAML files in a scenarios folder: `scenarios` beside the configuration file, `sftpit-scenarios` in the working folder without one, or the folder `scenarios_dir` names. Each fault is written as it is sent to `POST /api/faults`:

```yaml
schema_version: 1
description: "Partner B's uploads fail, and listings are slow."
faults:
  - { preset: "upload_stops_partway", user: "partner-b", first: 1 }
  - { name: "Slow listings", steps: ["list"], do: "wait", seconds: 1.5 }
```

`PUT /api/scenarios/{name}` saves a scenario to that folder, and the dashboard can save the faults that are on as one. A configuration file can define scenarios too, under `scenarios:`, in the same form. `--scenario NAME` turns a scenario on at startup.

## Using sftpit from a test

Point your code at sftpit like any SFTP server. In a test, turn a fault on, run your code, and check that the fault happened. Then reset sftpit for the next test.

```bash
curl -X POST -H 'Sftpit-Control: 1' http://127.0.0.1:8122/api/faults -d '{"preset": "deletes_fail"}'
```

```json
{"id": "deletes-fail-1", "on": true, "happened": 0, "name": "Deletes fail", "preset": "deletes_fail", "steps": ["remove"], "do": "refuse", "error": "permission_denied"}
```

```bash
curl http://127.0.0.1:8122/api/faults/deletes-fail-1
```

`happened` counts the times the fault took effect. If it is 0, the test did not exercise the failure.

```bash
curl -X POST -H 'Sftpit-Control: 1' http://127.0.0.1:8122/api/reset
```

A reset removes every fault, disconnects every client, deletes what clients wrote and restores the starting files. With [`--files-dir`](#running-sftpit), or [`--upstream`](#passing-sessions-through-to-another-server), it leaves the files as they are.

Every request that changes something must include the `Sftpit-Control` header, with any value. Browsers cannot send it from other websites, so a web page cannot change sftpit.

<details>
<summary><b>API reference</b></summary>

| Route | What it does |
|---|---|
| `GET /api/presets` | Lists the presets, steps, actions and errors a fault can use. |
| `GET /api/faults` | Lists the faults, as `{"faults": [...]}`. |
| `POST /api/faults` | Adds a fault, turned on, and answers 201 with it. An invalid fault is refused with 400 and a message. |
| `GET /api/faults/{id}` | Answers with one fault. |
| `PATCH /api/faults/{id}` | Turns a fault on or off: `{"on": false}`. Turning it on again counts `happened` from 0. |
| `DELETE /api/faults/{id}` | Removes a fault, answering 204. |
| `DELETE /api/faults` | Removes every fault, scenarios' included, answering 204. |
| `GET /api/scenarios` | Lists the scenarios, as `{"scenarios": [...]}`, each with its `source` (`built_in`, `config` or `file`), whether it is `on`, and its faults. |
| `PATCH /api/scenarios/{name}` | Turns a scenario on or off: `{"on": true}`. Turning it on again replaces its faults with new ones, counting from 0. |
| `PUT /api/scenarios/{name}` | Saves a scenario as a file: `{"description": "...", "faults": [...]}`. If it is on, its faults are replaced with the new ones. Built-in and configured scenarios can't be changed (409). |
| `DELETE /api/scenarios/{name}` | Deletes a saved scenario and removes its faults, answering 204. |
| `POST /api/reset` | Removes every fault, scenarios' included, disconnects every client and restores the starting files, unless the files are kept, answering 204. |
| `POST /api/release` | Releases the requests `hold` faults are holding and the connections `freeze` faults are freezing, and answers with the status, as `GET /api/status` does, once they have ended, or after one second. |
| `GET /api/activity` | What clients did, as lines. `?limit=N` gives the latest N, 500 by default. |
| `GET /api/files` | The server's files, with sizes, modes and times, in `files`, and the starting files that clients deleted or moved, with their sizes, in `deleted`. `?path=/folder` lists one folder and what is in it; `?hash=true` adds SHA-256 hashes. Answers 409 when sessions pass through to another server. |
| `GET /api/files/content?path=…` | Downloads one file. Answers 409 when sessions pass through to another server. |
| `GET /api/status` | Whether the SFTP server is up, down or restarting, and when it started or was last reset. |
| `GET /api/server` | How to connect: the SFTP address, users and host-key fingerprints, and the folder of the files and whether it is kept. When sessions pass through to another server, `upstream` gives its `address`, the `user` sftpit logs in as and the `host_key` it trusted, in place of the folder. |

Errors are answered as `{"error": "..."}`.

A fault's ID comes from its name, such as `deletes-fail-1`. A fault without a `name` gets its preset's name, or "Custom fault". A fault that a scenario added has the scenario's name in `scenario`.

</details>

<details>
<summary><b>Activity lines</b></summary>

`GET /api/activity` groups requests into lines, oldest first:

```json
{
  "lines": [
    {
      "id": 41, "time": "2026-11-12T10:42:07.512Z", "connection": 1, "user": "test",
      "kind": "delete", "path": "/outgoing/report.csv",
      "outcome": "fault", "reason": "permission_denied",
      "fault": {"id": "deletes-fail-1", "name": "Deletes fail", "type": "fail"},
      "requests": [{"request": "remove", "path": "/outgoing/report.csv", "reply": "permission_denied", "outcome": "fault", "duration_ms": 0.4}]
    }
  ],
  "last_event": 58,
  "partial": false
}
```

- **`kind`:** `connected`, `disconnected`, `connection_failed`, `upload`, `download`, `listing`, `check`, `delete`, `rename`, `mkdir`, `rmdir`, `setstat`, `outage` and others.
- **`outcome`:** `ok`, `fault` (a fault caused it) or `failed` (it failed for another reason), with the `reason`.
- **Transfers:** an upload or download is one line, with its `bytes` and `duration_ms`. Its reads or writes are summed into one request. `in_progress` is set while the file is open.
- **`last_event`** changes whenever the lines may have changed, so a client polling the route can skip unchanged answers.
- **`partial`** is set once sftpit has dropped its oldest records, after 10,000.

</details>

<details>
<summary><b>Starting sftpit from a test harness</b></summary>

Port `0` picks a free port, and `--ready-file` writes the addresses once sftpit is listening:

```bash
sftpit serve --sftp-listen 127.0.0.1:0 --http-listen 127.0.0.1:0 --ready-file ./sftpit-ready.json
```

```json
{
  "sftp_address": "127.0.0.1:52341",
  "http_address": "127.0.0.1:52342",
  "files": "/tmp/sftpit-2585468165/files",
  "host_keys": [{"type": "ssh-ed25519", "fingerprint": "SHA256:..."}, {"type": "ssh-rsa", "fingerprint": "SHA256:..."}]
}
```

When sessions pass through to another server, `upstream` gives its address in place of `files`. The file is written in one go, so a reader never sees part of it, and it is removed when sftpit stops.

</details>

## Running sftpit

```bash
./bin/sftpit serve
```

By default sftpit serves SFTP on `127.0.0.1:2122` and the dashboard and API on `127.0.0.1:8122`. It accepts the user `test` with the password `test`.

| Flag | Effect |
|---|---|
| `--sftp-listen ADDR`, `--http-listen ADDR` | Listen elsewhere. Addresses must be loopback, such as `127.0.0.1:2200`, except in a container. Port `0` picks a free port. |
| `--legacy-algorithms` | Also offer older key exchanges, ciphers and the SHA-1 RSA host key signature, for old clients that cannot connect otherwise, and, when connecting to an `--upstream` server, the older key exchanges, ciphers and MACs and the SHA-1 RSA host key signature. Off by default. |
| `--seed-dir DIR` | Start with a copy of the files in `DIR`, which a reset restores. |
| `--files-dir DIR` | Serve the files in `DIR` and keep what clients write there, as a real server would. |
| `--upstream ADDR` | Pass every session through to another SFTP server, such as a staging server, instead of serving files. See [Passing sessions through to another server](#passing-sessions-through-to-another-server). |
| `--config FILE` | Read users and settings from a configuration file. |
| `--scenario NAME` | Turn a [scenario](#scenarios) on at startup. |
| `--log-level LEVEL` | `debug` adds a line for every SFTP request; `warn` and `error` log less. `info` is the default. |
| `--ready-file FILE` | Write the addresses to `FILE` once listening. |
| `--profile container` | Listen on every interface, for use in a container. |
| `--control-host NAME` | Also answer API requests addressed to `NAME`, such as a compose service name. |

sftpit logs to standard error: each connection, login and disconnection, each finished transfer with its path, bytes and duration, and every fault it applies.

<details>
<summary><b>Users on the command line</b></summary>

Users can be given after the flags, in the form the `atmoz/sftp` image takes, so a setup written for that image declares its users unchanged:

```bash
./bin/sftpit serve foo:pass:1001:100:upload bar:word
```

- Each user is `name:password`, optionally followed by `:uid:gid:folder,folder`.
- Each of these users has a home of their own, `/home/<name>` in the files, which they see as `/`. The folders are made inside it at startup and at every reset, so two users who both ask for `upload` get one each. A user cannot reach other users' files.
- As with the `atmoz/sftp` image, a user cannot create, remove or rename anything directly in their home, or change the home's permissions, so give them a folder to write to, such as `upload`. Files and folders already in the home can still be read and written.
- To give such a user starting files, put them under `home/<name>/` in the seed folder.
- In the Files view and the files API, their files appear under `/home/<name>/`, or under `/<name>/` while folders are mounted in the homes. Faults and read-only paths use the paths the client sends, such as `/upload`.
- With `--profile container`, running as root, the `uid` and `gid` set who owns what the user creates, as described in [Docker Compose](#running-sftpit). Otherwise they are accepted and not used.
- An encrypted password, marked with `:e`, is refused: give the password itself.
- With `--profile container`, the keys in the files mounted at `/home/<name>/.ssh/keys/` are that user's login keys, as for the `atmoz/sftp` image, and the password may then be left empty, as in `foo::1001`. A user with a password and keys can use either. Without the container profile, a password is required.
- The `SFTP_USERS` environment variable lists users in the same form, separated by spaces. With `--profile container`, so does `/etc/sftp/users.conf`, one to a line, or `/etc/sftp-users.conf` if only that exists. In the variable and the files, a user who logs in only with keys can be given by name alone, as in `foo`.
- These users are added to those of a configuration file. A user given more than once is added only the first time, and sftpit warns about the others when it starts. With any user given, `test` is not accepted.

</details>

<details>
<summary><b>Files</b></summary>

By default the files are temporary. They are in a temporary folder, deleted when sftpit stops, and a reset deletes what clients wrote. With `--seed-dir`, sftpit copies a folder at startup, keeping permissions and modification times, and a reset restores that copy, so clients never change the original folder. It may contain only folders and regular files.

With `--files-dir`, or `files_dir` in the configuration, sftpit serves the files in a folder of yours, as a real SFTP server would: what clients write stays there across resets and restarts. The folder must exist, and it cannot be used with `--seed-dir`.

The banner names the folder of the files. Files are stored under the names clients give them, so files added there by hand are served over SFTP, and uploads can be read from there. The API's file listing shows only folders and regular files. A file system that ignores case, such as the default one on macOS, makes names that differ only in case the same file; on Linux they stay distinct. On the default macOS file system, names that differ only in how an accented letter is encoded, such as é as one character or as e followed by a combining accent, are also the same file; on Linux they stay distinct.

</details>

<details>
<summary><b>Host keys</b></summary>

sftpit keeps its host keys in `sftpit/hostkeys` in your user config folder (`~/Library/Application Support` on macOS, `~/.config` on Linux), so clients see the same fingerprints every time it starts. `host_key` in the configuration names another folder, such as one committed with a project. An Ed25519, an ECDSA (P-256) and an RSA key are created on first use, and a folder that has only the older two gains the ECDSA key at the next start.

In the container profile, when the configuration does not set `host_key`, sftpit serves the keys it finds at `/etc/ssh/ssh_host_ed25519_key`, `/etc/ssh/ssh_host_ecdsa_key` and `/etc/ssh/ssh_host_rsa_key` instead, as the `atmoz/sftp` image does. It serves only the ones present and never writes to `/etc/ssh`. If none is present, the keys are chosen as described above.

</details>

<details>
<summary><b>Docker Compose</b></summary>

A client in a container cannot reach a server on the host's loopback address, so run sftpit as a service beside it. Build the image from a clone:

```bash
make image
```

Add the service to the project's `docker-compose.yml`, as [`examples/compose`](examples/compose) does:

```yaml
  sftpit:
    image: 'sftpit:local'
    user: '${SFTPIT_UID:-1000}:${SFTPIT_GID:-1000}'
    command: ['--control-host', 'sftpit', '--config', '/sftpit/sftpit.yaml']
    ports:
      - '127.0.0.1:${SFTPIT_PORT:-2122}:22'
      - '127.0.0.1:${SFTPIT_CONTROL_PORT:-8122}:8122'
    volumes:
      - './sftpit:/sftpit'
```

- Other containers reach SFTP at `sftpit:22` and the API at `http://sftpit:8122`. The host reaches both on `127.0.0.1` only.
- The image runs `sftpit serve --profile container`, which listens on every interface in the container, and `command` adds flags and users to it. sftpit never chooses that profile itself on a host, since on a host that would include interfaces other machines can reach.
- The image listens for SFTP on port 22, as the `atmoz/sftp` image does.
- A setup written for the `atmoz/sftp` image can keep its `command`, such as `command: foo:pass:1001:100:upload`, and its `SFTP_USERS` variable, since sftpit reads [users on the command line](#running-sftpit) and `SFTP_USERS` in the same form.
- Public keys in files mounted in `/home/<name>/.ssh/keys/`, such as `/home/<name>/.ssh/keys/id_ed25519.pub`, are the login keys of a user given in that form, and the password may be left empty. Hidden files are skipped. A file that cannot be read stops sftpit from starting. sftpit warns when it starts about lines that are not public keys, which it skips, and about key options such as `from=`, which it does not apply.
- Folders mounted in a home, such as `./upload:/home/foo/upload`, are served as they are, as with the `atmoz/sftp` image, so uploads land in the mounted folder. While any folder is mounted in `/home`, sftpit serves `/home` itself as if it were given with `--files-dir`:
  - a reset turns every fault off but leaves the files as they are, and the files outlive the container;
  - the Files view and the files API show a home as `/<name>/`;
  - `--seed-dir` cannot be used.

  Mounting only login keys in `.ssh` keeps the files temporary.
- The image runs as root, as the `atmoz/sftp` image does, so that it can write to mounted folders. What a user given in that form creates belongs to their `uid` and `gid`, in mounted folders and in temporary files alike. A user with no `uid` gets one from 1000 upward, and a user with no `gid` gets group 100 (`users`), as the `atmoz/sftp` image picks them. The folders in a user's entry are made, if missing, with the user's `uid` and group 100, and the homes belong to root. Users from a configuration file leave what they create to root. With `user` set, sftpit runs as that user and cannot set owners, and says so when it starts. Docker on macOS may not keep the owners set in a folder mounted from the Mac, which then shows every file as root's in the container and as the Mac user's on the Mac.
- To run another command in the image, such as `version`, override the entrypoint: `docker run --rm --entrypoint /usr/local/bin/sftpit sftpit:local version`.
- Host keys mounted at `/etc/ssh/ssh_host_ed25519_key`, `/etc/ssh/ssh_host_ecdsa_key` and `/etc/ssh/ssh_host_rsa_key`, as for the `atmoz/sftp` image, are used when present. Only the ones present are served, and the key files must be readable by the user the container runs as. A key that cannot be read or parsed stops sftpit from starting.
- `--control-host sftpit` lets the API answer requests addressed to `sftpit`, so any container on the network can turn faults on.
- `user` runs sftpit as you, so it can create the host keys in `sftpit/hostkeys` on the first start. Commit them so everyone sees the same fingerprints.
- The files are temporary. Mount a folder and pass `--files-dir` to keep them.

</details>

<details>
<summary><b>Configuration file</b></summary>

```yaml
schema_version: 1

env_file: ".env" # optional; a path or a list of paths
scenarios_dir: "./scenarios" # optional; where saved scenarios go

server:
  sftp_listen: "127.0.0.1:2122"
  http_listen: "127.0.0.1:8122"
  host_key: "./hostkeys" # optional; see Host keys
  legacy_algorithms: false # optional; true is the same as --legacy-algorithms

storage:
  seed_dir: "./seed" # optional; starting files, which a reset restores
  # files_dir: "./sftp-files" # optional; serve and keep this folder's files, instead of seed_dir
  # Limits on the files clients write, shown with their defaults:
  max_file_bytes: 1073741824 # 1 GiB
  max_total_bytes: 4294967296 # 4 GiB
  max_files: 10000 # files and folders
  max_open_files: 256

users:
  - name: "test"
    password_env: "SFTPIT_TEST_PASSWORD"
  - name: "partner-b"
    authorized_keys: "./keys/partner-b.pub"
    home: "/partner-b" # starting folder

policy:
  read_only:
    - path_prefix: "/reference" # for every user
    - path_prefix: "/outgoing"
      users: ["partner-b"]

scenarios:
  partner-trouble:
    description: "Deletes fail for partner-b."
    faults:
      - { preset: "deletes_fail", user: "partner-b" }
```

- Relative paths are resolved from the configuration file's folder. Flags override the file. Unknown fields are errors.
- **Users:** without `users`, and with no [users on the command line](#running-sftpit), sftpit accepts `test` with the password `test`. Passwords are never written in the file: `password_env` names an environment variable, read from the environment or from the env files that `env_file` and `--env-file` name. sftpit offers key login only if some user has keys, and password login only if some user has a password.
- **Limits:** a request that would exceed a limit changes nothing and fails with "failure", as a write to a full disk does. sftpit counts the files again before it refuses a request, so files that another program removes from a folder of yours, such as uploads it collects, stop counting.
- **Read-only paths:** clients can list and download there, but every change is refused with "permission denied", whatever faults are on. That includes a change made through another name for the same folder, such as the name in another case where the file system ignores case, or through a symlink put in the files by hand.
- **Scenarios:** `scenarios:` defines [scenarios](#scenarios) by name, each with a `description` and `faults`.
- `sftpit config validate --config FILE` checks a file without starting a server, and `sftpit config explain --config FILE` prints it with every default filled in.

</details>

## Passing sessions through to another server

sftpit can sit in front of another SFTP server, such as a staging server, and pass every session through to it. Clients connect to sftpit as before, and their requests go to the other server, the upstream server. Faults apply in between, so you can make an integration that works against staging fail in the ways it may fail in production.

```bash
SFTPIT_UPSTREAM_PASSWORD='...' ./bin/sftpit serve --upstream staging.example.com --upstream-user deploy --upstream-host-key SHA256:...
```

With every fault off, the upstream server answers every request, so clients see its files, its errors and its limits.

| Flag | Effect |
|---|---|
| `--upstream ADDR` | The upstream server's host, or host and port. The port is 22 if not given. |
| `--upstream-user NAME` | The account sftpit logs in to the upstream server as. It logs in with the password in the environment variable `SFTPIT_UPSTREAM_PASSWORD`, which can also come from a file that `--env-file` names. |
| `--upstream-key FILE` | Log in with the private key in `FILE` instead of a password. The key must not need a passphrase. |
| `--upstream-host-key SHA256:...` | The fingerprint of the upstream server's host key. sftpit refuses a server that offers no key with this fingerprint. |

In the configuration file, the same settings go under `upstream`, and flags override them:

```yaml
upstream:
  address: "staging.example.com:22"
  user: "deploy"
  password_env: "STAGING_PASSWORD" # SFTPIT_UPSTREAM_PASSWORD if not given; or key: "./keys/deploy", a private key without a passphrase
  host_key: "SHA256:..." # or known_hosts: "./known_hosts"
```

<details>
<summary><b>Trusting the upstream server</b></summary>

sftpit checks the upstream server's host key before it logs in, so that it never sends the password or a client's files to a server other than the one you meant. Give the key's fingerprint with `--upstream-host-key` or `host_key`, or a `known_hosts` file that lists the server. Without either, sftpit does not start, and prints the fingerprints of the keys the server offers, with the flag to trust one:

```text
sftpit serve: upstream: no host key to check staging.example.com:22 against; it offered ssh-ed25519 SHA256:..., ssh-rsa SHA256:...
To trust staging.example.com:22, confirm one of its keys with whoever runs it, then give it with
--upstream-host-key, or as host_key under upstream in the config file:
  --upstream-host-key SHA256:...
```

Confirm the fingerprint with whoever runs the server before you trust it. On the server, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` prints it.

sftpit also refuses to start if the upstream server is sftpit itself.

</details>

<details>
<summary><b>How sessions pass through</b></summary>

- sftpit connects to the upstream server once when it starts, to check its host key, the login and that it serves SFTP version 3. If any of these fails, sftpit does not start. In Docker Compose, a staging server in the same project must be listening first: give it a healthcheck, and list it under the sftpit service's `depends_on` with `condition: service_healthy`.
- Each client session then opens a session of its own on the upstream server. If the upstream server refuses it or ends it, the client's session ends, and the dashboard's activity shows "Upstream session failed" with the reason.
- Clients log in to sftpit as sftpit's own users, `test` with the password `test` by default. Every session logs in to the upstream server as the one account, so every user sees that account's files. A user's `home` and folders cannot be used.
- Every session comes from sftpit's address and logs in as the same account. A server that limits how many connections log in at once, such as OpenSSH with its default `MaxStartups`, may refuse some when many clients connect together.
- Faults apply to every session unless they name a user. When several people or tests share one sftpit, give each a user of their own and name it in their faults.
- Symlinks are refused, as on sftpit's own files. Of the OpenSSH extensions, only `posix-rename@openssh.com` and `statvfs@openssh.com` are passed through, and only if the upstream server offers them. Other extensions are answered as unsupported.

</details>

<details>
<summary><b>What changes on the upstream server</b></summary>

Faults change the upstream server's files as they would change sftpit's own. An upload that a fault stops partway leaves the part that was written on the upstream server. A reset turns every fault off and disconnects every client, but cannot restore the upstream server's files.

The upstream server's files are not shown in the dashboard's Files view, and the files API answers 409. `seed_dir`, `files_dir`, the storage limits, read-only paths and folders mounted in the homes cannot be used.

</details>

## Differences from OpenSSH's server

<details>
<summary><b>Behaviour with every fault off</b></summary>

sftpit speaks SFTP version 3 and follows OpenSSH's `sftp-server` closely. The differences:
- symlinks and hard links aren't supported;
- `statvfs@openssh.com` reports the storage limits, not the host's disk;
- ownership can't be changed, though setting the owner and group a file already has succeeds;
- the setuid, setgid and sticky bits are dropped;
- paths are cleaned before use, so a trailing slash after a file name, or `..` after a folder that doesn't exist, is ignored where OpenSSH answers "no such file";
- `posix-rename@openssh.com` doesn't replace an empty folder with another folder;
- listings show the owner and group as numbers;
- names are stored as given, so the host's file system decides whether names that differ only in case, or only in how an accented letter is encoded, are the same file.

As on OpenSSH, a standard rename fails when the target exists, and `posix-rename@openssh.com` replaces it. A login ends after six failed attempts, and each key an SSH agent offers counts as one, so log in as a key user with `-i KEY -o IdentitiesOnly=yes`.

</details>

## Limitations

- **No releases yet.** Build from a clone. The configuration and API may change.
- **Linux and macOS only.** On Windows, run it in a container or under WSL2.
- **Local only.** sftpit listens on loopback addresses, or on a container's interfaces. The API has no authentication beyond the `Sftpit-Control` header and a check that requests are addressed to sftpit itself.
- **One account on another server.** When sessions [pass through to another server](#passing-sessions-through-to-another-server), every session logs in to it as the same account, and sftpit must be able to reach it when it starts.
- **One server for every client.** Faults are shared by every connected client, and so are the files, except the homes of users given on the command line. Tests that run in parallel need an sftpit each, which port `0` and `--ready-file` make easy.
- **TCP resets vary.** After a reset, what a client reports and how much of a download it keeps varies from run to run, because the operating system may discard data the client had not read yet.

## Development

```bash
make check
```

`make check` runs gofmt, `go fix`, `go mod tidy`, `go vet`, golangci-lint, the Go tests with the race detector, and the dashboard's tests, which need Node 20 or later.

- `make build` writes `bin/sftpit`.
- `make linux-check` runs `make check` in a Debian container, so the conformance tests run on macOS too.
- `make image` builds the image `sftpit:local`, and `make container-check` runs the compose example with it, along with an sftpit that passes sessions through to an `atmoz/sftp` server.
- `make vuln` runs govulncheck.

The integration tests in `test/integration` run OpenSSH's `sftp` against sftpit, to check that each fault reaches a real client as described. The conformance tests in `test/conformance` compare sftpit with OpenSSH's `sftp-server`, and run only on Linux with `openssh-sftp-server` installed.

The dashboard is plain HTML, CSS and JavaScript in `internal/control/web`, with no build step, embedded in the binary.

## License

[MIT](LICENSE)
