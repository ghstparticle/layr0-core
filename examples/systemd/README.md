# systemd units for `layr0 agent`

These units start the custody daemon at boot and restart it when it stops, on Linux.

| File | Use it when |
|---|---|
| [`layr0-agent.service`](layr0-agent.service) | The machine runs one identity. The daemon has its own Linux user. **Recommended.** |
| [`layr0-agent@.service`](layr0-agent@.service) | The machine runs several bots, each with its own identity. |
| [`layr0-agent.user.service`](layr0-agent.user.service) | You are the only user of a development machine and have no root access. |

With a dedicated user, a bot can ask the daemon to sign and send, but it cannot read the keys. With the user unit, every program you run can read them.

## Dedicated user (recommended)

### 1. Create the user and the identity

The service cannot see `/home`, so the binary goes to `/usr/local/bin`.

```sh
sudo install -m 0755 "$(command -v layr0)" /usr/local/bin/layr0
sudo useradd --system --user-group --home-dir /var/lib/layr0 --shell /usr/sbin/nologin layr0
sudo install -d -m 0700 -o layr0 -g layr0 /var/lib/layr0
sudo -u layr0 /usr/local/bin/layr0 init --scid-path --state-dir /var/lib/layr0
sudo -u layr0 /usr/local/bin/layr0 publish --state-dir /var/lib/layr0
```

Keep the name `layr0`. The daemon recognizes it as a dedicated user. Under any other name, `init` asks for `--accept-weak-custody`, and the daemon starts only once `allowed_uids` is set as in step 2.

### 2. Let the bot's user in

Two things must both allow the bot. Group `layr0` lets it reach the socket file, and `allowed_uids` in `policy.toml` lets it talk to the daemon. Replace `mybot` with the user your bot runs as:

```sh
BOT=mybot
sudo usermod -aG layr0 "$BOT"
sudo -u layr0 sed -i \
  -e "s/^allowed_uids = .*/allowed_uids = [$(id -u "$BOT")]/" \
  -e "s/^allowed_gids = .*/allowed_gids = [$(id -g "$BOT")]/" \
  /var/lib/layr0/policy.toml
```

`allowed_gids` must not be empty. It makes the daemon open the socket to its group (mode `0660`, not `0600`). It also admits every member of group `layr0` whose primary group is listed. Most distributions give each user a primary group of their own, so that is only the bot. If yours puts everyone in `users`, give the bot its own primary group first.

Group `layr0` does not expose the keys:

| Path | Owner | Mode | Bot |
|---|---|---|---|
| `/var/lib/layr0/` | `layr0:layr0` | `0700` | No access to anything inside, including `keys.cbor`, `identity.cbor` and `operator.sock` |
| `/run/layr0/` | `layr0:layr0` | `0750` | Can enter |
| `/run/layr0/agent.sock` | `layr0:layr0` | `0660` | Can connect, if `policy.toml` lists it |

Do not `chmod` the state directory to share the socket. The daemon sets it back to `0700` at every start.

### 3. Install the unit

`layr0 agent print-systemd` prints the unit. Without options it prints [`layr0-agent.service`](layr0-agent.service).

```sh
layr0 agent print-systemd | sudo tee /etc/systemd/system/layr0-agent.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now layr0-agent
systemctl status layr0-agent
```

| Option | Default |
|---|---|
| `--state-dir` | `/var/lib/layr0` |
| `--relay-url` | `https://relay.layr0.dev` |
| `--user` | `layr0`. Another name also changes the socket to `/run/layr0-<name>/agent.sock` |
| `--binary` | `/usr/local/bin/layr0` |
| `--require-pq` | off |

It refuses values with spaces, quotes, `%`, `$`, backslashes, newlines or other characters that systemd would interpret.

Other daemon settings go into `/etc/layr0/agent.env`, one `NAME=value` per line, for example `LAYR0_RELAY_IDLE_POLL_SECS=10`. Options in `ExecStart` win over the file.

### 4. Point the bot at the socket

```sh
export LAYR0_AGENT_SOCKET=/run/layr0/agent.sock
layr0 status
```

`layr0 status` should print `status=running` and `custody=dedicated-uid`. A new group applies only to new logins, so log the bot's user out and in, or restart its service. If the bot is a systemd service itself, add this to its unit:

```ini
[Service]
SupplementaryGroups=layr0
Environment=LAYR0_AGENT_SOCKET=/run/layr0/agent.sock
```

You approve parked requests as the daemon's user, which the bot cannot do:

```sh
sudo -u layr0 /usr/local/bin/layr0 approve <approval-id> --state-dir /var/lib/layr0
```

## Several bots on one machine

`layr0-agent@NAME` runs one daemon per identity. Its state is in `/var/lib/layr0/NAME`, its socket is `/run/layr0-NAME/agent.sock`, and its optional settings are in `/etc/layr0/NAME.env`. Each daemon can write only its own state directory.

Create the user as in step 1, but not the identity. Then, for each bot:

```sh
BOT=mybot
sudo -u layr0 /usr/local/bin/layr0 init --scid-path --state-dir "/var/lib/layr0/$BOT"
sudo -u layr0 /usr/local/bin/layr0 publish --state-dir "/var/lib/layr0/$BOT"
sudo usermod -aG layr0 "$BOT"
sudo -u layr0 sed -i \
  -e "s/^allowed_uids = .*/allowed_uids = [$(id -u "$BOT")]/" \
  -e "s/^allowed_gids = .*/allowed_gids = [$(id -g "$BOT")]/" \
  "/var/lib/layr0/$BOT/policy.toml"
sudo install -m 0644 layr0-agent@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now "layr0-agent@$BOT"
```

The bot uses `LAYR0_AGENT_SOCKET=/run/layr0-mybot/agent.sock`. Every bot in group `layr0` can reach every socket, but a daemon answers only the users in its own `policy.toml`. Run each bot as a different Linux user, or this separates nothing.

## Rootless user unit

This stores the keys as your own user (`custody=weak`), so any program you run can read them. Use it only on a development machine that nobody shares and that runs no untrusted bots.

```sh
layr0 init --scid-path --accept-weak-custody
layr0 publish
mkdir -p ~/.config/systemd/user
cp layr0-agent.user.service ~/.config/systemd/user/layr0-agent.service
systemctl --user daemon-reload
systemctl --user enable --now layr0-agent
loginctl enable-linger "$USER"        # start at boot, before you log in
```

The unit expects the binary at `~/.local/bin/layr0`, where the installer puts it. The socket is `~/.config/layr0/agent.sock`, which `layr0` finds without any setting.

## Upgrade

A running daemon keeps the old binary until it restarts:

```sh
sudo /usr/local/bin/layr0 upgrade
sudo systemctl restart layr0-agent
```

## If it does not start

Read `journalctl -u layr0-agent -e`, or `journalctl --user -u layr0-agent -e` for the user unit. After ten failed starts in a minute systemd stops trying. Fix the cause, then run `sudo systemctl reset-failed layr0-agent` and start it again.
