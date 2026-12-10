# pfleet — pfSense fleet manager

One Python program that runs on a Linux server and manages your pfSense firewalls over SSH. Nothing has to be installed on the firewalls.

- **Fleet**: health of every firewall (version, CPU, memory, disk, uptime, gateways), grouped by client.
- **Backups**: pulls `config.xml` every 6 hours and saves a copy only when the config has changed. Shows what changed between copies.
- **Changes**: creates or updates aliases, and adds firewall rules, on many firewalls at once. A preview shows what each firewall would do before anything changes. Each firewall is backed up before the change and again after it.
- **Logs**: every firewall sends its firewall log here, and you see them together in one live view.

Needs Python 3.8+ and the `ssh` command on the server, plus pfSense Plus 23.01+ or CE 2.7+ on the firewalls.

## Try it first (no firewalls touched)

```
python3 pfleet.py --demo --web-port 8443
```
Open `http://server:8443` and sign in with the password `demo`.

## Real setup

Keep `pfleet.py` and `pfleet_ui.html` in the same folder, e.g. `/opt/pfleet`.

```
cd /opt/pfleet
python3 pfleet.py --set-password

# HTTPS with a self-signed certificate (recommended: it's protecting client firewalls)
openssl req -x509 -newkey rsa:3072 -nodes -days 1825 -subj "/CN=pfleet" \
  -keyout pfleet-data/tls.key -out pfleet-data/tls.crt
chmod 600 pfleet-data/tls.key

python3 pfleet.py --tls-cert pfleet-data/tls.crt --tls-key pfleet-data/tls.key
```

Then open **Settings** in the web UI. It shows the server's SSH public key and the steps to connect each firewall.

### Run it as a service

`/etc/systemd/system/pfleet.service`:
```
[Unit]
Description=pfleet
After=network-online.target

[Service]
WorkingDirectory=/opt/pfleet
ExecStart=/usr/bin/python3 /opt/pfleet/pfleet.py --tls-cert pfleet-data/tls.crt --tls-key pfleet-data/tls.key
Restart=on-failure

[Install]
WantedBy=multi-user.target
```
```
systemctl daemon-reload && systemctl enable --now pfleet
journalctl -u pfleet -f
```

## Options

| Flag | Default | |
|---|---|---|
| `--web-port` | 8443 | web UI |
| `--syslog-port` | 5140 | UDP, where firewalls send logs |
| `--poll` | 60 | seconds between health checks |
| `--backup-hours` | 6 | hours between scheduled backups |
| `--data` | `./pfleet-data` | database, SSH key, backups |

## Security notes

- `pfleet-data/` holds an SSH key with root rights (admin, or a sudo user) on every client firewall, plus full config backups (password hashes, VPN keys). Treat the server like a password vault: patch it, keep it off the internet, and back up `pfleet-data/`.
- Only let the web UI be reached over your VPN or management network. Use the TLS flags.
- On each firewall, allow SSH only from this server's IP.

## Restoring a backup

Download it from **Backups**. Then on the firewall, go to **Diagnostics → Backup & Restore → Restore**.

## How changes work

- **Alias**: creates the alias, or replaces its entries if it already exists. If nothing differs, the firewall is left alone. The alias type must match the existing one.
- **Rule**: added at the top of that interface's rules. pfleet recognises its own rules by their description, so pushing the same rule twice does nothing. If the rule refers to an alias, push the alias first.
- If a firewall can't be backed up, pfleet makes no change to it.
- Removing aliases and rules isn't built in yet. Do that in the pfSense GUI.
