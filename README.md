# pfleet — pfSense fleet manager

One Python program that runs on a Linux server and manages your pfSense firewalls over SSH. Nothing has to be installed on the firewalls.

- **Fleet**: health of every firewall (version, CPU, memory, disk, uptime, gateways), grouped by client.
- **Alerts**: email and/or webhook (Slack, Mattermost, Discord, ntfy) when a firewall stops answering, a gateway goes down, disk fills up, a certificate is about to expire, a scheduled backup fails, or a config is changed outside pfleet. A second message is sent when the problem clears.
- **Maintenance**: certificate expiry across the fleet (webGUI, CAs, VPN certs), plus pending pfSense and package updates, checked every 12 hours.
- **Certificates**: gets pfleet's own HTTPS certificate signed by an internal CA (one of your firewalls' CAs, or any other CA through a CSR) and installs it without a restart. Also issues certificates for appliances (NAS, printers, switches, iDRAC/iLO…) from a firewall's internal CA. Either pfleet generates the key and CSR, or you paste a CSR the appliance made. Download PEM files, the CA chain, or a password-protected `.pfx`.
- **Backups**: pulls `config.xml` every 6 hours and saves a copy only when the config has changed. Shows what changed between copies. Old backups are pruned on a retention policy, and each new backup can be copied off-site, encrypted with [age](https://age-encryption.org).
- **Changes**: creates, updates and deletes aliases and firewall rules on many firewalls at once. A preview shows what each firewall would do before anything changes. Each firewall is backed up before the change and again after it. Any applied change can be undone from the history.
- **Logs**: every firewall sends its firewall log here. A live view, plus a searchable history (by firewall, IP, port, action and time) kept for 14 days by default, with CSV export.

Needs Python 3.8+ and the `ssh` command on the server, plus pfSense Plus 23.01+ or CE 2.7+ on the firewalls. For encrypted off-site copies, install `age` on the server (`apt install age`).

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
| `--data` | `./pfleet-data` | database, SSH key, backups, log history |

Everything else (alert delivery, thresholds, backup retention, off-site target, log retention) is set in the web UI under **Settings**.

## Alerts

Set an email address and SMTP server, or a webhook URL, or both, then press **Send test alert**.

| Alert | When | Clears |
|---|---|---|
| Unreachable | health checks fail for longer than the delay (default 3 min) | sends a "resolved" message |
| Gateway down | a gateway reports `down` for longer than the delay | yes |
| Disk | disk use at or above the threshold (default 90%) | yes |
| Certificate | a cert or CA expires within the warning window (default 30 days) | yes; mute unused certs on **Maintenance** |
| Backup failed | a scheduled backup fails on a firewall that otherwise answers | yes |
| Config changed outside pfleet | a backup finds a change pfleet didn't make; shows pfSense's own description of who changed what | one-off notice |
| Off-site copy failing | the off-site copy fails | yes |

## pfleet's own certificate

On **Certificates → pfleet's web certificate**, enter the name you browse to pfleet with (plus any other names/IPs). The key is made on the pfleet server with `openssl` and never leaves it.

- **Sign with a firewall's CA**: pick a firewall and one of its internal CAs, then **Issue and install**. pfleet sends only the CSR to the firewall, installs the signed certificate with the CA chain, and switches to it live. Reload the page afterwards. Optionally a copy of the certificate (no key) goes into that firewall's Cert Manager, so expiry shows on **Maintenance** and triggers alerts.
- **Sign with another CA** (Active Directory Certificate Services, step-ca, …): **Generate CSR**, download it, have it signed as a web server certificate, paste the result (with the CA chain if you have it) and **Install certificate**. The pending key waits in `pfleet-data/tls-pending.key` until then.

The certificate is written to the `--tls-cert` / `--tls-key` paths. The previous files are kept as `.bak`. If pfleet is running without TLS, it writes `pfleet-data/tls.crt` and `tls.key`; restart with `--tls-cert pfleet-data/tls.crt --tls-key pfleet-data/tls.key` to turn HTTPS on. Browsers must trust the signing CA.

## Appliance certificates

On **Certificates**, pick a firewall and one of its internal CAs (created in **System → Cert Manager → CAs**; imported CAs without a private key can't sign).

- **Generate a new key + CSR**: enter the common name and any other names/IPs. The key is made on the firewall, signed, and returned to your browser with the certificate and CA chain. Set a PFX password to also get a `.pfx`.
- **Sign a CSR from the appliance**: paste its CSR. List every name and IP in the SAN box: SANs in the CSR are not copied, so pfleet decides exactly what gets signed.
- **Keep a copy in Cert Manager** (on by default) stores the certificate on the firewall, so its expiry shows on **Maintenance** and in alerts. Leave it off to keep nothing on the firewall but the CA's serial number.
- The private key is shown once. pfleet never stores it. The firewall is backed up before and after, like any change. Revoke or delete a certificate in the firewall's Cert Manager.
- Keep lifetimes at 398 days or less for anything a browser or Apple device connects to. Devices need the CA installed as trusted. Download it with the certificate.

## Changing the pfleet password

**Settings → pfleet password**, or on the server `python3 pfleet.py --set-password`. At least 6 characters. Changing it in the web UI signs out every other session.

## Backup retention and off-site copies

- Every backup is kept for 30 days, then the newest backup of each month for 12 months. The newest backup of each firewall is never deleted. Pruning runs daily.
- **Off-site target** is either a mounted folder (`/mnt/nas/pfleet`) or `user@host:/path`. For an SSH target, add pfleet's public key (shown on Settings) to that account's `authorized_keys`. pfleet doesn't prune the off-site copies.
- **Encryption**: create a key pair on another machine with `age-keygen -o pfleet-offsite.key` and paste the `age1…` public key into Settings. Keep the private key off the pfleet server. Decrypt a copy with `age -d -i pfleet-offsite.key file.xml.age > config.xml`.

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
- **Delete alias**: refused on any firewall where a rule, NAT entry or another alias still uses it.
- **Delete rule**: matched by interface and exact description. Floating rules are never touched. If two rules match, that firewall is skipped.
- **Undo** applies the reverse change; it doesn't restore a whole config.xml, so other edits made since are kept. It refuses if the alias was changed again after pfleet set it. A deleted rule is put back exactly as it was, at its old position. An undo can't itself be undone.
