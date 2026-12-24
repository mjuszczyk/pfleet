#!/usr/bin/env python3
"""
pfleet - central management for a small fleet of pfSense firewalls.

Talks to each firewall over SSH (key auth, nothing to install on the boxes).
  * Health dashboard   - version, uptime, CPU, memory, disk, gateways
  * Config backups     - pulls config.xml on a schedule, keeps every changed version, diffs
  * Push changes       - create/update aliases and add firewall rules on many boxes at once,
                         with a dry-run preview and an automatic backup before every change
  * Safe changes       - tries one firewall first; each firewall puts its own rules back unless
                         pfleet reconnects and confirms the change
  * Undo / delete      - undo any applied change; delete aliases and rules
  * Central logs       - every box sends filterlog via remote syslog; live view plus
                         searchable history in SQLite with a retention period
  * Alerts             - email / webhook when a box is down, a gateway is down, disk is full,
                         a certificate is expiring, a backup fails or config changes outside pfleet
  * Maintenance        - certificate expiry and pending pfSense / package updates across the fleet
  * Upgrade readiness  - flags settings to deal with before the next pfSense release
  * Certificates       - issue appliance certificates from a firewall's internal CA (new key or pasted CSR)
  * Retention/off-site - prunes old backups; optional age-encrypted copy to a dir or ssh host

Python 3.8+ standard library and the `ssh` / `ssh-keygen` commands only.
Requires pfSense Plus 23.01+ or CE 2.7+ on the firewalls.

    python3 pfleet.py --set-password      # once
    python3 pfleet.py                     # web UI on :8443 (use --tls-cert/--tls-key), syslog on :5140
    python3 pfleet.py --demo              # fake fleet, nothing touched, password "demo"
"""
import argparse
import base64
import collections
import concurrent.futures as cf
import difflib
import io
import csv
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import random
import re
import secrets
import shlex
import shutil
import smtplib
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "0.4"

# ============================================================== validation ==

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")          # firewall display name
CLIENT_RE = re.compile(r"^[\w .&'-]{0,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:]{0,252}$")         # never starts with '-'
USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
ALIAS_RE = re.compile(r"^(?=.*[A-Za-z])[A-Za-z0-9_]{1,31}$")
IFACE_RE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
MIN_PASSWORD = 6
FQDN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_net(s):
    if "/" not in s:
        return False
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


def is_port(s, sep):
    parts = s.split(sep)
    return 1 <= len(parts) <= 2 and all(p.isdigit() and 0 < int(p) <= 65535 for p in parts)


def clean_text(s, n=100):
    return re.sub(r"[\x00-\x1f\x7f]", "", str(s or "")).strip()[:n]


class Invalid(Exception):
    pass


def validate_firewall(p):
    fw = {
        "name": clean_text(p.get("name"), 63),
        "client": clean_text(p.get("client"), 64),
        "host": clean_text(p.get("host"), 253),
        "port": int(p.get("port") or 22),
        "user": clean_text(p.get("user") or "admin", 32),
        "log_ip": clean_text(p.get("log_ip"), 64),
    }
    if not NAME_RE.match(fw["name"]):
        raise Invalid("name: letters, digits, . _ - only")
    if not CLIENT_RE.match(fw["client"]):
        raise Invalid("client name has odd characters")
    if not HOST_RE.match(fw["host"]):
        raise Invalid("host must be an IP or hostname")
    if not 0 < fw["port"] <= 65535:
        raise Invalid("bad SSH port")
    if not USER_RE.match(fw["user"]):
        raise Invalid("bad SSH user")
    if fw["log_ip"] and not is_ip(fw["log_ip"]):
        raise Invalid("log source must be an IP address")
    return fw


def validate_change(kind, p):
    """Return (payload for the firewall, human summary)."""
    if kind == "alias":
        name = (p.get("name") or "").strip()
        typ = p.get("type")
        entries = [e for e in re.split(r"[\s,]+", p.get("entries") or "") if e]
        descr = clean_text(p.get("descr"))
        if not ALIAS_RE.match(name):
            raise Invalid("alias name: letters, digits, _ ; max 31; needs a letter")
        if typ not in ("host", "network", "port"):
            raise Invalid("alias type must be host, network or port")
        if not entries:
            raise Invalid("alias needs at least one entry")
        if len(entries) > 5000:
            raise Invalid("too many entries; use a URL table alias for big lists")
        for e in entries:
            ok = {
                "host": is_ip(e) or bool(FQDN_RE.match(e)),
                "network": is_ip(e) or is_net(e),
                "port": is_port(e, ":"),
            }[typ]
            if not ok:
                raise Invalid(f"'{e}' is not a valid {typ} entry")
        payload = {"name": name, "type": typ, "entries": entries, "descr": descr}
        return payload, f"alias {name} ({typ}, {len(entries)} entries)"

    if kind == "rule":
        iface = (p.get("interface") or "").strip().lower()
        action = p.get("action")
        ipproto = p.get("ipproto") or "inet"
        proto = p.get("proto") or "any"
        src = (p.get("src") or "any").strip()
        dst = (p.get("dst") or "any").strip()
        dport = (p.get("dport") or "").strip()
        descr = clean_text(p.get("descr"), 52)
        if not IFACE_RE.match(iface):
            raise Invalid("interface is the internal name: wan, lan, opt1 ...")
        if action not in ("pass", "block", "reject"):
            raise Invalid("action must be pass, block or reject")
        if ipproto not in ("inet", "inet6", "inet46"):
            raise Invalid("bad IP version")
        if proto not in ("any", "tcp", "udp", "tcp/udp", "icmp"):
            raise Invalid("bad protocol")
        if not descr:
            raise Invalid("a description is required (it is how pfleet recognises the rule)")
        need = []
        for label, v in (("source", src), ("destination", dst)):
            if v == "any" or is_ip(v) or is_net(v):
                continue
            if ALIAS_RE.match(v):
                need.append(v)
                continue
            raise Invalid(f"{label} must be any, an IP, a CIDR or an alias name")
        if dport:
            if proto not in ("tcp", "udp", "tcp/udp"):
                raise Invalid("a port needs protocol tcp, udp or tcp/udp")
            if ALIAS_RE.match(dport):
                need.append(dport)
            elif not is_port(dport, "-"):
                raise Invalid("port must be a number, a range like 8000-8100, or a port alias")
        payload = {"interface": iface, "action": action, "ipproto": ipproto, "proto": proto,
                   "src": src, "dst": dst, "dport": dport, "descr": descr,
                   "need_aliases": sorted(set(need))}
        port = f":{dport}" if dport else ""
        return payload, f"{action} {proto} {src} -> {dst}{port} on {iface} \"{descr}\""

    if kind == "alias_delete":
        name = (p.get("name") or "").strip()
        if not ALIAS_RE.match(name):
            raise Invalid("alias name: letters, digits, _ ; max 31; needs a letter")
        return {"name": name}, f"delete alias {name}"

    if kind == "rule_delete":
        iface = (p.get("interface") or "").strip().lower()
        descr = clean_text(p.get("descr"), 52)
        if not IFACE_RE.match(iface):
            raise Invalid("interface is the internal name: wan, lan, opt1 ...")
        if not descr:
            raise Invalid("give the exact description of the rule to delete")
        return {"interface": iface, "descr": descr}, f"delete rule \"{descr}\" on {iface}"

    raise Invalid("unknown change type")


DNSNAME_RE = re.compile(r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
REFID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
CSR_RE = re.compile(r"^-----BEGIN (NEW )?CERTIFICATE REQUEST-----\s+[A-Za-z0-9+/=\s]+-----END (NEW )?CERTIFICATE REQUEST-----$")
KEY_TYPES = {"rsa2048": ("rsa", 2048), "rsa3072": ("rsa", 3072), "rsa4096": ("rsa", 4096),
             "ec256": ("ec", "prime256v1"), "ec384": ("ec", "secp384r1")}
CERT_USES = {"server": "serverAuth", "both": "serverAuth,clientAuth"}


def cert_names(cn, raw, need_cn=True):
    """Validate a common name + SAN list -> (cn, 'DNS:a, IP:b' for openssl, first name)."""
    cn = (cn or "").strip()
    sans = [s for s in re.split(r"[\s,]+", raw or "") if s]
    if need_cn:
        if not (is_ip(cn) or DNSNAME_RE.match(cn)) or len(cn) > 64:
            raise Invalid("common name must be a hostname, FQDN or IP (max 64 characters)")
        if cn not in sans:
            sans.insert(0, cn)  # browsers only look at SANs
    elif not sans:
        raise Invalid("list the names / IPs the appliance answers to (SANs) - they aren't copied from the CSR")
    if len(sans) > 50:
        raise Invalid("at most 50 SAN entries")
    san = []
    for s in sans:
        if is_ip(s):
            san.append("IP:" + str(ipaddress.ip_address(s)))
        elif DNSNAME_RE.match(s) and len(s) <= 253:
            san.append("DNS:" + s.lower())
        else:
            raise Invalid(f"'{s}' is not a valid hostname or IP")
    return cn, ", ".join(san), sans[0]


def validate_cert(p):
    """Appliance certificate request -> (payload for the firewall, human summary)."""
    mode = p.get("mode")
    if mode not in ("generate", "csr"):
        raise Invalid("mode must be generate or csr")
    caref = (p.get("caref") or "").strip()
    if not REFID_RE.match(caref):
        raise Invalid("pick a CA")
    cn, san, first = cert_names(p.get("cn"), p.get("san"), mode == "generate")
    days = str(p.get("days") or "397").strip()
    if not days.isdigit() or not 1 <= int(days) <= 3650:
        raise Invalid("lifetime must be 1 to 3650 days")
    use = p.get("use") or "server"
    if use not in CERT_USES:
        raise Invalid("bad certificate use")
    payload = {"mode": mode, "caref": caref, "days": int(days), "san": san, "eku": CERT_USES[use],
               "store": bool(p.get("store")), "descr": clean_text(p.get("descr")), "csr": "", "dn": {},
               "keytype": "", "keysize": 0, "pfx_pass": ""}
    if mode == "generate":
        kt = p.get("keytype") or "rsa2048"
        if kt not in KEY_TYPES:
            raise Invalid("bad key type")
        payload["keytype"], payload["keysize"] = KEY_TYPES[kt]
        dn = {"commonName": cn}
        for k, f in (("org", "organizationName"), ("ou", "organizationalUnitName"),
                     ("city", "localityName"), ("state", "stateOrProvinceName")):
            v = clean_text(p.get(k), 64)
            if v:
                dn[f] = v
        country = (p.get("country") or "").strip().upper()
        if country:
            if not re.match(r"^[A-Z]{2}$", country):
                raise Invalid("country is a 2-letter code like US")
            dn["countryName"] = country
        payload["dn"] = dn
        pw = p.get("pfx_pass") or ""
        if len(pw) > 128 or any(ord(c) < 32 for c in pw):
            raise Invalid("PFX password: up to 128 printable characters")
        payload["pfx_pass"] = pw
        name = cn
    else:
        csr = (p.get("csr") or "").strip().replace("\r", "")
        if len(csr) > 20000 or not CSR_RE.match(csr):
            raise Invalid("paste the whole CSR, from -----BEGIN CERTIFICATE REQUEST----- to the END line")
        payload["csr"] = csr + "\n"
        name = first
    payload["descr"] = payload["descr"] or f"{name} (pfleet)"
    return payload, f"certificate {name} ({'signed CSR' if mode == 'csr' else 'new key'}, {days} days)"


# ---------------------------------------------------------------- settings --

DEFAULTS = {
    # alerts
    "alert_email": "", "smtp_host": "", "smtp_port": "587", "smtp_security": "starttls",
    "smtp_user": "", "smtp_pass": "", "smtp_from": "",
    "webhook_url": "", "webhook_format": "json",
    "alert_after_min": "3", "disk_pct": "90", "cert_days": "30", "alert_drift": "1",
    "cert_ignore": "[]",
    # changes
    "guard_sec": "90", "staged": "1",
    # backups
    "keep_all_days": "30", "keep_monthly": "12", "offsite_target": "", "offsite_age": "",
    # logs
    "log_days": "14", "log_pass": "0",
}
SECRET_KEYS = ("smtp_pass",)
NUM_KEYS = {"smtp_port": (1, 65535), "alert_after_min": (1, 1440), "disk_pct": (50, 100),
            "cert_days": (1, 365), "keep_all_days": (1, 3650), "keep_monthly": (0, 600),
            "log_days": (0, 3650), "guard_sec": (0, 180)}
EMAIL_RE = re.compile(r"^[^@\s,;<>\"']+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$")
OFFSITE_LOCAL_RE = re.compile(r"^/(?!.*\.\.)[\w./ -]{0,250}$")
OFFSITE_SSH_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}@[A-Za-z0-9][A-Za-z0-9.\-]{0,252}:(?!.*\.\.)[\w./-]{1,250}$")
AGE_RE = re.compile(r"^age1[0-9a-z]{58}$")


def validate_settings(p):
    """Return the dict of settings to write (only keys that were sent)."""
    out = {}
    for k, v in p.items():
        if k not in DEFAULTS or k == "cert_ignore":
            continue
        v = clean_text(v, 500)
        if k in NUM_KEYS:
            lo, hi = NUM_KEYS[k]
            if not v.isdigit() or not lo <= int(v) <= hi:
                raise Invalid(f"{k.replace('_', ' ')} must be a number from {lo} to {hi}")
            if k == "guard_sec" and 0 < int(v) < 30:
                raise Invalid("rollback timer must be 0 (off) or 30 to 180 seconds")
        elif k in ("alert_drift", "log_pass", "staged"):
            v = "1" if v in ("1", "true", "True", "on") else "0"
        elif k == "smtp_security" and v not in ("starttls", "ssl", "none"):
            raise Invalid("SMTP security must be starttls, ssl or none")
        elif k == "webhook_format" and v not in ("json", "plain"):
            raise Invalid("webhook format must be json or plain")
        elif k == "alert_email" and v:
            v = ", ".join(e for e in re.split(r"[\s,;]+", v) if e)
            if not all(EMAIL_RE.match(e) for e in v.split(", ")):
                raise Invalid("alert email: one or more addresses, comma separated")
        elif k == "smtp_from" and v and not EMAIL_RE.match(v):
            raise Invalid("'from' must be an email address")
        elif k == "smtp_host" and v and not HOST_RE.match(v):
            raise Invalid("SMTP server must be a hostname or IP")
        elif k == "webhook_url" and v and not re.match(r"^https?://[^\s\"'<>]+$", v):
            raise Invalid("webhook URL must start with http:// or https://")
        elif k == "offsite_target" and v and not (OFFSITE_LOCAL_RE.match(v) or OFFSITE_SSH_RE.match(v)):
            raise Invalid("off-site target: an absolute folder like /mnt/nas/pfleet, or user@host:/path")
        elif k == "offsite_age" and v and not AGE_RE.match(v):
            raise Invalid("age recipient must look like age1... (from age-keygen)")
        elif k == "smtp_pass" and not v:
            continue  # blank = keep the saved password
        out[k] = v
    if p.get("smtp_pass_clear"):
        out["smtp_pass"] = ""
    return out


class Settings:
    def __init__(self, db):
        self.db = db
        self._cache, self._ts = None, 0
        self.lock = threading.Lock()

    def all(self):
        with self.lock:
            if self._cache is None or time.time() - self._ts > 5:
                s = dict(DEFAULTS)
                s.update({r["k"]: r["v"] for r in self.db.q("SELECT k, v FROM settings")})
                self._cache, self._ts = s, time.time()
            return dict(self._cache)

    def num(self, k):
        lo, hi = NUM_KEYS[k]
        try:
            return min(hi, max(lo, int(self.all()[k])))
        except ValueError:
            return int(DEFAULTS[k])

    def set_many(self, d):
        for k, v in d.items():
            self.db.x("INSERT INTO settings(k, v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
        with self.lock:
            self._cache = None

    def public(self):
        s = self.all()
        for k in SECRET_KEYS:
            s[k + "_set"] = bool(s[k])
            s[k] = ""
        s["cert_ignore"] = sorted(self.cert_ignored())
        return s

    def cert_ignored(self):
        try:
            return set(json.loads(self.all()["cert_ignore"] or "[]"))
        except ValueError:
            return set()


# ================================================================= pfSense ==
# PHP run on the firewall through `php -q` on stdin. Output follows a marker so
# PHP notices printed before it don't break JSON parsing.

PHP_HEAD = r"""<?php
error_reporting(E_ERROR);
require_once("config.inc"); require_once("util.inc"); require_once("filter.inc"); require_once("gwlb.inc");
function out($o) { echo "\n@@PFLEET@@" . json_encode($o) . "\n"; exit(0); }
if (!function_exists('config_get_path')) out(['ok'=>false,'error'=>'pfSense too old (needs Plus 23.01+ / CE 2.7+)']);
$P = json_decode(base64_decode('%s'), true);
function need_writable() {
  $f = '/cf/conf/config.xml';
  if (!is_writable($f)) out(['ok'=>false, 'error'=>"cannot write $f as SSH user '" . trim(exec('/usr/bin/id -un')) . "' - use admin or a sudo user (see Settings), or check disk space / read-only filesystem"]);
}
"""

# Rollback timer ("guard"). Before a rule or alias change is saved, the firewall starts a detached
# process holding the old sections. Unless pfleet reconnects and confirms in time, it puts them back.
# Runs entirely on the firewall, so it works when the change has cut pfleet off.
# <id>.pending is claimed with rename(), so confirm and rollback can never both win.
PHP_GUARD = r"""
define('PFG', '/var/db/pfleet');
function guard_sections() {
  $o = [];
  foreach (['aliases/alias', 'filter/rule', 'filter/separator'] as $p) $o[$p] = config_get_path($p);
  return $o;
}
$GUARD = $P['guard'] ?? null;
if ($GUARD) {
  if (!preg_match('/^[0-9a-f]{16}$/', $GUARD['id'])) out(['ok'=>false, 'error'=>'bad guard id']);
  $GUARD['before'] = guard_sections();
}
$ROLLBACK = <<<'ROLLBACK'
<?php
error_reporting(E_ERROR); set_time_limit(0);
$b = '@BASE@'; $sec = @SEC@; $armed = time();
touch("$b.armed");
while (true) {
  sleep(1); clearstatcache();
  if (!file_exists("$b.pending")) exit;
  $t = file_exists("$b.after") ? filemtime("$b.after") : 0;
  if (file_exists("$b.now") && ($t || time() - $armed > 30)) break;
  if (time() >= ($t ? $t + $sec : $armed + $sec + 120)) break;
}
if (!@rename("$b.pending", "$b.rolling")) exit;
require_once("config.inc"); require_once("util.inc"); require_once("filter.inc");
$old = unserialize(file_get_contents("$b.rolling"), ['allowed_classes'=>false]);
$new = file_exists("$b.after") ? unserialize(file_get_contents("$b.after"), ['allowed_classes'=>false]) : null;
$note = '';
foreach ((array)$old as $p => $v) {
  if (is_array($new) && $new[$p] === $v) continue;
  if (is_array($new) && config_get_path($p) !== $new[$p]) $note = 'another edit made in the meantime was dropped too (see Config History)';
  if ($v === null) config_del_path($p); else config_set_path($p, $v);
}
$w = is_array($old) ? write_config('pfleet: rolled back unconfirmed change') : false;
if ($w !== false && $w !== -1) exec('/etc/rc.filter_configure_sync');
file_put_contents("$b.result", json_encode(['state'=>($w !== false && $w !== -1) ? 'rolled_back' : 'failed', 'note'=>$note]));
foreach (['rolling', 'after', 'armed', 'now', 'php'] as $x) @unlink("$b.$x");
ROLLBACK;
function guard_arm() {
  global $GUARD, $ROLLBACK;
  if (!$GUARD) return;
  $no = function($why) { out(['ok'=>false, 'error'=>"$why - no change made"]); };
  if (!is_dir(PFG)) @mkdir(PFG, 0700, true);
  if (!@chmod(PFG, 0700)) $no('cannot create ' . PFG . ' for the rollback timer');
  foreach ((array)glob(PFG . '/*') as $f) {
    $age = time() - filemtime($f);
    if ($age < 900 && preg_match('/\.(pending|rolling)$/', $f)) $no('an earlier change here is still waiting to be confirmed or rolled back, try again in a few minutes');
    if ($age > 86400) @unlink($f);
  }
  $b = PFG . '/' . $GUARD['id'];
  umask(077);
  $code = str_replace(['@BASE@', '@SEC@'], [$b, (string)(int)$GUARD['seconds']], $ROLLBACK);
  if (!file_put_contents("$b.php", $code) || !file_put_contents("$b.pending", serialize($GUARD['before'])))
    $no('cannot write the rollback timer files');
  exec("/usr/sbin/daemon -f /usr/local/bin/php -q $b.php");
  for ($i = 0; $i < 50 && !file_exists("$b.armed"); $i++) { usleep(100000); clearstatcache(); }
  if (!file_exists("$b.armed")) { @unlink("$b.pending"); $no('the rollback timer did not start'); }
}
function save_or_fail($msg) {
  global $GUARD;
  guard_arm();
  $w = write_config($msg);
  if ($w === -1 || $w === false) {
    if ($GUARD) @unlink(PFG . "/{$GUARD['id']}.pending");
    out(['ok'=>false, 'error'=>'write_config failed - change NOT saved or applied']);
  }
}
function apply_filter() {
  global $GUARD;
  if (!$GUARD) { filter_configure(); return; }
  $b = PFG . '/' . $GUARD['id'];
  $after = serialize(guard_sections());
  exec('/etc/rc.filter_configure_sync');  // waits for the reload, so the check below tests the new rules
  file_put_contents("$b.tmp", $after); rename("$b.tmp", "$b.after");  // starts the countdown
}
"""

PHP = {}

PHP["health"] = r"""
$o = ['ok'=>true];
$o['version'] = trim(@file_get_contents('/etc/version'));
$o['hostname'] = config_get_path('system/hostname') . '.' . config_get_path('system/domain');
if (preg_match('/sec = (\d+)/', exec('/sbin/sysctl -n kern.boottime'), $m)) $o['uptime'] = time() - (int)$m[1];
$o['load'] = sys_getloadavg();
$o['ncpu'] = (int)exec('/sbin/sysctl -n hw.ncpu');
$tot = (int)exec('/sbin/sysctl -n vm.stats.vm.v_page_count');
$free = (int)exec('/sbin/sysctl -n vm.stats.vm.v_free_count') + (int)exec('/sbin/sysctl -n vm.stats.vm.v_inactive_count');
$o['mem_pct'] = $tot ? round(100 * (1 - $free / $tot), 1) : null;
$dt = @disk_total_space('/'); $o['disk_pct'] = $dt ? round(100 * (1 - disk_free_space('/') / $dt), 1) : null;
$o['gateways'] = [];
if (function_exists('return_gateways_status')) {
  foreach ((array)return_gateways_status(true) as $n => $g)
    $o['gateways'][] = ['name'=>$n, 'status'=>$g['status'] ?? '', 'loss'=>$g['loss'] ?? '', 'delay'=>$g['delay'] ?? ''];
}
$o['ifaces'] = [];
foreach ((array)config_get_path('interfaces', []) as $k => $v) $o['ifaces'][$k] = $v['descr'] ?? strtoupper($k);
$o['aliases'] = count((array)config_get_path('aliases/alias', []));
$o['rules'] = count((array)config_get_path('filter/rule', []));
$o['certs'] = [];
$gui = (string)config_get_path('system/webgui/ssl-certref', '');
foreach (['ca'=>'ca', 'cert'=>'cert'] as $sect => $kind) {
  foreach ((array)config_get_path($sect, []) as $c) {
    if (!is_array($c) || empty($c['crt'])) continue;
    $x = @openssl_x509_parse(base64_decode($c['crt']));
    if (!$x) continue;
    $o['certs'][] = ['refid'=>(string)($c['refid'] ?? ''), 'descr'=>(string)($c['descr'] ?? ''), 'kind'=>$kind, 'key'=>!empty($c['prv']),
                     'expires'=>(int)($x['validTo_time_t'] ?? 0), 'gui'=>($c['refid'] ?? '') === $gui && $gui !== ''];
    if (count($o['certs']) >= 200) break 2;
  }
}
out($o);
"""

PHP["updates"] = r"""
require_once("pkg-utils.inc");
$o = ['ok'=>true, 'system'=>null, 'packages'=>[]];
if (function_exists('get_system_pkg_version')) {
  $s = get_system_pkg_version(false, false);
  if (is_array($s)) $o['system'] = ['installed'=>(string)($s['installed_version'] ?? ''), 'available'=>(string)($s['version'] ?? ''),
                                    'update'=>($s['pkg_version_compare'] ?? '') === '<'];
}
exec('/usr/local/sbin/pkg-static version -vRl "<" 2>/dev/null', $lines);
foreach ((array)$lines as $l) {
  if (strpos($l, 'pfSense-pkg-') !== 0) continue;
  if (preg_match('/^(\S+?)-(\d\S*)\s+<.*remote has (\S+?)\)?$/', trim($l), $m))
    $o['packages'][] = ['name'=>substr($m[1], 12), 'installed'=>$m[2], 'available'=>$m[3]];
  else $o['packages'][] = ['name'=>trim($l), 'installed'=>'', 'available'=>''];
}
$r = ['missing'=>[], 'ikev1'=>[], 'ike_auto'=>[], 'pkgs'=>[], 'dhcp_ifs'=>0];
foreach (['config_get_path', 'config_set_path', 'config_del_path', 'write_config', 'filter_configure'] as $f)
  if (!function_exists($f)) $r['missing'][] = $f;
foreach (['/etc/rc.filter_configure_sync', '/usr/sbin/daemon'] as $f) if (!file_exists($f)) $r['missing'][] = $f;
$r['dhcp'] = config_get_path('dhcpbackend') === 'kea' ? 'kea' : 'isc';  // same default as pfSense
foreach (['dhcpd', 'dhcpdv6'] as $d)
  foreach ((array)config_get_path($d, []) as $v) if (is_array($v) && isset($v['enable'])) $r['dhcp_ifs']++;
foreach ((array)config_get_path('ipsec/phase1', []) as $p1) {
  if (!is_array($p1) || isset($p1['disabled'])) continue;
  $n = (string)(($p1['descr'] ?? '') ?: ($p1['remote-gateway'] ?? 'mobile clients'));
  if (($p1['iketype'] ?? '') === 'ikev1') $r['ikev1'][] = $n;
  if (($p1['iketype'] ?? '') === 'auto') $r['ike_auto'][] = $n;
}
$t = config_get_path('diag/ipv6nat');
$r['ipv6nat'] = is_array($t) && isset($t['enable']);
$r['nexus'] = file_exists('/var/run/pfnet-controller.sock');
foreach ((array)config_get_path('installedpackages/package', []) as $p) if (is_array($p) && !empty($p['name'])) $r['pkgs'][] = (string)$p['name'];
$r['free_mb'] = (int)(@disk_free_space('/') / 1048576);
$o['ready'] = $r;
out($o);
"""

# Read-only look at the Nexus API over its local socket. Reports status and field names, never values.
PHP["nexus_probe"] = r"""
$sock = '/var/run/pfnet-controller.sock';
if (!file_exists($sock)) out(['ok'=>true, 'socket'=>false, 'calls'=>[]]);
if (!function_exists('curl_init')) out(['ok'=>false, 'error'=>'PHP curl is missing on this firewall']);
$calls = []; $match = null;
foreach (['/system/status', '/system/gateways/status', '/system/config/dirty', '/aliases', '/firewall/rules/interface',
          '/system/package/installed', '/system/certificates', '/mim/device/identity'] as $path) {
  $c = curl_init('http://unix/api' . $path);
  curl_setopt_array($c, [CURLOPT_UNIX_SOCKET_PATH=>$sock, CURLOPT_RETURNTRANSFER=>true, CURLOPT_CONNECTTIMEOUT=>5, CURLOPT_TIMEOUT=>10]);
  $body = curl_exec($c); $j = is_string($body) ? json_decode($body, true) : null;
  $e = ['path'=>$path, 'code'=>(int)curl_getinfo($c, CURLINFO_HTTP_CODE), 'ms'=>(int)(1000 * curl_getinfo($c, CURLINFO_TOTAL_TIME)),
        'error'=>curl_error($c), 'json'=>is_array($j), 'fields'=>[]];
  if (is_array($j)) $e['fields'] = array_slice(array_map('strval', array_keys(isset($j[0]) && is_array($j[0]) ? $j[0] : $j)), 0, 40);
  if ($path === '/aliases' && $e['code'] === 200 && is_array($j)) {
    $api = array_column((array)($j['aliases'] ?? []), 'name'); $cfg = array_column((array)config_get_path('aliases/alias', []), 'name');
    sort($api); sort($cfg); $match = $api === $cfg;
  }
  $calls[] = $e;
}
out(['ok'=>true, 'socket'=>true, 'calls'=>$calls, 'aliases_match'=>$match]);
"""

PHP["guard_confirm"] = r"""
$b = PFG . '/' . $P['id'];
if (!preg_match('/^[0-9a-f]{16}$/', $P['id'])) out(['ok'=>false, 'error'=>'bad guard id']);
if (file_exists("$b.confirmed")) out(['ok'=>true]);
if (!file_exists("$b.pending")) out(['ok'=>false, 'error'=>'the rollback timer already ran']);
if (file_exists('/tmp/rules.debug')) {
  exec('/sbin/pfctl -nf /tmp/rules.debug 2>&1', $l, $rc);
  if ($rc !== 0) { touch("$b.now"); out(['ok'=>false, 'error'=>'pfSense could not load the new ruleset: ' . substr(implode(' ', $l), 0, 200)]); }
}
if (!@rename("$b.pending", "$b.confirmed")) out(['ok'=>false, 'error'=>'the rollback timer already ran']);
foreach (['after', 'armed', 'php'] as $x) @unlink("$b.$x");
out(['ok'=>true]);
"""

# pfleet has given up on a change: say what happened to it, and roll back now rather than at the deadline.
PHP["guard_abort"] = r"""
$b = PFG . '/' . $P['id'];
if (!preg_match('/^[0-9a-f]{16}$/', $P['id'])) out(['ok'=>false, 'error'=>'bad guard id']);
if (file_exists("$b.result")) out(['ok'=>true] + (array)json_decode(file_get_contents("$b.result"), true));
if (file_exists("$b.confirmed")) out(['ok'=>true, 'state'=>'confirmed']);
if (file_exists("$b.pending")) { touch("$b.now"); out(['ok'=>true, 'state'=>'pending']); }
out(['ok'=>true, 'state'=>file_exists("$b.rolling") ? 'pending' : 'none']);
"""

PHP["alias"] = r"""
need_writable();
$aliases = config_get_path('aliases/alias', []); if (!is_array($aliases)) $aliases = [];
$idx = null;
foreach ($aliases as $i => $a) if (($a['name'] ?? '') === $P['name']) { $idx = $i; break; }
foreach ((array)config_get_path('interfaces', []) as $k => $v)
  if (strcasecmp($k, $P['name']) == 0 || strcasecmp($v['descr'] ?? '', $P['name']) == 0)
    out(['ok'=>false, 'error'=>"name clashes with interface $k"]);
$before = null;
if ($idx !== null) {
  $before = ['type'=>$aliases[$idx]['type'] ?? '',
             'entries'=>preg_split('/\s+/', trim($aliases[$idx]['address'] ?? ''), -1, PREG_SPLIT_NO_EMPTY),
             'descr'=>$aliases[$idx]['descr'] ?? ''];
  if ($before['type'] !== $P['type']) out(['ok'=>false, 'error'=>"alias exists with type {$before['type']}"]);
}
if (!empty($P['create_only']) && $before !== null) out(['ok'=>false, 'error'=>'alias exists again - not restoring over it']);
if (($P['expect'] ?? null) !== null && ($before === null || $before['entries'] !== $P['expect']))
  out(['ok'=>false, 'error'=>'alias was changed after pfleet set it - not undoing']);
$after = ['type'=>$P['type'], 'entries'=>$P['entries']];
$changed = $before === null || $before['entries'] !== $P['entries'] || ($aliases[$idx]['descr'] ?? '') !== $P['descr'];
$action = $before === null ? 'create' : ($changed ? 'update' : 'none');
if ($P['dry'] || !$changed) out(['ok'=>true, 'action'=>$action, 'before'=>$before, 'after'=>$after]);
$entry = ['name'=>$P['name'], 'type'=>$P['type'], 'address'=>implode(' ', $P['entries']),
          'descr'=>$P['descr'], 'detail'=>implode('||', array_fill(0, count($P['entries']), 'pfleet'))];
if ($idx === null) $aliases[] = $entry; else $aliases[$idx] = array_merge($aliases[$idx], $entry);
config_set_path('aliases/alias', $aliases);
save_or_fail("pfleet: $action alias {$P['name']}");
apply_filter();
out(['ok'=>true, 'action'=>$action, 'applied'=>true, 'before'=>$before, 'after'=>$after]);
"""

PHP["rule"] = r"""
need_writable();
$if = $P['interface'];
if (!config_get_path("interfaces/$if")) out(['ok'=>false, 'error'=>"no interface '$if' here"]);
$names = [];
foreach ((array)config_get_path('aliases/alias', []) as $a) $names[] = $a['name'] ?? '';
foreach ($P['need_aliases'] as $n) if (!in_array($n, $names, true)) out(['ok'=>false, 'error'=>"alias '$n' missing here - push it first"]);
$rules = config_get_path('filter/rule', []); if (!is_array($rules)) $rules = [];
$trackers = [];
foreach ($rules as $r) {
  $trackers[$r['tracker'] ?? ''] = true;
  if (($r['interface'] ?? '') === $if && empty($r['floating']) && ($r['descr'] ?? '') === $P['descr'])
    out(['ok'=>true, 'action'=>'none', 'note'=>'a rule with this description already exists on ' . $if]);
}
$tr = (int)microtime(true); while (isset($trackers[(string)$tr])) $tr++;
$rule = ['type'=>$P['action'], 'interface'=>$if, 'ipprotocol'=>$P['ipproto'], 'tracker'=>(string)$tr,
         'descr'=>$P['descr'], 'created'=>['time'=>(string)time(), 'username'=>'pfleet']];
if ($P['proto'] !== 'any') $rule['protocol'] = $P['proto'];
$rule['source'] = $P['src'] === 'any' ? ['any'=>''] : ['address'=>$P['src']];
$rule['destination'] = $P['dst'] === 'any' ? ['any'=>''] : ['address'=>$P['dst']];
if ($P['dport'] !== '') $rule['destination']['port'] = $P['dport'];
$pos = count($rules);
foreach ($rules as $i => $r) if (($r['interface'] ?? '') === $if && empty($r['floating'])) { $pos = $i; break; }
if ($P['dry']) out(['ok'=>true, 'action'=>'create', 'note'=>"would be added at the top of $if"]);
array_splice($rules, $pos, 0, [$rule]);
config_set_path('filter/rule', $rules);
$seps = config_get_path("filter/separator/$if", []);
if (is_array($seps) && $seps) {
  foreach ($seps as $k => $s)
    if (isset($s['row'][0]) && preg_match('/^fr(\d+)$/', $s['row'][0], $m)) $seps[$k]['row'][0] = 'fr' . ($m[1] + 1);
  config_set_path("filter/separator/$if", $seps);
}
save_or_fail("pfleet: add rule {$P['descr']}");
apply_filter();
out(['ok'=>true, 'action'=>'create', 'applied'=>true, 'tracker'=>(string)$tr, 'note'=>"added at the top of $if"]);
"""

PHP["alias_delete"] = r"""
need_writable();
$aliases = config_get_path('aliases/alias', []); if (!is_array($aliases)) $aliases = [];
$idx = null;
foreach ($aliases as $i => $a) if (($a['name'] ?? '') === $P['name']) { $idx = $i; break; }
if ($idx === null) out(['ok'=>true, 'action'=>'none', 'note'=>'no such alias here']);
$cur = preg_split('/\s+/', trim($aliases[$idx]['address'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
if (($P['expect'] ?? null) !== null && $cur !== $P['expect'])
  out(['ok'=>false, 'error'=>'alias was changed after pfleet set it - not deleting']);
$n = $P['name']; $used = [];
$has = function($v) use ($n) { return is_string($v) && in_array($n, preg_split('/[\s,]+/', $v), true); };
foreach (['filter/rule'=>'rule', 'nat/rule'=>'port forward', 'nat/outbound/rule'=>'outbound NAT'] as $path => $what) {
  foreach ((array)config_get_path($path, []) as $r) {
    if (!is_array($r)) continue;
    $hit = $has($r['target'] ?? null) || $has($r['local-port'] ?? null);
    foreach (['source', 'destination'] as $side)
      foreach (['address', 'port', 'network'] as $f)
        if (isset($r[$side]) && is_array($r[$side]) && $has($r[$side][$f] ?? null)) $hit = true;
    if ($hit) $used[] = "$what '" . ($r['descr'] ?? '') . "'";
  }
}
foreach ($aliases as $i => $a) if ($i !== $idx && $has($a['address'] ?? null)) $used[] = "alias " . ($a['name'] ?? '');
if ($used) out(['ok'=>false, 'error'=>'still used by ' . implode(', ', array_slice(array_unique($used), 0, 5))]);
$before = ['type'=>$aliases[$idx]['type'] ?? '', 'entries'=>$cur, 'descr'=>$aliases[$idx]['descr'] ?? ''];
if ($P['dry']) out(['ok'=>true, 'action'=>'delete', 'before'=>$before]);
array_splice($aliases, $idx, 1);
config_set_path('aliases/alias', $aliases);
save_or_fail("pfleet: delete alias $n");
apply_filter();
out(['ok'=>true, 'action'=>'delete', 'applied'=>true, 'before'=>$before]);
"""

PHP["rule_delete"] = r"""
need_writable();
$if = $P['interface'];
$rules = config_get_path('filter/rule', []); if (!is_array($rules)) $rules = [];
$idx = null; $pos = 0; $k = 0; $found = 0;
foreach ($rules as $i => $r) {
  if (($r['interface'] ?? '') !== $if || !empty($r['floating'])) continue;
  $match = ($P['tracker'] ?? '') !== '' ? (string)($r['tracker'] ?? '') === $P['tracker'] : ($r['descr'] ?? '') === $P['descr'];
  if ($match) { if ($idx === null) { $idx = $i; $pos = $k; } $found++; }
  $k++;
}
if ($idx === null) out(['ok'=>true, 'action'=>'none', 'note'=>"no matching rule on $if"]);
if ($found > 1) out(['ok'=>false, 'error'=>"$found rules on $if match - delete by hand"]);
if ($P['dry']) out(['ok'=>true, 'action'=>'delete', 'note'=>"would remove rule #" . ($pos + 1) . " on $if"]);
$removed = $rules[$idx];
array_splice($rules, $idx, 1);
config_set_path('filter/rule', $rules);
$seps = config_get_path("filter/separator/$if", []);
if (is_array($seps) && $seps) {
  foreach ($seps as $sk => $sep)
    if (isset($sep['row'][0]) && preg_match('/^fr(\d+)$/', $sep['row'][0], $m) && (int)$m[1] > $pos) $seps[$sk]['row'][0] = 'fr' . ((int)$m[1] - 1);
  config_set_path("filter/separator/$if", $seps);
}
save_or_fail("pfleet: delete rule {$P['descr']}");
apply_filter();
out(['ok'=>true, 'action'=>'delete', 'applied'=>true, 'rule'=>$removed, 'pos'=>$pos, 'note'=>"removed rule #" . ($pos + 1) . " on $if"]);
"""

PHP["rule_restore"] = r"""
need_writable();
$if = $P['interface']; $new = $P['rule'];
if (!is_array($new) || ($new['interface'] ?? '') !== $if) out(['ok'=>false, 'error'=>'bad rule data']);
if (!config_get_path("interfaces/$if")) out(['ok'=>false, 'error'=>"no interface '$if' here"]);
$rules = config_get_path('filter/rule', []); if (!is_array($rules)) $rules = [];
foreach ($rules as $r)
  if (($new['tracker'] ?? '') !== '' && (string)($r['tracker'] ?? '') === (string)$new['tracker'])
    out(['ok'=>true, 'action'=>'none', 'note'=>'rule is already there']);
$at = null; $k = 0; $last = null;
foreach ($rules as $i => $r) {
  if (($r['interface'] ?? '') !== $if || !empty($r['floating'])) continue;
  if ($k == (int)$P['pos']) { $at = $i; break; }
  $k++; $last = $i;
}
$pos = $at === null ? $k : (int)$P['pos'];
if ($at === null) $at = $last === null ? count($rules) : $last + 1;
if ($P['dry']) out(['ok'=>true, 'action'=>'create', 'note'=>"would put the rule back at #" . ($pos + 1) . " on $if"]);
array_splice($rules, $at, 0, [$new]);
config_set_path('filter/rule', $rules);
$seps = config_get_path("filter/separator/$if", []);
if (is_array($seps) && $seps) {
  foreach ($seps as $sk => $sep)
    if (isset($sep['row'][0]) && preg_match('/^fr(\d+)$/', $sep['row'][0], $m) && (int)$m[1] >= $pos) $seps[$sk]['row'][0] = 'fr' . ((int)$m[1] + 1);
  config_set_path("filter/separator/$if", $seps);
}
save_or_fail("pfleet: restore rule " . ($new['descr'] ?? ''));
apply_filter();
out(['ok'=>true, 'action'=>'create', 'applied'=>true, 'note'=>"put back at #" . ($pos + 1) . " on $if"]);
"""

# Issue a certificate from one of the firewall's internal CAs: either make a new key + CSR here,
# or sign a CSR the appliance generated. SANs come from pfleet (validated), never from the CSR.
PHP["cert_sign"] = r"""
$cas = config_get_path('ca', []); if (!is_array($cas)) $cas = [];
$ci = null;
foreach ($cas as $i => $c) if (is_array($c) && ($c['refid'] ?? '') === $P['caref']) { $ci = $i; break; }
if ($ci === null) out(['ok'=>false, 'error'=>'that CA is not on this firewall']);
$ca = $cas[$ci];
if (empty($ca['prv'])) out(['ok'=>false, 'error'=>"CA '" . ($ca['descr'] ?? '') . "' has no private key here, so it can't sign"]);
$cacrt = base64_decode($ca['crt']); $cakey = base64_decode($ca['prv']);
$cx = @openssl_x509_parse($cacrt);
if (!$cx) out(['ok'=>false, 'error'=>'CA certificate is unreadable']);
$until = time() + $P['days'] * 86400;
if ($until > (int)$cx['validTo_time_t'])
  out(['ok'=>false, 'error'=>'lifetime runs past the CA expiry (' . date('Y-m-d', (int)$cx['validTo_time_t']) . ') - shorten it']);
$chain = [$cacrt]; $ref = (string)($ca['caref'] ?? ''); $n = 0;
while ($ref !== '' && $n++ < 8) {
  $up = null; foreach ($cas as $c) if (is_array($c) && ($c['refid'] ?? '') === $ref) { $up = $c; break; }
  if (!$up) break;
  $chain[] = base64_decode($up['crt']); $ref = (string)($up['caref'] ?? '');
}
$gen = $P['mode'] === 'generate';
if ($gen) $rsa = $P['keytype'] === 'rsa';
else {
  $pub = @openssl_csr_get_public_key($P['csr']);
  if (!$pub) out(['ok'=>false, 'error'=>'that is not a valid CSR']);
  $det = openssl_pkey_get_details($pub);
  $rsa = ($det['type'] ?? -1) === OPENSSL_KEYTYPE_RSA;
  if ($rsa && ($det['bits'] ?? 0) < 2048) out(['ok'=>false, 'error'=>'CSR key is RSA ' . $det['bits'] . ' bits - 2048 is the minimum']);
}
$cnf = tempnam('/tmp', 'pfleet');
register_shutdown_function(function() use ($cnf) { @unlink($cnf); });
file_put_contents($cnf, "[ req ]\ndistinguished_name = dn\n[ dn ]\n[ ext ]\nbasicConstraints = critical, CA:FALSE\n"
  . "keyUsage = critical, digitalSignature" . ($rsa ? ", keyEncipherment" : "") . "\n"
  . "extendedKeyUsage = {$P['eku']}\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid, issuer\n"
  . "subjectAltName = {$P['san']}\n");
$opt = ['config'=>$cnf, 'digest_alg'=>'sha256', 'x509_extensions'=>'ext'];
$key = null; $prv = '';
if ($gen) {
  $ko = ['config'=>$cnf];
  if ($rsa) $ko += ['private_key_type'=>OPENSSL_KEYTYPE_RSA, 'private_key_bits'=>(int)$P['keysize']];
  else $ko += ['private_key_type'=>OPENSSL_KEYTYPE_EC, 'curve_name'=>$P['keysize']];
  $key = openssl_pkey_new($ko);
  if (!$key) out(['ok'=>false, 'error'=>'key generation failed: ' . openssl_error_string()]);
  openssl_pkey_export($key, $prv, null, ['config'=>$cnf]);
  $csr = openssl_csr_new($P['dn'], $key, $opt);
  if (!$csr) out(['ok'=>false, 'error'=>'CSR generation failed: ' . openssl_error_string()]);
} else $csr = $P['csr'];
$random = !empty($ca['randomserial']);
$serial = $random ? random_int(1, PHP_INT_MAX) : (int)($ca['serial'] ?? 0) + 1;
$write = $P['store'] || !$random;
if ($write) need_writable();
$crt = openssl_csr_sign($csr, $cacrt, $cakey, (int)$P['days'], $opt, $serial);
if (!$crt) out(['ok'=>false, 'error'=>'signing failed: ' . openssl_error_string()]);
openssl_x509_export($crt, $pem);
$x = openssl_x509_parse($pem);
$o = ['ok'=>true, 'action'=>'create', 'cert'=>$pem, 'key'=>$prv, 'chain'=>implode('', $chain), 'pfx'=>'',
      'serial'=>(string)$serial, 'subject'=>(string)($x['name'] ?? ''), 'expires'=>(int)($x['validTo_time_t'] ?? 0),
      'ca'=>(string)($ca['descr'] ?? ''), 'refid'=>''];
if ($gen && $P['pfx_pass'] !== '') {
  if (openssl_pkcs12_export($pem, $p12, $key, $P['pfx_pass'], ['extracerts'=>$chain, 'friendly_name'=>$P['dn']['commonName']]))
    $o['pfx'] = base64_encode($p12);
  else $o['note'] = 'PFX export failed: ' . openssl_error_string();
}
if ($write) {
  if (!$random) { $cas[$ci]['serial'] = (string)$serial; config_set_path('ca', $cas); }
  if ($P['store']) {
    $certs = config_get_path('cert', []); if (!is_array($certs)) $certs = [];
    $o['refid'] = uniqid();
    $e = ['refid'=>$o['refid'], 'descr'=>$P['descr'], 'type'=>'server', 'caref'=>$P['caref'], 'crt'=>base64_encode($pem)];
    if ($prv !== '') $e['prv'] = base64_encode($prv);
    $certs[] = $e;
    config_set_path('cert', $certs);
  }
  save_or_fail("pfleet: issue certificate {$P['descr']}");
  $o['applied'] = true;
}
out($o);
"""


class SSH:
    def __init__(self, data_dir):
        self.key = os.path.join(data_dir, "id_ed25519")
        self.known = os.path.join(data_dir, "known_hosts")
        if not os.path.exists(self.key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "pfleet",
                            "-f", self.key], check=True)

    def pubkey(self):
        with open(self.key + ".pub") as f:
            return f.read().strip()

    def run(self, fw, remote_cmd, stdin=None, timeout=60):
        # admin/root are uid 0 on pfSense; any other user needs the sudo package
        # (NOPASSWD for /usr/local/bin/php and /bin/cat). -n fails fast, never prompts.
        if (fw["user"] or "admin") not in ("admin", "root"):
            remote_cmd = "/usr/local/bin/sudo -n " + remote_cmd
        cmd = ["ssh", "-i", self.key, "-p", str(fw["port"] or 22),
               "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=8",
               "-o", "ControlMaster=no", "-o", "ControlPath=none",  # confirming a change needs a new connection
               "-o", "ServerAliveInterval=10", "-o", "StrictHostKeyChecking=accept-new",
               "-o", f"UserKnownHostsFile={self.known}", "-o", "LogLevel=ERROR",
               "--", f'{fw["user"] or "admin"}@{fw["host"]}', remote_cmd]
        try:
            p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 255, b"", b"timed out"
        return p.returncode, p.stdout, p.stderr

    def call(self, fw, kind, payload, timeout=120):
        script = PHP_HEAD % base64.b64encode(json.dumps(payload).encode()).decode() + PHP_GUARD + PHP[kind]
        rc, out, err = self.run(fw, "/usr/local/bin/php -q", stdin=script.encode(), timeout=timeout)
        text = out.decode("utf-8", "replace")
        if "@@PFLEET@@" not in text:
            msg = (err.decode("utf-8", "replace").strip() or text.strip() or f"ssh exit {rc}")
            raise RuntimeError(msg.splitlines()[-1][:300])
        return json.loads(text.rsplit("@@PFLEET@@", 1)[1].strip().splitlines()[0])

    def config_xml(self, fw):
        rc, out, err = self.run(fw, "/bin/cat /conf/config.xml", timeout=90)
        if rc != 0 or b"<pfsense" not in out[:4000]:
            msg = err.decode("utf-8", "replace").strip() or f"ssh exit {rc}"
            raise RuntimeError(msg.splitlines()[-1][:300])
        return out

    def copy_out(self, src, target, sub, fname):
        """Copy a local file to user@host:/path/<sub>/<fname> with pfleet's key.
        target/sub/fname are validated to letters, digits and ./_- so nothing needs quoting."""
        userhost, _, rpath = target.partition(":")
        rdir = rpath.rstrip("/") + "/" + sub
        opts = ["-i", self.key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10",
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={self.known}",
                "-o", "LogLevel=ERROR"]
        for cmd in (["ssh", *opts, "--", userhost, "mkdir -p " + shlex.quote(rdir)],
                    ["scp", "-q", *opts, "--", src, f"{userhost}:{rdir}/{fname}"]):
            try:
                p = subprocess.run(cmd, capture_output=True, timeout=120)
            except subprocess.TimeoutExpired:
                raise RuntimeError("timed out copying to " + userhost)
            if p.returncode:
                msg = p.stderr.decode("utf-8", "replace").strip() or f"exit {p.returncode}"
                raise RuntimeError(msg.splitlines()[-1][:300])


class DemoSSH:
    """Pretend fleet. The firewall whose name ends in -down is always unreachable."""

    def __init__(self):
        self.state = {}
        self.lock = threading.Lock()

    def pubkey(self):
        return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoDemoDemoDemoDemoDemoDemoDemoDemo pfleet"

    def copy_out(self, src, target, sub, fname):
        raise RuntimeError("ssh off-site targets are disabled in demo mode - use a local folder")

    def _st(self, fw):
        return self.state.setdefault(fw["name"], {
            "aliases": {"Mgmt_Hosts": ("host", ["10.0.0.5", "10.0.0.6"])},
            "rules": ["Default allow LAN to any"],
            "ver": random.choice(["26.07.2-RELEASE", "25.07.1-RELEASE", "2.8.1-RELEASE"]),
            "boot": time.time() - random.randint(3600, 90 * 86400),
            "certs": [{"refid": "gui1", "descr": "webConfigurator default", "kind": "cert",
                       "expires": int(time.time() + random.choice([9, 21, 140, 300]) * 86400), "gui": True},
                      {"refid": "ca1", "descr": "OpenVPN CA", "kind": "ca", "key": True,
                       "expires": int(time.time() + random.randint(400, 3000) * 86400), "gui": False},
                      {"refid": "vpn1", "descr": "OpenVPN server", "kind": "cert",
                       "expires": int(time.time() + random.choice([45, 200, 700]) * 86400), "gui": False}],
        })

    def _reach(self, fw):
        time.sleep(random.uniform(0.1, 0.5))
        with self.lock:
            g = self._st(fw).get("guard")
            if g and g["state"] == "pending" and time.time() >= g["until"]:
                self._st(fw).update(aliases=dict(g["aliases"]), rules=list(g["rules"]))
                g.update(state="rolled_back", locked=False)
            if g and g["locked"]:
                raise RuntimeError(f"ssh: connect to host {fw['host']} port 22: Operation timed out")
        if fw["name"].endswith("-down"):
            raise RuntimeError(f"ssh: connect to host {fw['host']} port 22: Connection timed out")

    def config_xml(self, fw):
        self._reach(fw)
        with self.lock:
            st = self._st(fw)
            lines = ['<?xml version="1.0"?>', "<pfsense>", "\t<version>23.3</version>",
                     f"\t<system><hostname>{fw['name']}</hostname><domain>example.lan</domain></system>",
                     "\t<aliases>"]
            for n, (t, e) in st["aliases"].items():
                lines += ["\t\t<alias>", f"\t\t\t<name>{n}</name>", f"\t\t\t<type>{t}</type>",
                          f"\t\t\t<address>{' '.join(e)}</address>", "\t\t</alias>"]
            lines += ["\t</aliases>", "\t<filter>"]
            for r in st["rules"]:
                lines += ["\t\t<rule>", f"\t\t\t<descr>{r}</descr>", "\t\t</rule>"]
            lines += ["\t</filter>", "</pfsense>", ""]
        return "\n".join(lines).encode()

    def call(self, fw, kind, p, timeout=None):
        """Any change whose name or description contains "lockout" cuts pfleet off until it is rolled back."""
        self._reach(fw)
        with self.lock:
            st = self._st(fw)
            g = st.get("guard") or {"id": "", "state": "none"}
            if kind == "guard_confirm":
                if g["id"] != p["id"] or g["state"] not in ("pending", "confirmed"):
                    return {"ok": False, "error": "the rollback timer already ran"}
                g["state"] = "confirmed"
                return {"ok": True}
            if kind == "guard_abort":
                if g["id"] == p["id"] and g["state"] == "pending":
                    g["until"] = 0
                return {"ok": True, "state": g["state"] if g["id"] == p["id"] else "none", "note": ""}
            before = (dict(st["aliases"]), list(st["rules"]))
        res = self._call(fw, kind, p)
        if p.get("guard") and res.get("applied"):
            bad = "lockout" in (p.get("descr", "") + p.get("name", "")).lower()
            with self.lock:
                st["guard"] = {"id": p["guard"]["id"], "state": "pending", "locked": bad, "aliases": before[0],
                               "rules": before[1], "until": time.time() + (8 if bad else p["guard"]["seconds"])}
        return res

    def _call(self, fw, kind, p):
        with self.lock:
            st = self._st(fw)
            if kind == "nexus_probe":
                on = st["ver"].startswith("26.07")
                return {"ok": True, "socket": on, "aliases_match": True if on else None, "calls": [
                    {"path": x, "code": 200, "ms": 12, "error": "", "json": True, "fields": f} for x, f in (
                        ("/system/status", ["prod", "host", "cpu", "up"]), ("/aliases", ["aliases", "system_aliases"]))] if on else []}
            if kind == "health":
                gws = [{"name": "WAN_DHCP", "status": "online", "loss": "0.0%", "delay": f"{random.uniform(4, 20):.1f}ms"}]
                if fw["name"].endswith("2"):
                    gws.append({"name": "WAN2_LTE", "status": random.choice(["online", "loss"]),
                                "loss": "12%", "delay": "88ms"})
                return {"ok": True, "version": st["ver"], "hostname": fw["name"] + ".example.lan",
                        "uptime": int(time.time() - st["boot"]), "load": [round(random.uniform(.05, 1.2), 2)] * 3,
                        "ncpu": 4, "mem_pct": round(random.uniform(18, 45), 1), "disk_pct": 7.4,
                        "gateways": gws, "ifaces": {"wan": "WAN", "lan": "LAN", "opt1": "GUEST"},
                        "aliases": len(st["aliases"]), "rules": len(st["rules"]), "certs": st["certs"]}
            if kind == "updates":
                latest = "2.8.1" if st["ver"].startswith("2.8") else "26.07.2"
                cur = st["ver"].replace("-RELEASE", "")
                pk = [{"name": "suricata", "installed": "7.0.6", "available": "7.0.8"}] if fw["name"].startswith("bolt") else []
                return {"ok": True, "system": {"installed": cur, "available": latest, "update": cur != latest},
                        "packages": pk, "ready": {
                            "missing": [], "dhcp": "kea" if cur == "26.07.2" else "isc", "dhcp_ifs": 2, "ike_auto": [],
                            "ikev1": ["Branch tunnel"] if fw["name"].startswith("acme") else [], "ipv6nat": False,
                            "nexus": cur == "26.07.2", "pkgs": ["suricata"] if pk else [], "free_mb": 21000}}
            if kind == "alias":
                before = st["aliases"].get(p["name"])
                b = {"type": before[0], "entries": before[1], "descr": ""} if before else None
                if before and before[0] != p["type"]:
                    return {"ok": False, "error": f"alias exists with type {before[0]}"}
                if p.get("create_only") and before:
                    return {"ok": False, "error": "alias exists again - not restoring over it"}
                if p.get("expect") is not None and (not before or before[1] != p["expect"]):
                    return {"ok": False, "error": "alias was changed after pfleet set it - not undoing"}
                changed = not before or before[1] != p["entries"]
                action = "create" if not before else ("update" if changed else "none")
                if not p["dry"] and changed:
                    st["aliases"][p["name"]] = (p["type"], p["entries"])
                return {"ok": True, "action": action, "applied": not p["dry"] and changed,
                        "before": b, "after": {"type": p["type"], "entries": p["entries"]}}
            if kind == "rule":
                if p["interface"] not in ("wan", "lan", "opt1"):
                    return {"ok": False, "error": f"no interface '{p['interface']}' here"}
                for n in p["need_aliases"]:
                    if n not in st["aliases"]:
                        return {"ok": False, "error": f"alias '{n}' missing here - push it first"}
                if p["descr"] in st["rules"]:
                    return {"ok": True, "action": "none", "note": "a rule with this description already exists"}
                if not p["dry"]:
                    st["rules"].insert(0, p["descr"])
                return {"ok": True, "action": "create", "applied": not p["dry"], "tracker": "",
                        "note": f"{'added' if not p['dry'] else 'would be added'} at the top of {p['interface']}"}
            if kind == "alias_delete":
                before = st["aliases"].get(p["name"])
                if not before:
                    return {"ok": True, "action": "none", "note": "no such alias here"}
                if p.get("expect") is not None and before[1] != p["expect"]:
                    return {"ok": False, "error": "alias was changed after pfleet set it - not deleting"}
                if not p["dry"]:
                    del st["aliases"][p["name"]]
                return {"ok": True, "action": "delete", "applied": not p["dry"],
                        "before": {"type": before[0], "entries": before[1], "descr": ""}}
            if kind == "rule_delete":
                if p["descr"] not in st["rules"]:
                    return {"ok": True, "action": "none", "note": f"no matching rule on {p['interface']}"}
                pos = st["rules"].index(p["descr"])
                if p["dry"]:
                    return {"ok": True, "action": "delete", "note": f"would remove rule #{pos + 1}"}
                st["rules"].remove(p["descr"])
                return {"ok": True, "action": "delete", "applied": True, "pos": pos,
                        "rule": {"interface": p["interface"], "descr": p["descr"], "tracker": ""},
                        "note": f"removed rule #{pos + 1}"}
            if kind == "cert_sign":
                ca = next((c for c in st["certs"] if c["refid"] == p["caref"] and c["kind"] == "ca"), None)
                if not ca:
                    return {"ok": False, "error": "that CA is not on this firewall"}
                fake = lambda what: f"-----BEGIN {what}-----\nZGVtbyBtb2RlIC0gbm90IGEgcmVhbCB7d2hhdH0=\n-----END {what}-----\n"  # noqa: E731
                serial = str(random.randint(1000, 999999))
                cn = p["dn"].get("commonName") or p["san"].split(", ")[0].split(":", 1)[1]
                refid = ""
                if p["store"]:
                    refid = "demo" + serial
                    st["certs"].append({"refid": refid, "descr": p["descr"], "kind": "cert", "key": False,
                                        "expires": int(time.time() + p["days"] * 86400), "gui": False})
                return {"ok": True, "action": "create", "applied": p["store"], "serial": serial,
                        "subject": f"/CN={cn}", "expires": int(time.time() + p["days"] * 86400), "ca": ca["descr"],
                        "refid": refid, "cert": fake("CERTIFICATE"), "chain": fake("CERTIFICATE"),
                        "key": fake("PRIVATE KEY") if p["mode"] == "generate" else "",
                        "pfx": base64.b64encode(b"demo pfx").decode() if p["pfx_pass"] else "",
                        "note": "demo mode - these are placeholders, not real certificates"}
            if kind == "rule_restore":
                d = p["rule"].get("descr", "")
                if d in st["rules"]:
                    return {"ok": True, "action": "none", "note": "rule is already there"}
                if not p["dry"]:
                    st["rules"].insert(min(p["pos"], len(st["rules"])), d)
                return {"ok": True, "action": "create", "applied": not p["dry"], "note": f"put back at #{p['pos'] + 1}"}
        raise RuntimeError("unknown call")


# ================================================================ storage ==

SCHEMA = """
CREATE TABLE IF NOT EXISTS firewalls(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, client TEXT,
  host TEXT NOT NULL, port INTEGER DEFAULT 22, user TEXT DEFAULT 'admin', log_ip TEXT, created REAL);
CREATE TABLE IF NOT EXISTS health(fw_id INTEGER PRIMARY KEY, ts REAL, ok INTEGER, data TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS backups(id INTEGER PRIMARY KEY, fw_id INTEGER, ts REAL, sha TEXT,
  path TEXT, size INTEGER, reason TEXT);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, summary TEXT,
  params TEXT, results TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, fw_id INTEGER, key TEXT, msg TEXT,
  opened REAL, resolved REAL);
CREATE INDEX IF NOT EXISTS alerts_open ON alerts(fw_id, resolved);
CREATE TABLE IF NOT EXISTS updates(fw_id INTEGER PRIMARY KEY, ts REAL, data TEXT, error TEXT);
"""
MIGRATIONS = ["ALTER TABLE changes ADD COLUMN undone REAL"]


class DB:
    def __init__(self, path):
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.c.executescript(SCHEMA)
            for m in MIGRATIONS:
                try:
                    self.c.execute(m)
                except sqlite3.OperationalError:
                    pass  # already applied
            self.c.commit()

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.c.execute(sql, args).fetchall()]

    def x(self, sql, args=()):
        with self.lock:
            cur = self.c.execute(sql, args)
            self.c.commit()
            return cur.lastrowid


def safe_name(s):
    return re.sub(r"[^\w.-]", "_", s)


def label(fw):
    return f"{fw['client']} / {fw['name']}" if fw.get("client") else fw["name"]


# ================================================================= alerts ==

class Notifier:
    """Email (SMTP) and/or webhook. send() never blocks the caller."""

    def __init__(self, settings):
        self.settings = settings
        self.last_error, self.last_ok = "", 0

    def configured(self, s=None):
        s = s or self.settings.all()
        return bool((s["alert_email"] and s["smtp_host"]) or s["webhook_url"])

    def send(self, subject, body):
        threading.Thread(target=self.deliver, args=(subject, body), daemon=True).start()

    def deliver(self, subject, body):
        """Send now; return a list of error strings (empty = delivered everywhere)."""
        s, errs = self.settings.all(), []
        if s["alert_email"] and s["smtp_host"]:
            try:
                self._email(s, subject, body)
            except Exception as e:  # noqa: BLE001
                errs.append(f"email: {e}")
        if s["webhook_url"]:
            try:
                self._hook(s, subject, body)
            except Exception as e:  # noqa: BLE001
                errs.append(f"webhook: {e}")
        if errs:
            self.last_error = time.strftime("%Y-%m-%d %H:%M ") + "; ".join(errs)
            print("[alert] delivery failed:", "; ".join(errs))
        elif self.configured(s):
            self.last_ok, self.last_error = time.time(), ""
        return errs

    def _email(self, s, subject, body):
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = s["smtp_from"] or s["smtp_user"] or "pfleet@localhost"
        msg["To"] = s["alert_email"]
        msg.set_content(body)
        port, ctx = int(s["smtp_port"]), ssl.create_default_context()
        if s["smtp_security"] == "ssl":
            srv = smtplib.SMTP_SSL(s["smtp_host"], port, timeout=20, context=ctx)
        else:
            srv = smtplib.SMTP(s["smtp_host"], port, timeout=20)
        with srv:
            if s["smtp_security"] == "starttls":
                srv.starttls(context=ctx)
            if s["smtp_user"]:
                srv.login(s["smtp_user"], s["smtp_pass"])
            srv.send_message(msg)

    def _hook(self, s, subject, body):
        text = f"{subject}\n{body}"
        if s["webhook_format"] == "plain":  # e.g. ntfy
            data = body.encode()
            headers = {"Content-Type": "text/plain; charset=utf-8",
                       "Title": subject.encode("ascii", "replace").decode()}
        else:  # Slack / Mattermost / Discord / generic
            data = json.dumps({"text": text, "content": text[:1900]}).encode()
            headers = {"Content-Type": "application/json"}
        req = urllib.request.Request(s["webhook_url"], data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read(1000)


class Alerts:
    """Open/resolve alert state per (firewall, key) and notify on each transition.
    fw_id 0 is the pfleet server itself (off-site copies)."""

    def __init__(self, db, notifier):
        self.db, self.notifier = db, notifier
        self.pending = {}
        self.lock = threading.Lock()

    def update(self, fw_id, who, prefixes, conds):
        """conds = {key: (message, delay_seconds)} for conditions that are true right now.
        Open alerts whose key starts with one of `prefixes` but isn't in conds get resolved."""
        now, notes = time.time(), []
        with self.lock:
            open_rows = {r["key"]: r for r in self.db.q(
                "SELECT * FROM alerts WHERE fw_id=? AND resolved IS NULL", (fw_id,))}
            for key, (msg, delay) in conds.items():
                first = self.pending.setdefault((fw_id, key), now)
                if key in open_rows:
                    if open_rows[key]["msg"] != msg:
                        self.db.x("UPDATE alerts SET msg=? WHERE id=?", (msg, open_rows[key]["id"]))
                elif now - first >= delay:
                    self.db.x("INSERT INTO alerts(fw_id, key, msg, opened) VALUES(?,?,?,?)", (fw_id, key, msg, now))
                    notes.append(("ALERT", msg))
            for key, row in open_rows.items():
                if key not in conds and key.startswith(prefixes):
                    self.db.x("UPDATE alerts SET resolved=? WHERE id=?", (now, row["id"]))
                    notes.append(("RESOLVED", row["msg"]))
            for k in [k for k in self.pending if k[0] == fw_id and k[1].startswith(prefixes) and k[1] not in conds]:
                del self.pending[k]
        for kind, msg in notes:
            self.notify(kind, who, msg)

    def event(self, fw_id, who, key, msg):
        now = time.time()
        self.db.x("INSERT INTO alerts(fw_id, key, msg, opened, resolved) VALUES(?,?,?,?,?)", (fw_id, key, msg, now, now))
        self.notify("NOTICE", who, msg)

    def notify(self, kind, who, msg):
        if not self.notifier.configured():
            return
        self.notifier.send(f"[pfleet] {kind}: {who} - {msg}"[:200],
                           f"{kind}\nFirewall: {who}\n{msg}\n\nTime: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n")

    def forget(self, fw_id):
        with self.lock:
            self.db.x("DELETE FROM alerts WHERE fw_id=?", (fw_id,))
            for k in [k for k in self.pending if k[0] == fw_id]:
                del self.pending[k]

    def listing(self, days=14):
        sql = ("SELECT a.*, f.name, f.client FROM alerts a LEFT JOIN firewalls f ON f.id=a.fw_id "
               "WHERE {} ORDER BY a.opened DESC LIMIT 200")
        return {"active": self.db.q(sql.format("a.resolved IS NULL")),
                "recent": self.db.q(sql.format("a.resolved IS NOT NULL AND a.opened > ?"), (time.time() - days * 86400,))}


# ================================================================== fleet ==

def readiness(version, r):
    """What to deal with before moving a firewall to pfSense 26.10+, from Netgate's 26.10 release notes.
    r is the "ready" part of an update check. Returns [(level, text)]; level is fix, plan or info."""
    out = []
    if r.get("missing"):
        out.append(("fix", "pfleet can't change this firewall: missing " + ", ".join(r["missing"])))
    if r.get("ikev1"):
        out.append(("fix", "IKEv1 tunnels (support ends within a year of 26.10): " + ", ".join(r["ikev1"][:5])
                    + (" ..." if len(r["ikev1"]) > 5 else "") + " - move to IKEv2"))
    if r.get("ipv6nat"):
        out.append(("fix", "uses IPv6 over IPv4 Tunneling, an option removed in 26.10"))
    if r.get("free_mb") and r["free_mb"] < 2048:
        out.append(("fix", f"only {r['free_mb']} MB free on / - make room before upgrading"))
    if r.get("ike_auto"):
        out.append(("plan", "tunnels set to IKE 'Auto' may still be using IKEv1: " + ", ".join(r["ike_auto"][:5])))
    if r.get("dhcp") == "isc" and r.get("dhcp_ifs"):
        out.append(("plan", "DHCP runs on ISC, which is deprecated - an upgrade keeps it, but plan the move to Kea"))
    if re.search(r"ALPHA|BETA|RC|DEVELOPMENT", version or ""):
        out.append(("info", "runs a pre-release version"))
    return out


REV_RE = re.compile(rb"<revision>.*?<description>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</description>", re.S)


class Fleet:
    def __init__(self, db, ssh, data_dir, poll_s, backup_h, settings, alerts):
        self.db, self.ssh, self.settings, self.alerts = db, ssh, settings, alerts
        self.backup_dir = os.path.join(data_dir, "backups")
        os.makedirs(self.backup_dir, mode=0o700, exist_ok=True)
        self.poll_s, self.backup_h = poll_s, backup_h
        self.push_lock = threading.Lock()
        self.offsite_status = {"ts": 0, "ok": None, "error": ""}
        self.last_prune = {"ts": 0, "removed": 0}
        self.updates_busy = threading.Lock()

    def firewalls(self):
        return self.db.q("SELECT * FROM firewalls ORDER BY client COLLATE NOCASE, name COLLATE NOCASE")

    def get(self, fw_id):
        r = self.db.q("SELECT * FROM firewalls WHERE id=?", (fw_id,))
        if not r:
            raise Invalid("no such firewall")
        return r[0]

    def forget(self, fw_id):
        for t in ("health", "updates"):
            self.db.x(f"DELETE FROM {t} WHERE fw_id=?", (fw_id,))
        self.alerts.forget(fw_id)

    # ---- health
    def poll(self, fw):
        try:
            data, ok, err = self.ssh.call(fw, "health", {}, timeout=45), 1, None
            if not data.get("ok"):
                data, ok, err = None, 0, data.get("error", "failed")
        except Exception as e:  # noqa: BLE001
            data, ok, err = None, 0, str(e)
        self.db.x("""INSERT INTO health(fw_id, ts, ok, data, error) VALUES(?,?,?,?,?)
                     ON CONFLICT(fw_id) DO UPDATE SET ts=excluded.ts, ok=excluded.ok, error=excluded.error,
                     data=COALESCE(excluded.data, health.data)""",
                  (fw["id"], time.time(), ok, json.dumps(data) if data else None, err))
        try:
            self.check_health_alerts(fw, ok, data, err)
        except Exception as e:  # noqa: BLE001
            print(f"[alert] {fw['name']}: {e}")
        return ok

    def check_health_alerts(self, fw, ok, data, err):
        delay = self.settings.num("alert_after_min") * 60
        if not ok:
            # unreachable: don't touch gateway/disk/cert alerts, we can't see them
            return self.alerts.update(fw["id"], label(fw), ("down",), {"down": (f"unreachable: {err}"[:300], delay)})
        conds, now = {}, time.time()
        for g in data.get("gateways") or []:
            if "down" in str(g.get("status", "")):
                conds["gw:" + str(g.get("name"))] = (f"gateway {g.get('name')} is down (loss {g.get('loss') or '?'})", delay)
        disk = data.get("disk_pct")
        if disk is not None and disk >= self.settings.num("disk_pct"):
            conds["disk"] = (f"disk {disk}% full", 0)
        cert_days, muted = self.settings.num("cert_days"), self.settings.cert_ignored()
        for c in data.get("certs") or []:
            if not c.get("expires") or f"{fw['id']}:{c.get('refid')}" in muted:
                continue
            days = (c["expires"] - now) / 86400
            if days < cert_days:
                when = time.strftime("%Y-%m-%d", time.localtime(c["expires"]))
                state = "EXPIRED" if days < 0 else f"expires in {int(days)} days"
                conds["cert:" + str(c.get("refid"))] = (f"certificate '{c.get('descr')}' {state} ({when})", 0)
        self.alerts.update(fw["id"], label(fw), ("down", "gw:", "disk", "cert:"), conds)

    # ---- updates
    def check_updates(self, fw):
        try:
            data, err = self.ssh.call(fw, "updates", {}, timeout=240), None
            if not data.get("ok"):
                data, err = None, data.get("error", "failed")
        except Exception as e:  # noqa: BLE001
            data, err = None, str(e)
        self.db.x("""INSERT INTO updates(fw_id, ts, data, error) VALUES(?,?,?,?)
                     ON CONFLICT(fw_id) DO UPDATE SET ts=excluded.ts, error=excluded.error,
                     data=COALESCE(excluded.data, updates.data)""",
                  (fw["id"], time.time(), json.dumps(data) if data else None, err))

    def check_updates_all(self, fws):
        if not self.updates_busy.acquire(blocking=False):
            return False
        try:
            with cf.ThreadPoolExecutor(4) as ex:
                list(ex.map(self.check_updates, fws))
        finally:
            self.updates_busy.release()
        return True

    # ---- backups
    def backup(self, fw, reason):
        xml = self.ssh.config_xml(fw)
        sha = hashlib.sha256(xml).hexdigest()
        last = self.db.q("SELECT sha FROM backups WHERE fw_id=? ORDER BY ts DESC LIMIT 1", (fw["id"],))
        if last and last[0]["sha"] == sha:
            return {"ok": True, "skipped": "unchanged since last backup"}
        d = os.path.join(self.backup_dir, safe_name(fw["name"]))
        os.makedirs(d, mode=0o700, exist_ok=True)
        path = os.path.join(d, time.strftime("%Y%m%d-%H%M%S-") + sha[:8] + ".xml")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(xml)
        self.db.x("INSERT INTO backups(fw_id, ts, sha, path, size, reason) VALUES(?,?,?,?,?,?)",
                  (fw["id"], time.time(), sha, path, len(xml), reason))
        if last and reason != "after change":
            self.check_drift(fw, xml)
        threading.Thread(target=self.offsite, args=(path, safe_name(fw["name"])), daemon=True).start()
        return {"ok": True, "saved": os.path.basename(path)}

    def check_drift(self, fw, xml):
        """Config changed and pfleet didn't do it (pfleet takes its own 'after change' backup)."""
        if self.settings.all()["alert_drift"] != "1":
            return
        m = REV_RE.search(xml)
        descr = m.group(1).decode("utf-8", "replace").strip() if m else ""
        if re.match(r"(\S+( \([^)]*\))?: )?pfleet: ", descr):  # pfSense puts "(system): " in front
            return
        self.alerts.event(fw["id"], label(fw), "drift",
                          f"config changed outside pfleet: {descr[:200] or 'no description'}")

    def safe_backup(self, fw, reason):
        try:
            return self.backup(fw, reason)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def offsite(self, path, sub, test=False):
        s = self.settings.all()
        target, rcpt = s["offsite_target"], s["offsite_age"]
        if not target:
            if test:
                raise Invalid("set an off-site target first")
            return
        tmp = None
        try:
            src, fname = path, os.path.basename(path)
            if rcpt:
                age = shutil.which("age")
                if not age:
                    raise RuntimeError("'age' is not installed on the pfleet server")
                fd, tmp = tempfile.mkstemp(suffix=".age", dir=self.backup_dir)
                os.close(fd)
                p = subprocess.run([age, "-r", rcpt, "-o", tmp, path], capture_output=True, timeout=60)
                if p.returncode:
                    raise RuntimeError("age: " + p.stderr.decode("utf-8", "replace").strip()[:200])
                src, fname = tmp, fname + ".age"
            if target.startswith("/"):
                d = os.path.join(target, sub)
                os.makedirs(d, exist_ok=True)
                shutil.copyfile(src, os.path.join(d, fname))
            else:
                self.ssh.copy_out(src, target, sub, fname)
            self.offsite_status = {"ts": time.time(), "ok": True, "error": ""}
            self.alerts.update(0, "pfleet server", ("offsite",), {})
        except Exception as e:  # noqa: BLE001
            self.offsite_status = {"ts": time.time(), "ok": False, "error": str(e)[:300]}
            self.alerts.update(0, "pfleet server", ("offsite",), {"offsite": (f"off-site backup copy failing: {e}"[:300], 0)})
            if test:
                raise
        finally:
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)

    def offsite_test(self):
        fd, path = tempfile.mkstemp(prefix="pfleet-test-", suffix=".txt", dir=self.backup_dir)
        with os.fdopen(fd, "w") as f:
            f.write(f"pfleet off-site test {time.ctime()}\n")
        try:
            self.offsite(path, "_test", test=True)
        finally:
            os.unlink(path)

    def prune(self):
        """Keep everything newer than keep_all_days, then the newest backup of each month
        for keep_monthly months. The newest backup of every firewall is always kept."""
        keep_days, months = self.settings.num("keep_all_days"), self.settings.num("keep_monthly")
        now, removed = time.time(), 0
        for (fw_id,) in [(r["fw_id"],) for r in self.db.q("SELECT DISTINCT fw_id FROM backups")]:
            rows = self.db.q("SELECT id, ts, path FROM backups WHERE fw_id=? ORDER BY ts DESC", (fw_id,))
            keep, seen = {rows[0]["id"]}, set()
            for r in rows:
                if now - r["ts"] <= keep_days * 86400:
                    keep.add(r["id"])
                    continue
                month = time.strftime("%Y-%m", time.localtime(r["ts"]))
                if month not in seen and len(seen) < months:
                    seen.add(month)
                    keep.add(r["id"])
            for r in rows:
                if r["id"] in keep:
                    continue
                try:
                    os.unlink(r["path"])
                except FileNotFoundError:
                    pass
                self.db.x("DELETE FROM backups WHERE id=?", (r["id"],))
                removed += 1
        self.last_prune = {"ts": now, "removed": removed}
        return removed

    def diff(self, backup_id):
        b = self.db.q("SELECT * FROM backups WHERE id=?", (backup_id,))
        if not b:
            raise Invalid("no such backup")
        b = b[0]
        prev = self.db.q("SELECT * FROM backups WHERE fw_id=? AND ts<? ORDER BY ts DESC LIMIT 1",
                         (b["fw_id"], b["ts"]))
        new = open(b["path"], encoding="utf-8", errors="replace").read().splitlines()
        if not prev:
            return {"diff": "", "note": "oldest backup kept for this firewall - nothing to compare with"}
        old = open(prev[0]["path"], encoding="utf-8", errors="replace").read().splitlines()
        d = difflib.unified_diff(old, new, os.path.basename(prev[0]["path"]), os.path.basename(b["path"]),
                                 n=3, lineterm="")
        return {"diff": "\n".join(d)}

    # ---- changes
    def execute(self, ops, dry):
        """ops = [(fw, kind, payload)]. Back up before and after every real change. With "try one first"
        on, the first firewall that takes the change must be confirmed before the rest are touched."""
        if dry:
            with cf.ThreadPoolExecutor(8) as ex:
                return list(ex.map(lambda op: self.run_op(op, True), ops))
        out, todo = [], list(ops)
        with self.push_lock, cf.ThreadPoolExecutor(8) as ex:
            proven = self.settings.all()["staged"] != "1"
            while todo and not any(r.get("halt") for r in out):
                n = 8 if proven else 1
                batch, todo = todo[:n], todo[n:]
                out += ex.map(lambda op: self.run_op(op, False), batch)
                proven = proven or bool(out[-1].get("applied"))
        bad = ", ".join(r["fw"] for r in out if r.get("halt"))
        return out + [{"fw": fw["name"], "fw_id": fw["id"], "kind": kind, "ok": False, "skipped": True,
                       "error": f"not attempted - stopped after the problem on {bad}"} for fw, kind, _ in todo]

    def run_op(self, op, dry):
        fw, kind, payload = op
        r = {"fw": fw["name"], "fw_id": fw["id"], "kind": kind}
        sec = 0 if dry else self.settings.num("guard_sec")
        gid = secrets.token_hex(8)
        payload = dict(payload, dry=dry)
        if sec:
            payload["guard"] = {"id": gid, "seconds": sec}
        try:
            if not dry:
                b = self.backup(fw, "before change")  # never change a box we couldn't back up
                r["backup"] = b.get("saved") or b.get("skipped")
        except Exception as e:  # noqa: BLE001
            r.update(ok=False, error=str(e))
            return r
        try:
            res = self.ssh.call(fw, kind, payload)
        except Exception as e:  # noqa: BLE001
            if dry:
                r.update(ok=False, error=str(e))
            elif sec:
                self.settle(fw, gid, sec + 150, f"lost contact during the change ({e})", r)
            else:
                r.update(ok=False, halt=True, error=f"lost contact during the change - check this firewall: {e}")
            return r
        r.update(res)
        if not dry and res.get("applied"):
            if sec:
                why = self.confirm(fw, gid, sec)
                if why:
                    self.settle(fw, gid, sec, why, r)
                else:
                    r["confirmed"] = True
            self.safe_backup(fw, "after change" if r.get("applied") else "after rollback")
        return r

    def confirm(self, fw, gid, sec):
        """Reconnect and cancel the rollback timer. Returns "" or the reason it wasn't confirmed."""
        end, why, lost = time.time() + sec - 10, "could not reconnect after the change", ""
        while time.time() < end:
            try:
                res = self.ssh.call(fw, "guard_confirm", {"id": gid}, timeout=25)
                return "" if res.get("ok") else lost or res.get("error") or "not confirmed"
            except Exception as e:  # noqa: BLE001
                why = lost = f"could not reconnect after the change ({e})"
            time.sleep(3)
        return why

    def settle(self, fw, gid, wait, why, r):
        """The change wasn't confirmed: find out how the firewall ended up and record it in r."""
        end, state, note = time.time() + wait + 60, "unknown", ""
        while time.time() < end:
            try:
                res = self.ssh.call(fw, "guard_abort", {"id": gid}, timeout=25)
                state, note = res.get("state", "unknown"), res.get("note", "")
                if state != "pending":
                    break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(3)
        if state == "confirmed":  # the confirmation got through, only its reply was lost
            return r.update(ok=True, applied=True, confirmed=True)
        end_text = {"rolled_back": "the firewall put its previous rules back",
                    "none": "the change was not made",
                    "failed": "the firewall could NOT put its previous rules back - restore the backup by hand",
                    "pending": "the rollback has not finished - check this firewall",
                    }.get(state, "still unreachable - the firewall should have put its previous rules back, check it")
        r.update(ok=False, applied=False, halt=state != "none", rolled_back=state == "rolled_back",
                 error=f"{why}; {end_text}" + (f"; {note}" if note else ""))

    def push(self, kind, params, target_ids, dry, first=None):
        payload, summary = validate_change(kind, params)
        if not target_ids:
            raise Invalid("pick at least one firewall")
        fws = [self.get(int(i)) for i in target_ids]
        fws.sort(key=lambda f: str(f["id"]) != str(first))  # the one to try first; order is otherwise kept
        results = self.execute([(fw, kind, payload) for fw in fws], dry)
        if not dry:
            self.db.x("INSERT INTO changes(ts, kind, summary, params, results) VALUES(?,?,?,?,?)",
                      (time.time(), kind, summary, json.dumps(payload), json.dumps(results)))
        return {"summary": summary, "dry": dry, "results": results}

    def sign_cert(self, p, prepared=None):
        """Issue a certificate from a firewall's internal CA. Keys are returned, never stored here."""
        payload, summary = prepared or validate_cert(p)
        fw = self.get(int(p.get("fw_id") or 0))
        r = {"fw": fw["name"], "fw_id": fw["id"], "kind": "cert"}
        with self.push_lock:
            b = self.backup(fw, "before change")  # the CA serial / Cert Manager may change
            r["backup"] = b.get("saved") or b.get("skipped")
            res = self.ssh.call(fw, "cert_sign", payload)
            if res.get("applied"):
                self.safe_backup(fw, "after change")
        if not res.get("ok"):
            raise Invalid(res.get("error") or "signing failed")
        public = {k: res.get(k) for k in ("ok", "action", "applied", "serial", "subject", "expires", "ca", "refid")}
        public["note"] = f"serial {res.get('serial')}" + (", saved in Cert Manager" if res.get("refid") else "")
        self.db.x("INSERT INTO changes(ts, kind, summary, params, results) VALUES(?,?,?,?,?)",
                  (time.time(), "cert", summary,
                   json.dumps({k: v for k, v in payload.items() if k not in ("csr", "pfx_pass")}),
                   json.dumps([dict(r, **public)])))
        return dict(r, **res, summary=summary)

    def undo_plan(self, change_id):
        rows = self.db.q("SELECT * FROM changes WHERE id=?", (change_id,))
        if not rows:
            raise Invalid("no such change")
        ch = rows[0]
        if ch["kind"] == "undo":
            raise Invalid("an undo can't be undone - make the change again instead")
        if ch["kind"] == "cert":
            raise Invalid("issued certificates aren't undone - delete or revoke it in the firewall's Cert Manager")
        if ch.get("undone"):
            raise Invalid("this change was already undone")
        p, ops, skipped = json.loads(ch["params"]), [], []
        for r in json.loads(ch["results"]):
            if not (r.get("ok") and r.get("applied")):
                continue
            try:
                fw = self.get(r["fw_id"])
            except Invalid:
                skipped.append(f"{r['fw']}: firewall was removed from pfleet")
                continue
            b = r.get("before") or {}
            if ch["kind"] == "alias" and r.get("action") == "create":
                ops.append((fw, "alias_delete", {"name": p["name"], "expect": p["entries"]}))
            elif ch["kind"] == "alias" and r.get("action") == "update":
                ops.append((fw, "alias", {"name": p["name"], "type": b["type"], "entries": b["entries"],
                                          "descr": b.get("descr", p.get("descr", "")), "expect": p["entries"]}))
            elif ch["kind"] == "rule":
                ops.append((fw, "rule_delete", {"interface": p["interface"], "descr": p["descr"],
                                                "tracker": r.get("tracker", "")}))
            elif ch["kind"] == "alias_delete" and b:
                ops.append((fw, "alias", {"name": p["name"], "type": b["type"], "entries": b["entries"],
                                          "descr": b.get("descr", ""), "create_only": True}))
            elif ch["kind"] == "rule_delete" and r.get("rule"):
                ops.append((fw, "rule_restore", {"interface": p["interface"], "rule": r["rule"],
                                                 "pos": int(r.get("pos") or 0)}))
            else:
                skipped.append(f"{r['fw']}: nothing recorded to undo with")
        if not ops:
            raise Invalid("nothing to undo" + (": " + "; ".join(skipped) if skipped else ""))
        return ch, ops, skipped

    def undo(self, change_id, dry):
        ch, ops, skipped = self.undo_plan(change_id)
        results = self.execute(ops, dry)
        summary = "undo: " + ch["summary"]
        if not dry:
            self.db.x("INSERT INTO changes(ts, kind, summary, params, results) VALUES(?,?,?,?,?)",
                      (time.time(), "undo", summary, json.dumps({"of": change_id}), json.dumps(results)))
            if all(r.get("ok") for r in results):
                self.db.x("UPDATE changes SET undone=? WHERE id=?", (time.time(), change_id))
        return {"summary": summary, "dry": dry, "results": results, "skipped": skipped}

    # ---- background
    def scheduler(self):
        last_backup = 0
        while True:
            fws = self.firewalls()
            if fws:
                with cf.ThreadPoolExecutor(8) as ex:
                    list(ex.map(self.poll, fws))
                if time.time() - last_backup > self.backup_h * 3600:
                    with cf.ThreadPoolExecutor(4) as ex:
                        res = list(ex.map(lambda f: self.safe_backup(f, "scheduled"), fws))
                    last_backup = time.time()
                    up = {r["fw_id"] for r in self.db.q("SELECT fw_id FROM health WHERE ok=1")}
                    for fw, r in zip(fws, res):
                        # only flag backup failures on boxes that answer health checks (down is its own alert)
                        bad = not r.get("ok") and fw["id"] in up
                        self.alerts.update(fw["id"], label(fw), ("backup",),
                                           {"backup": (f"scheduled backup failed: {r.get('error')}"[:300], 0)} if bad else {})
                stale = {r["fw_id"] for r in self.db.q("SELECT fw_id FROM updates WHERE ts > ?", (time.time() - 12 * 3600,))}
                todo = [f for f in fws if f["id"] not in stale]
                if todo and not self.updates_busy.locked():
                    threading.Thread(target=self.check_updates_all, args=(todo,), daemon=True).start()
            if time.time() - self.last_prune["ts"] > 86400:
                try:
                    self.prune()
                except Exception as e:  # noqa: BLE001
                    print("[prune]", e)
            time.sleep(self.poll_s)


# =================================================================== logs ==

CSV_RE = re.compile(r"(\d*,[^,]*,[^,]*,[^,]*,[^,]+,[^,]+,(?:pass|block|reject),(?:in|out),[46],.*)$")


def parse_filterlog(line):
    m = CSV_RE.search(line.strip())
    if not m:
        return None
    f = m.group(1).split(",")
    try:
        ev = {"ts": time.time(), "rule": f[0], "tracker": f[3], "iface": f[4], "action": f[6], "dir": f[7]}
        if f[8] == "4":
            proto, src, dst, rest = f[16].lower(), f[18], f[19], f[20:]
        else:
            proto, src, dst, rest = f[12].lower(), f[15], f[16], f[17:]
        ports = proto in ("tcp", "udp")
        ev.update(proto=proto, src=src, dst=dst,
                  sport=rest[0] if ports and rest else "",
                  dport=rest[1] if ports and len(rest) > 1 else "")
        return ev
    except IndexError:
        return None


class LogStats:
    def __init__(self):
        self.recent = collections.deque(maxlen=300)
        self.totals = collections.Counter()
        self.src = collections.Counter()
        self.ports = collections.Counter()
        self.per_fw = collections.Counter()
        self.ts = collections.deque(maxlen=20000)

    def add(self, ev):
        self.totals[ev["action"]] += 1
        self.ts.append(ev["ts"])
        self.recent.append(ev)
        if ev["action"] != "pass":
            self.per_fw[ev["fw"]] += 1
            if ev["dir"] == "in":
                self.src[ev["src"]] += 1
                if ev["dport"]:
                    self.ports[f'{ev["dport"]}/{ev["proto"]}'] += 1
        if len(self.src) > 20000:
            self.src = collections.Counter(dict(self.src.most_common(5000)))

    def snapshot(self):
        now = time.time()
        return {"totals": {k: self.totals.get(k, 0) for k in ("pass", "block", "reject")},
                "eps": round(sum(1 for t in self.ts if t > now - 60) / 60, 2),
                "unique_src": len(self.src),
                "top_src": self.src.most_common(12), "top_ports": self.ports.most_common(12),
                "per_fw": self.per_fw.most_common(20), "recent": list(self.recent)[-150:][::-1]}


class LogStore:
    """Firewall log history in its own SQLite file (WAL), written in batches by one thread."""
    COLS = ("ts", "fw", "action", "dir", "iface", "proto", "src", "sport", "dst", "dport", "rule", "tracker")

    def __init__(self, path, settings):
        self.path, self.settings = path, settings
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.c.execute("PRAGMA journal_mode=WAL")
            self.c.execute("PRAGMA synchronous=NORMAL")
            self.c.executescript(f"""CREATE TABLE IF NOT EXISTS logs({', '.join(c + (' REAL' if c == 'ts' else ' TEXT') for c in self.COLS)});
                CREATE INDEX IF NOT EXISTS logs_ts ON logs(ts);
                CREATE INDEX IF NOT EXISTS logs_src ON logs(src);
                CREATE INDEX IF NOT EXISTS logs_dst ON logs(dst);""")
            self.c.commit()
        self.q = queue.Queue(maxsize=200000)
        self.dropped = 0

    def add(self, ev):
        s = self.settings.all()
        if s["log_days"] == "0" or (ev["action"] == "pass" and s["log_pass"] != "1"):
            return
        try:
            self.q.put_nowait(tuple(ev.get(c, "") for c in self.COLS))
        except queue.Full:
            self.dropped += 1

    def writer(self):
        last_prune = 0
        while True:
            batch = []
            try:
                batch.append(self.q.get(timeout=30))
                time.sleep(0.5)
                while len(batch) < 20000:
                    batch.append(self.q.get_nowait())
            except queue.Empty:
                pass
            if batch:
                with self.lock:
                    self.c.executemany(f"INSERT INTO logs VALUES({','.join('?' * len(self.COLS))})", batch)
                    self.c.commit()
            if time.time() - last_prune > 3600:
                last_prune = time.time()
                cutoff = time.time() - self.settings.num("log_days") * 86400
                with self.lock:
                    self.c.execute("DELETE FROM logs WHERE ts < ?", (cutoff,))
                    self.c.commit()

    def search(self, fw="", ip="", port="", action="", since=None, until=None, limit=500):
        where, args = [], []
        if fw:
            where.append("fw = ?")
            args.append(fw)
        if ip:
            if "*" in ip:
                where.append("(src LIKE ? OR dst LIKE ?)")
                args += [ip.replace("*", "%")] * 2
            else:
                where.append("(src = ? OR dst = ?)")
                args += [ip, ip]
        if port:
            where.append("(dport = ? OR sport = ?)")
            args += [port, port]
        if action == "block":
            where.append("action IN ('block', 'reject')")
        elif action == "pass":
            where.append("action = 'pass'")
        if since:
            where.append("ts >= ?")
            args.append(since)
        if until:
            where.append("ts <= ?")
            args.append(until)
        sql = "SELECT * FROM logs" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY ts DESC LIMIT ?"
        with self.lock:
            return [dict(r) for r in self.c.execute(sql, args + [limit]).fetchall()]

    def info(self):
        with self.lock:
            oldest = self.c.execute("SELECT MIN(ts) FROM logs").fetchone()[0]
        size = sum(os.path.getsize(self.path + x) for x in ("", "-wal") if os.path.exists(self.path + x))
        return {"oldest": oldest, "bytes": size, "dropped": self.dropped, "queued": self.q.qsize()}


class LogHub:
    def __init__(self, fleet, store=None):
        self.fleet = fleet
        self.store = store
        self.lock = threading.Lock()
        self.stats = collections.defaultdict(LogStats)
        self.ipmap, self.ipmap_ts = {}, 0

    def name_for(self, ip):
        if time.time() - self.ipmap_ts > 60:
            m = {}
            for fw in self.fleet.firewalls():
                for h in (fw["log_ip"], fw["host"]):
                    if not h:
                        continue
                    try:
                        m[socket.gethostbyname(h)] = fw["name"]
                    except OSError:
                        pass
            self.ipmap, self.ipmap_ts = m, time.time()
        return self.ipmap.get(ip, f"unknown {ip}")

    def add(self, fw_name, ev):
        ev["fw"] = fw_name
        with self.lock:
            self.stats["*"].add(ev)
            self.stats[fw_name].add(ev)
        if self.store:
            self.store.add(ev)

    def snapshot(self, fw):
        with self.lock:
            s = self.stats.get(fw or "*") or LogStats()
            snap = s.snapshot()
            snap["sources"] = sorted(k for k in self.stats if k != "*")
            return snap

    def listen(self, host, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        print(f"[syslog] udp://{host}:{port}")
        while True:
            data, addr = sock.recvfrom(65535)
            line = data.decode("utf-8", "replace")
            if "filterlog" in line:
                ev = parse_filterlog(line)
                if ev:
                    self.add(self.name_for(addr[0]), ev)

    def demo(self):
        names = lambda: [f["name"] for f in self.fleet.firewalls() if not f["name"].endswith("-down")]  # noqa: E731
        scanners = [f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
                    for _ in range(40)]
        ports = ["22", "23", "445", "3389", "80", "443", "8080", "5900", "1433", "6379"]
        while True:
            fws = names()
            if fws:
                blk = random.random() < 0.6
                src = random.choice(scanners[:5] if random.random() < .4 else scanners) if blk else "192.168.1.%d" % random.randint(2, 200)
                port = random.choice(ports) if blk else random.choice(["443", "443", "80", "53"])
                line = (f"5,,,1000000103,{'igb0' if blk else 'igb1'},match,{'block' if blk else 'pass'},in,4,0x0,,64,1,0,DF,6,tcp,60,"
                        f"{src},203.0.113.7,{random.randint(1024, 65535)},{port},0")
                self.add(random.choice(fws), parse_filterlog(line))
            time.sleep(random.expovariate(6))


# ============================================================ web TLS cert ==

CERT_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")


class WebTLS:
    """pfleet's own HTTPS certificate. Its key is made on this server and never leaves it:
    a CSR is generated here, signed by a firewall's CA or any other CA, then installed live."""

    def __init__(self, data_dir, cert, key, demo):
        self.cert = os.path.abspath(cert) if cert else os.path.join(data_dir, "tls.crt")
        self.key = os.path.abspath(key) if key else os.path.join(data_dir, "tls.key")
        self.pkey = os.path.join(data_dir, "tls-pending.key")
        self.pcsr = os.path.join(data_dir, "tls-pending.csr")
        self.data_dir, self.demo, self.ctx = data_dir, demo, None
        self.lock = threading.Lock()

    def context(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.cert, self.key)
        self.ctx = ctx
        return ctx

    @staticmethod
    def describe(path):
        try:
            d = ssl._ssl._test_decode_cert(path)  # stdlib has no public PEM parser
        except Exception:  # noqa: BLE001
            return None
        name = lambda seq: ", ".join(f"{k}={v}" for rdn in seq for k, v in rdn)  # noqa: E731
        return {"subject": name(d.get("subject", ())), "issuer": name(d.get("issuer", ())),
                "san": [f"{t}:{v}" for t, v in d.get("subjectAltName", ())],
                "expires": ssl.cert_time_to_seconds(d["notAfter"]) if d.get("notAfter") else None,
                "self_signed": d.get("subject") == d.get("issuer")}

    def info(self):
        pending = None
        if os.path.exists(self.pcsr):
            with open(self.pcsr) as f:
                pending = {"csr": f.read(), "ts": os.path.getmtime(self.pcsr)}
        return {"active": self.ctx is not None, "cert_path": self.cert, "key_path": self.key,
                "current": self.describe(self.cert) if os.path.exists(self.cert) else None,
                "pending": pending, "openssl": bool(shutil.which("openssl"))}

    def new_csr(self, cn, san, keytype):
        """cn and san come from cert_names(), so they are safe to put in an openssl config."""
        if not shutil.which("openssl"):
            raise Invalid("the openssl command isn't installed on this server")
        if keytype not in KEY_TYPES:
            raise Invalid("bad key type")
        kind, size = KEY_TYPES[keytype]
        with self.lock, tempfile.TemporaryDirectory(dir=self.data_dir) as td:
            cnf, key, csr = (os.path.join(td, n) for n in ("req.cnf", "new.key", "new.csr"))
            with open(cnf, "w") as f:
                f.write(f"[ req ]\ndistinguished_name = dn\nprompt = no\nreq_extensions = ext\n"
                        f"[ dn ]\nCN = {cn}\n[ ext ]\nsubjectAltName = {san}\n")
            newkey = f"rsa:{size}"
            if kind == "ec":
                params = os.path.join(td, "ec.pem")
                subprocess.run(["openssl", "ecparam", "-name", size, "-out", params], check=True, capture_output=True)
                newkey = "ec:" + params
            p = subprocess.run(["openssl", "req", "-new", "-newkey", newkey, "-nodes", "-keyout", key,
                                "-out", csr, "-config", cnf], capture_output=True, timeout=120)
            if p.returncode:
                raise RuntimeError("openssl: " + (p.stderr.decode("utf-8", "replace").strip().splitlines() or ["failed"])[-1])
            os.replace(key, self.pkey)
            os.replace(csr, self.pcsr)
            with open(self.pcsr) as f:
                return f.read()

    def install(self, pem):
        """Install a signed cert (plus any chain, in any order) for the pending key, and load it live."""
        if self.demo:
            raise Invalid("demo mode doesn't install certificates")
        blocks = CERT_PEM_RE.findall(pem or "")
        if not blocks or len(pem) > 200_000:
            raise Invalid("paste the signed certificate in PEM form (-----BEGIN CERTIFICATE-----), chain optional")
        with self.lock:
            if not os.path.exists(self.pkey):
                raise Invalid("no pending key - generate a CSR first")
            tmp_crt, tmp_key = self.cert + ".new", self.key + ".new"
            try:
                shutil.copyfile(self.pkey, tmp_key)
                os.chmod(tmp_key, 0o600)
                leaf = None
                for b in blocks:  # the leaf is the block that matches our key
                    with open(tmp_crt, "w") as f:
                        f.write(b + "\n")
                    try:
                        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(tmp_crt, tmp_key)
                        leaf = b
                        break
                    except ssl.SSLError:
                        continue
                if leaf is None:
                    raise Invalid("none of those certificates matches the pending key - was it signed from this CSR?")
                with open(tmp_crt, "w") as f:
                    f.write("\n".join([leaf] + [b for b in blocks if b != leaf]) + "\n")
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(tmp_crt, tmp_key)
                for path in (self.cert, self.key):
                    if os.path.exists(path):
                        shutil.copy2(path, path + ".bak")
                        os.chmod(path + ".bak", 0o600)
                os.replace(tmp_key, self.key)
                os.replace(tmp_crt, self.cert)
            except OSError as e:
                raise Invalid(f"couldn't write the certificate files: {e}")
            finally:
                for t in (tmp_crt, tmp_key):
                    if os.path.exists(t):
                        os.remove(t)
            for t in (self.pkey, self.pcsr):
                os.remove(t)
            if self.ctx:
                self.ctx.load_cert_chain(self.cert, self.key)  # new connections get the new cert
        return {"ok": True, "live": self.ctx is not None, "cert_path": self.cert, "key_path": self.key,
                "current": self.describe(self.cert)}


# =================================================================== auth ==

class Auth:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "auth.json")
        self.sessions = {}
        self.lock = threading.Lock()

    def configured(self):
        return os.path.exists(self.path)

    def set_password(self, pw):
        salt = secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 300_000).hex()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"salt": salt, "hash": h}, f)

    def check(self, pw):
        with open(self.path) as f:
            a = json.load(f)
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(a["salt"]), 300_000).hex()
        return hmac.compare_digest(h, a["hash"])

    def new_session(self):
        tok = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[tok] = time.time() + 12 * 3600
        return tok

    def valid(self, tok):
        with self.lock:
            exp = self.sessions.get(tok)
            if exp and exp > time.time():
                return True
            self.sessions.pop(tok, None)
            return False

    def drop(self, tok):
        with self.lock:
            self.sessions.pop(tok, None)

    def drop_others(self, keep):
        with self.lock:
            self.sessions = {t: e for t, e in self.sessions.items() if t == keep}


# ==================================================================== web ==

def load_page(name):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), encoding="utf-8") as f:
        return f.read()


LOGIN = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>pfleet</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0e1116;color:#d6dde6;
font:15px system-ui,sans-serif}form{background:#161b22;border:1px solid #262d36;border-radius:12px;padding:28px;width:300px}
h1{margin:0 0 18px;font-size:20px}h1 b{color:#58a6ff}input,button{width:100%;padding:10px;border-radius:8px;font-size:15px;box-sizing:border-box}
input{background:#0e1116;border:1px solid #262d36;color:#d6dde6;margin-bottom:12px}button{background:#58a6ff;border:0;color:#04111f;font-weight:600}
p{color:#f0544f;margin:0 0 10px}</style></head><body><form method="post" action="login"><h1>pf<b>leet</b></h1>{msg}
<input type="password" name="password" placeholder="Password" autofocus required><button>Sign in</button></form></body></html>"""


def make_handler(fleet, hub, auth, ssh, secure, demo, settings, alerts, notifier, store, tls):
    page = load_page("pfleet_ui.html")

    class H(BaseHTTPRequestHandler):
        server_version = "pfleet"
        sys_version = ""

        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="application/json", headers=()):
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def token(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "pfleet":
                    return v
            return ""

        def authed(self):
            return auth.valid(self.token())

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 2_000_000:
                raise Invalid("request too large")
            return self.rfile.read(n) if n else b""

        def do_GET(self):
            u = urlparse(self.path)
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in ("/", "/index.html"):
                return self.send(200, page if self.authed() else LOGIN.replace("{msg}", "<p>demo password: demo</p>" if demo else ""),
                                 "text/html; charset=utf-8")
            if not self.authed():
                return self.send(401, {"error": "sign in"})
            try:
                if u.path == "/api/fleet":
                    out = []
                    for fw in fleet.firewalls():
                        h = fleet.db.q("SELECT * FROM health WHERE fw_id=?", (fw["id"],))
                        b = fleet.db.q("SELECT ts FROM backups WHERE fw_id=? ORDER BY ts DESC LIMIT 1", (fw["id"],))
                        if h:
                            h = h[0]
                            h["data"] = json.loads(h["data"]) if h["data"] else None
                        fw.update(health=h or None, last_backup=b[0]["ts"] if b else None)
                        out.append(fw)
                    return self.send(200, {"firewalls": out, "poll": fleet.poll_s, "demo": demo, "version": VERSION,
                                           "alerts": alerts.listing()["active"]})
                if u.path == "/api/alerts":
                    return self.send(200, alerts.listing())
                if u.path == "/api/maint":
                    certs, ups, now = [], [], time.time()
                    muted = settings.cert_ignored()
                    for fw in fleet.firewalls():
                        h = fleet.db.q("SELECT data FROM health WHERE fw_id=?", (fw["id"],))
                        d = json.loads(h[0]["data"]) if h and h[0]["data"] else {}
                        for c in d.get("certs") or []:
                            certs.append(dict(c, fw=fw["name"], client=fw["client"], fw_id=fw["id"],
                                              days=round((c["expires"] - now) / 86400, 1) if c.get("expires") else None,
                                              muted=f"{fw['id']}:{c.get('refid')}" in muted))
                        up = fleet.db.q("SELECT * FROM updates WHERE fw_id=?", (fw["id"],))
                        up = up[0] if up else {"ts": None, "data": None, "error": None}
                        ud = json.loads(up["data"]) if up["data"] else None
                        ready = (ud or {}).get("ready")
                        ups.append({"fw": fw["name"], "client": fw["client"], "fw_id": fw["id"],
                                    "version": d.get("version"), "ts": up["ts"], "error": up["error"], "data": ud,
                                    "todo": readiness(d.get("version"), ready) if ready else None})
                    certs.sort(key=lambda c: c["days"] if c["days"] is not None else 1e9)
                    return self.send(200, {"certs": certs, "updates": ups, "cert_days": settings.num("cert_days"),
                                           "checking": fleet.updates_busy.locked()})
                if u.path == "/api/settings":
                    return self.send(200, {"settings": settings.public(), "status": {
                        "alert_last_error": notifier.last_error, "alert_last_ok": notifier.last_ok,
                        "offsite": fleet.offsite_status, "age_installed": bool(shutil.which("age")),
                        "prune": fleet.last_prune, "logs": store.info()}})
                if u.path == "/api/logs/search":
                    ip, port = qs.get("ip", "").strip(), qs.get("port", "").strip()
                    if ip and not re.match(r"^[0-9A-Fa-f:.*]{1,45}$", ip):
                        raise Invalid("IP: digits, dots/colons, and * as a wildcard (e.g. 203.0.113.*)")
                    if port and not (port.isdigit() and 0 < int(port) <= 65535):
                        raise Invalid("port must be a number")
                    num = lambda k: float(qs[k]) if qs.get(k) else None  # noqa: E731
                    rows = store.search(clean_text(qs.get("fw"), 64), ip, port, qs.get("action", ""),
                                        num("since"), num("until"), 5000 if qs.get("format") == "csv" else 500)
                    if qs.get("format") == "csv":
                        buf = io.StringIO()
                        w = csv.writer(buf)
                        w.writerow(LogStore.COLS)
                        for r in rows:
                            r["ts"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
                            w.writerow([r[c] for c in LogStore.COLS])
                        return self.send(200, buf.getvalue(), "text/csv; charset=utf-8",
                                         [("Content-Disposition", 'attachment; filename="pfleet-logs.csv"')])
                    return self.send(200, {"rows": rows, "limited": len(rows) >= 500})
                if u.path == "/api/backups":
                    return self.send(200, fleet.db.q(
                        "SELECT id, fw_id, ts, sha, size, reason FROM backups WHERE fw_id=? ORDER BY ts DESC LIMIT 200",
                        (int(qs.get("fw", 0)),)))
                if u.path == "/api/backup/diff":
                    return self.send(200, fleet.diff(int(qs.get("id", 0))))
                if u.path == "/api/backup/raw":
                    b = fleet.db.q("SELECT b.path, f.name FROM backups b JOIN firewalls f ON f.id=b.fw_id WHERE b.id=?",
                                   (int(qs.get("id", 0)),))
                    if not b:
                        return self.send(404, {"error": "not found"})
                    with open(b[0]["path"], "rb") as f:
                        data = f.read()
                    fn = f'config-{b[0]["name"]}-{os.path.basename(b[0]["path"])}'
                    return self.send(200, data, "application/xml",
                                     [("Content-Disposition", f'attachment; filename="{fn}"')])
                if u.path == "/api/changes":
                    rows = fleet.db.q("SELECT * FROM changes ORDER BY ts DESC LIMIT 100")
                    for r in rows:
                        r["results"] = json.loads(r["results"])
                        r["params"] = json.loads(r["params"])
                    return self.send(200, rows)
                if u.path == "/api/logs":
                    return self.send(200, hub.snapshot(qs.get("fw")))
                if u.path == "/api/tls":
                    return self.send(200, tls.info())
                if u.path == "/api/pubkey":
                    return self.send(200, {"pubkey": ssh.pubkey()})
                return self.send(404, {"error": "not found"})
            except Invalid as e:
                return self.send(400, {"error": str(e)})
            except Exception as e:  # noqa: BLE001
                return self.send(500, {"error": str(e)})

        def do_POST(self):
            u = urlparse(self.path)
            try:
                if u.path == "/login":
                    pw = parse_qs(self.body().decode()).get("password", [""])[0]
                    if auth.check(pw):
                        tok = auth.new_session()
                        flags = "; Secure" if secure else ""
                        self.send_response(303)
                        self.send_header("Location", "./")
                        self.send_header("Set-Cookie", f"pfleet={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200{flags}")
                        self.send_header("Content-Length", "0")
                        return self.end_headers()
                    time.sleep(1.5)
                    return self.send(401, LOGIN.replace("{msg}", "<p>Wrong password</p>"), "text/html; charset=utf-8")
                # API: session cookie + custom header (blocks cross-site form posts)
                if not self.authed() or self.headers.get("X-Pfleet") != "1":
                    return self.send(401, {"error": "sign in"})
                p = json.loads(self.body() or b"{}")
                if u.path == "/logout":
                    auth.drop(self.token())
                    return self.send(200, {"ok": True})
                if u.path == "/api/firewalls/add":
                    fw = validate_firewall(p)
                    try:
                        fid = fleet.db.x("INSERT INTO firewalls(name, client, host, port, user, log_ip, created) "
                                         "VALUES(?,?,?,?,?,?,?)", (fw["name"], fw["client"], fw["host"], fw["port"],
                                                                   fw["user"], fw["log_ip"], time.time()))
                    except sqlite3.IntegrityError:
                        raise Invalid("a firewall with that name already exists")
                    hub.ipmap_ts = 0
                    threading.Thread(target=fleet.poll, args=(fleet.get(fid),), daemon=True).start()
                    return self.send(200, {"ok": True, "id": fid})
                if u.path == "/api/firewalls/update":
                    fw = validate_firewall(p)
                    fleet.db.x("UPDATE firewalls SET name=?, client=?, host=?, port=?, user=?, log_ip=? WHERE id=?",
                               (fw["name"], fw["client"], fw["host"], fw["port"], fw["user"], fw["log_ip"], int(p["id"])))
                    hub.ipmap_ts = 0
                    return self.send(200, {"ok": True})
                if u.path == "/api/firewalls/delete":
                    fid = int(p["id"])
                    fleet.db.x("DELETE FROM firewalls WHERE id=?", (fid,))
                    fleet.forget(fid)
                    return self.send(200, {"ok": True, "note": "backup files kept on disk"})
                if u.path == "/api/poll":
                    ok = fleet.poll(fleet.get(int(p["id"])))
                    return self.send(200, {"ok": bool(ok)})
                if u.path == "/api/backup":
                    return self.send(200, fleet.safe_backup(fleet.get(int(p["id"])), "manual"))
                if u.path == "/api/push":
                    return self.send(200, fleet.push(p.get("kind"), p.get("params") or {},
                                                     p.get("targets") or [], bool(p.get("dry", True)), p.get("first")))
                if u.path == "/api/undo":
                    return self.send(200, fleet.undo(int(p.get("id") or 0), bool(p.get("dry", True))))
                if u.path == "/api/password":
                    if demo:
                        raise Invalid("the password can't be changed in demo mode")
                    new = p.get("new") or ""
                    if not auth.check(p.get("current") or ""):
                        time.sleep(1.5)
                        raise Invalid("current password is wrong")
                    if len(new) < MIN_PASSWORD:
                        raise Invalid(f"new password must be at least {MIN_PASSWORD} characters")
                    auth.set_password(new)
                    auth.drop_others(self.token())
                    return self.send(200, {"ok": True})
                if u.path == "/api/cert/sign":
                    return self.send(200, fleet.sign_cert(p))
                if u.path == "/api/tls/csr":
                    cn, san, _ = cert_names(p.get("cn"), p.get("san"))
                    return self.send(200, {"csr": tls.new_csr(cn, san, p.get("keytype") or "rsa2048")})
                if u.path == "/api/tls/install":
                    return self.send(200, tls.install(p.get("cert") or ""))
                if u.path == "/api/tls/sign":
                    payload, _ = validate_cert(dict(p, mode="generate", use="server", pfx_pass="",
                                                    descr=p.get("descr") or "pfleet web UI"))
                    cn = payload["dn"]["commonName"]
                    csr = tls.new_csr(cn, payload["san"], p.get("keytype") or "rsa2048")
                    payload.update(mode="csr", csr=csr, dn={}, keytype="", keysize=0)
                    res = fleet.sign_cert(p, (payload, f"pfleet web certificate {cn} ({payload['days']} days)"))
                    res.pop("key", None)
                    if demo:
                        res["note"] = "demo mode - signed with a placeholder, nothing installed"
                        return self.send(200, res)
                    return self.send(200, dict(res, install=tls.install(res["cert"] + res["chain"])))
                if u.path == "/api/settings":
                    settings.set_many(validate_settings(p))
                    return self.send(200, {"ok": True})
                if u.path == "/api/alerts/test":
                    if not notifier.configured():
                        raise Invalid("set an alert email + SMTP server, or a webhook URL, and save first")
                    errs = notifier.deliver("[pfleet] test alert", "This is a test alert from pfleet. If you can read it, alerts work.\n")
                    return self.send(200, {"ok": not errs, "error": "; ".join(errs)})
                if u.path == "/api/offsite/test":
                    try:
                        fleet.offsite_test()
                    except Invalid:
                        raise
                    except Exception as e:  # noqa: BLE001
                        return self.send(200, {"ok": False, "error": str(e)})
                    return self.send(200, {"ok": True})
                if u.path == "/api/certs/mute":
                    key = f"{int(p['fw_id'])}:{clean_text(p.get('refid'), 64)}"
                    ign = settings.cert_ignored()
                    (ign.add if p.get("mute") else ign.discard)(key)
                    settings.set_many({"cert_ignore": json.dumps(sorted(ign))})
                    return self.send(200, {"ok": True})
                if u.path == "/api/updates/check":
                    fws = [fleet.get(int(p["id"]))] if p.get("id") else fleet.firewalls()
                    if fleet.updates_busy.locked():
                        raise Invalid("an update check is already running")
                    threading.Thread(target=fleet.check_updates_all, args=(fws,), daemon=True).start()
                    return self.send(200, {"ok": True})
                if u.path == "/api/nexus/probe":
                    return self.send(200, ssh.call(fleet.get(int(p["id"])), "nexus_probe", {}, timeout=120))
                if u.path == "/api/prune":
                    return self.send(200, {"ok": True, "removed": fleet.prune()})
                return self.send(404, {"error": "not found"})
            except Invalid as e:
                return self.send(400, {"error": str(e)})
            except Exception as e:  # noqa: BLE001
                return self.send(500, {"error": str(e)})

    return H


# =================================================================== main ==

def main():
    ap = argparse.ArgumentParser(description="pfleet - pfSense fleet manager")
    ap.add_argument("--data", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "pfleet-data"))
    ap.add_argument("--web-host", default="0.0.0.0")
    ap.add_argument("--web-port", type=int, default=8443)
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--syslog-port", type=int, default=5140)
    ap.add_argument("--poll", type=int, default=60, help="seconds between health checks")
    ap.add_argument("--backup-hours", type=float, default=6, help="hours between scheduled backups")
    ap.add_argument("--set-password", action="store_true")
    ap.add_argument("--demo", action="store_true", help="fake fleet; touches nothing")
    ap.add_argument("--version", action="version", version=f"pfleet {VERSION}")
    a = ap.parse_args()

    os.umask(0o077)  # db, keys, backups: owner only
    if a.demo:
        a.data = a.data + "-demo"
    os.makedirs(a.data, mode=0o700, exist_ok=True)
    auth = Auth(a.data)

    if a.set_password:
        pw = getpass.getpass("New pfleet password: ")
        if len(pw) < MIN_PASSWORD:
            sys.exit(f"password must be at least {MIN_PASSWORD} characters")
        if pw != getpass.getpass("Again: "):
            sys.exit("passwords differ")
        auth.set_password(pw)
        return print("password saved")
    if a.demo and not auth.configured():
        auth.set_password("demo")
    if not auth.configured():
        sys.exit("No password yet. Run:  python3 pfleet.py --set-password")

    db = DB(os.path.join(a.data, "pfleet.db"))
    settings = Settings(db)
    notifier = Notifier(settings)
    alerts = Alerts(db, notifier)
    ssh = DemoSSH() if a.demo else SSH(a.data)
    fleet = Fleet(db, ssh, a.data, a.poll if not a.demo else 15, a.backup_hours, settings, alerts)
    if a.demo and not fleet.firewalls():
        for name, client, host in [("acme-hq", "Acme Dental", "10.10.0.1"), ("acme-branch2", "Acme Dental", "10.20.0.1"),
                                   ("bolt-main", "Bolt Logistics", "172.16.5.1"), ("bolt-warehouse-down", "Bolt Logistics", "172.16.9.1"),
                                   ("cedar-office", "Cedar Law", "192.168.50.1")]:
            db.x("INSERT INTO firewalls(name, client, host, port, user, created) VALUES(?,?,?,22,'admin',?)",
                 (name, client, host, time.time()))
    store = LogStore(os.path.join(a.data, "logs.db"), settings)
    hub = LogHub(fleet, store)

    threading.Thread(target=fleet.scheduler, daemon=True).start()
    threading.Thread(target=store.writer, daemon=True).start()
    threading.Thread(target=hub.demo if a.demo else hub.listen,
                     args=() if a.demo else ("0.0.0.0", a.syslog_port), daemon=True).start()

    secure = bool(a.tls_cert and a.tls_key)
    tls = WebTLS(a.data, a.tls_cert, a.tls_key, a.demo)
    srv = ThreadingHTTPServer((a.web_host, a.web_port), make_handler(fleet, hub, auth, ssh, secure, a.demo,
                                                                    settings, alerts, notifier, store, tls))
    if secure:
        srv.socket = tls.context().wrap_socket(srv.socket, server_side=True)
    else:
        print("[web] WARNING: no TLS - your password crosses the network in clear text. See README.")
    print(f"[web] http{'s' if secure else ''}://{a.web_host}:{a.web_port}" + ("   (demo password: demo)" if a.demo else ""))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
