# Roadmap

## v0.1.0 — Wi-Fi diagnostics (current)

- System, network, wireless, hardware, and driver collection
- Opt-in journal excerpts
- Best-effort redaction with audit summary
- Markdown and JSON reports with SHA-256 fingerprint
- 93 automated tests, CI on Python 3.10–3.13

## v0.2.0 — DNS and routing diagnostics (recommended next)

**Why this module first:** it reuses the most existing infrastructure. The
routing table is already collected for Wi-Fi, the `CommandRunner` allow-list and
redactor already handle everything needed, and DNS problems are one of the most
common follow-up questions after "Wi-Fi connects but nothing loads".

**Scope:**

1. **Resolver configuration** — read `/etc/resolv.conf` (nameservers, search
   domains, options). Redact nothing here by default except any home paths;
   nameserver IPs are redacted with the existing IPv4/IPv6 rules.
2. **Resolver service status** — detect `systemd-resolved` via
   `systemctl is-active systemd-resolved` and `resolvectl status` when present
   (output parsed defensively, redacted).
3. **Hosts file summary** — count entries in `/etc/hosts` without reproducing
   them (avoids leaking local hostnames).
4. **Routing analysis** — promote the existing default-route data into
   dedicated findings: no default route, multiple default routes, default route
   not via the expected interface.
5. **Connectivity signal (optional, opt-in)** — a single `ping -c1 -W2` to a
   public resolver, **only** with an explicit `--check-connectivity` flag. This
   is the only network egress BugBundle would ever perform, so it must be
   off by default, documented, and covered by a privacy test that asserts no
   network code runs without the flag. (If the maintainers prefer zero network
   egress, drop this item and rely on routing/resolver data only.)

**New CLI:** `bugbundle collect dns`.

**New collectors:** `collector/dns.py`, additions to `collector/findings.py`.

**Tests:** resolv.conf parsing fixtures, resolvectl output fixtures, redaction of
nameserver IPs, missing-command handling, and the no-egress-without-flag
guarantee.

## Later (not scheduled)

- Bluetooth diagnostics (`bluetoothctl`, rfkill already collected)
- Audio diagnostics (PipeWire/PulseAudio/ALSA)
- Storage, USB, display/GPU, boot/systemd modules

Each follows the same collector → findings → reporter pipeline and the
`bugbundle modules` registry.