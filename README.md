<div align="center">

<img src="docs/assets/banner.svg" alt="BugBundle — present day. present time." width="100%">

<br>

**Privacy-first Linux diagnostics for better bug reports.**

<p>
  <a href="https://github.com/ivvos/bugbundle/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/ivvos/bugbundle?style=flat-square&color=ff2e63&labelColor=09090f"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-6be7ff?style=flat-square&labelColor=09090f"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-ff9ecb?style=flat-square&logo=python&logoColor=09090f&labelColor=09090f">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/platform-Linux-ff2e63?style=flat-square&logo=linux&logoColor=09090f&labelColor=09090f">
  <img alt="Local only" src="https://img.shields.io/badge/network-none-6be7ff?style=flat-square&labelColor=09090f">
</p>

<p>
  <a href="#layer-00--what-is-bugbundle">What is it</a> ·
  <a href="#layer-01--what-it-collects">What it collects</a> ·
  <a href="#layer-02--quick-start">Quick start</a> ·
  <a href="#layer-03--usage">Usage</a> ·
  <a href="#layer-04--privacy-by-design">Privacy</a> ·
  <a href="#layer-05--documentation">Docs</a>
</p>

</div>

---

> **No uploads. No passwords. No root. No system changes.**
>
> Redaction is best-effort: always inspect the complete report before sharing it.

---

## LAYER 00 // what is BugBundle

BugBundle is a local-only command-line tool for collecting the technical context people commonly need when troubleshooting Linux Wi-Fi problems. It gathers system, network, adapter, driver, and service information, redacts identifying values, and creates a Markdown or JSON report for you to review before sharing.

```text
  ██████╗ ██╗   ██╗ ██████╗     B U G B U N D L E
  ██╔══██╗██║   ██║██╔════╝     present day. present time.
  ██████╔╝██║   ██║██║  ███╗    privacy-first linux diagnostics
  ██╔══██╗██║   ██║██║   ██║    v0.1.0 // local only
  ██████╔╝╚██████╔╝╚██████╔╝
  ╚═════╝  ╚═════╝  ╚═════╝
  ░▒▓█▓▒░ local trace ░▒▓█▓▒░
```

<details>
<summary><strong>What the terminal output actually looks like</strong></summary>
<br>

<img src="docs/assets/terminal.svg" alt="BugBundle terminal output: Wired-style banner and at-a-glance panel" width="100%">

</details>

---

## LAYER 01 // what it collects

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>System context</h3>
      <ul>
        <li>Distribution and release information</li>
        <li>Kernel, architecture, and Python version</li>
        <li>Redacted hostname</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>Network &amp; Wi-Fi</h3>
      <ul>
        <li>Interfaces, addresses, routes, and link state</li>
        <li>Wireless radio block state</li>
        <li>Channel, frequency, width, and TX power</li>
        <li>NetworkManager, iwd, and networkd status when available</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Hardware &amp; drivers</h3>
      <ul>
        <li>Wireless and PCI/USB adapter details</li>
        <li>Driver, firmware, version, and bus information when available</li>
        <li>Sysfs fallback information</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>Diagnostic context</h3>
      <ul>
        <li>Missing utilities and command failures</li>
        <li>Timeouts recorded as report data</li>
        <li>Confirmed observations separated from possible causes</li>
        <li>Safe next-step guidance for every finding</li>
        <li>SHA-256 report fingerprint</li>
      </ul>
    </td>
  </tr>
</table>

---

## LAYER 02 // quick start

**Requirements:** Linux and Python 3.10 or newer. BugBundle has no runtime dependencies outside the Python standard library.

```bash
# Get the source
git clone https://github.com/ivvos/bugbundle.git
cd bugbundle

# Create and activate an isolated environment
python -m venv .venv
source .venv/bin/activate

# Install BugBundle
python -m pip install -e .

# Check the command is available
bugbundle --version
```

### Optional system utilities

On Arch Linux, these packages provide the most useful diagnostic coverage:

```bash
sudo pacman -S iproute2 iw rfkill pciutils usbutils ethtool kmod
```

BugBundle can still run when some utilities are missing; it records unavailable tools rather than treating every missing dependency as a fatal error. `ip` provides the most useful baseline.

---

## LAYER 03 // usage

Generate a Wi-Fi report. In an interactive terminal, BugBundle previews the report and asks before writing it:

```bash
bugbundle collect wifi
```

Choose an output path or format:

```bash
# Markdown report
bugbundle collect wifi --output report.md

# JSON report
bugbundle collect wifi --format json
bugbundle collect wifi --output report.json

# Print JSON to the terminal without creating a file
bugbundle collect wifi --stdout --format json
```

Optional controls:

```bash
# Include redacted service journal excerpts (opt-in; off by default)
bugbundle collect wifi --include-logs --output report-with-logs.md

# Skip the interactive confirmation (useful in scripts)
bugbundle collect wifi --yes --output report.md

# Replace an existing output file explicitly
bugbundle collect wifi --force --output report.md

# Set the per-command timeout in seconds
bugbundle collect wifi --timeout 10

# Disable terminal styling (NO_COLOR and TERM=dumb are also honoured)
bugbundle --no-color collect wifi

# List available modules and print the installed version
bugbundle modules
bugbundle --version
```

### The interface

In an interactive terminal, BugBundle opens with a title-card banner ("present day. present time.") and frames the report with an **at a glance** summary panel:

```text
╭─ layer 01 // at a glance ────────────────────────────────────────────╮
│ verdict    ✔ no confirmed problems                                   │
│ findings   ● 2 info                                                  │
│ status     2 confirmed · 0 possible                                  │
│ wireless   wlp4s0 · channel 44                                       │
│ service    NetworkManager active · radio enabled                     │
│ privacy    10 values redacted · logs excluded (default)              │
│ trace      0.11s · 3 interfaces · 1 wireless                         │
╰──────────────────────────────────────────────────────────────────────╯
```

- Verdict, findings, wireless, service, and privacy rows are color-coded using the Wired-inspired palette.
- Sections are numbered as `layer 00`, `layer 01`, `layer 02` in the terminal chrome.
- Color depth auto-selects truecolor, 256, or 16 colors from `COLORTERM` / `TERM`.
- Styling is disabled automatically when output is piped or redirected, so `--stdout` always emits clean Markdown or JSON. `NO_COLOR`, `FORCE_COLOR`, `TERM=dumb`, and `--no-color` are honoured.
- The Markdown report itself opens with an italic epigraph and an "At a glance" verdict table.

### Safe output handling

- Reports are created with owner-only permissions (`0600`).
- Existing report files are never silently overwritten. Use `--force` to replace one.
- In non-interactive use, BugBundle writes directly unless `--stdout` is selected.
- Findings distinguish confirmed observations from possible causes; they do not claim to have fixed a problem.
- Every finding includes a safe `next_step` you can act on yourself; BugBundle never applies it.

---

## LAYER 04 // privacy by design

BugBundle is designed to minimise what leaves your machine — because nothing is uploaded by the tool.

| Protection | Behaviour |
| --- | --- |
| Local execution | No telemetry, cloud service, upload, or network connection initiated by BugBundle. |
| Secret exclusion | Does not read Wi-Fi passwords, PSKs, authentication tokens, connection profiles, provisioning files, or environment variables into reports. |
| Identifier redaction | Scrubs IP addresses, SSIDs/BSSIDs, usernames, home paths, hostnames, and email addresses. MAC addresses retain only the vendor prefix. |
| Optional logs | Journal excerpts are collected only with `--include-logs`; collection is limited and the same redaction is applied. |
| No privileged changes | Does not use `sudo`, change system configuration, restart services, or install/remove packages. |
| Safer command execution | Uses a fixed command allow-list, `shell=False`, a minimal environment, and timeouts. |

**Important:** pattern-based redaction cannot guarantee that every unexpected free-form value is removed. Review the full report yourself before sharing it.

---

## Supported scope

| Capability | Status |
| --- | --- |
| Wi-Fi diagnostics on Arch Linux | Supported; primary target |
| Fedora, Ubuntu, Debian, and other Linux distributions | Expected to work; distribution-independent parsers |
| NetworkManager, iwd, and systemd-networkd status | Detected when available |
| Markdown and JSON reports | Supported |
| Optional service journal excerpts | Supported; opt-in |
| Automatic fixes or system configuration changes | Not supported by design |
| Password or secret collection | Never supported |
| Uploads or telemetry | Never supported |
| Bluetooth, audio, display/GPU, boot, storage, and USB diagnostic modules | Planned; not implemented |

---

## LAYER 05 // documentation

- [Privacy policy](docs/PRIVACY.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Quality audit](docs/QUALITY_AUDIT.md)
- [Roadmap](docs/ROADMAP.md)

---

## Contributing

Contributions are welcome. Please preserve the privacy guarantees and add tests for every collector or behaviour change.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest
```

Before opening a pull request, run the test suite and review your changes for accidental collection or disclosure of sensitive data.

## License

BugBundle is released under the [MIT License](LICENSE).

---

<div align="center">

**`present day. present time.`**

<sub>Built for safer, clearer Linux troubleshooting.</sub>

</div>
