<div align="center">

# BugBundle

### Privacy-first Linux diagnostics for better bug reports.

Privacy-first Linux Wi-Fi diagnostics CLI that collects system, network, adapter, and driver context, redacts identifiers, and creates reviewable Markdown or JSON support reports.

<p>
  <a href="https://github.com/ivvos/bugbundle/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/ivvos/bugbundle?style=flat-square&color=7c3aed"></a>
  <a href="https://github.com/ivvos/bugbundle/blob/main/LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776ab?style=flat-square&logo=python&logoColor=white">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/platform-Linux-facc15?style=flat-square&logo=linux&logoColor=111827">
</p>

<p>
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-collects">Features</a> ·
  <a href="#privacy-by-design">Privacy</a> ·
  <a href="#documentation">Documentation</a>
</p>

</div>

---

## What is BugBundle?

BugBundle is a local-only command-line tool for collecting the technical context people commonly need when troubleshooting Linux Wi-Fi problems. It gathers system, network, adapter, driver, and service information, redacts identifying values, and creates a Markdown or JSON report for you to review before sharing.

> **No uploads. No passwords. No root. No system changes.**
>
> Redaction is best-effort: always inspect the complete report before sharing it.

## What it collects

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
        <li>SHA-256 report fingerprint</li>
      </ul>
    </td>
  </tr>
</table>

## Quick start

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

## Usage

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

In an interactive terminal, BugBundle opens with a title-card banner
("present day. present time.") and frames the report with an "at a glance"
summary panel — verdict, findings by severity, wireless state, service state,
redaction count and trace time — followed by a styled preview. Sections are numbered as
`layer 00`, `layer 01`, `layer 02` in the terminal chrome. Styling is disabled
automatically when output is piped or redirected, so `--stdout` always emits
clean Markdown or JSON. The Markdown report itself opens with an italic
epigraph and an "At a glance" verdict table.

### Safe output handling

- Reports are created with owner-only permissions (`0600`).
- Existing report files are never silently overwritten. Use `--force` to replace one.
- In non-interactive use, BugBundle writes directly unless `--stdout` is selected.
- Findings distinguish confirmed observations from possible causes; they do not claim to have fixed a problem.
- Every finding includes a safe `next_step` you can act on yourself; BugBundle never applies it.

## Privacy by design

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

## Documentation

- [Privacy policy](docs/PRIVACY.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Development guide](docs/DEVELOPMENT.md)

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
  <sub>Built for safer, clearer Linux troubleshooting.</sub>
</div>
