# BugBundle Quality Audit — v0.1.0

*Audit performed: 2026-11-23*
*Baseline: 84 tests passing*

---

## Summary

BugBundle v0.1.0 is a well-architected, privacy-first Linux diagnostic tool with solid foundations. The codebase demonstrates good engineering practices: clear module separation, comprehensive test coverage with mocked fixtures, strong privacy guarantees, and a safe command execution layer.

However, several correctness issues and hardening opportunities were identified during this audit.

---

## Findings by Severity

### Critical

#### C1: Service State Detection Ignores Actual State on Non-Zero Exit
**File:** `src/bugbundle/collector/wireless.py`, function `_service_state()` (lines 273-283)

**Evidence:**
```python
result = runner.run(["systemctl", "is-active", unit])
state = result.stdout.strip().lower() if result.ok else "inactive"  # BUG HERE
```
When `systemctl is-active` returns exit code 1 (inactive), 3 (not running), or 4 (not installed), the stdout still contains the actual state (`inactive`, `failed`, `activating`, etc.). The current code discards this and hardcodes `"inactive"`.

**Impact:** A service in `failed` state is reported as `inactive`. This misleads users and breaks diagnostic logic that depends on accurate service states.

**Test Case:** Simulated `systemctl is-active NetworkManager` returning `"failed"` with exit code 1 → reported as `"inactive"`.

---

#### C2: rfkill -J Parser Doesn't Handle Numeric Blocked States
**File:** `src/bugbundle/collector/wireless.py`, function `parse_rfkill_json()` (line 96)

**Evidence:**
```python
"soft_blocked": str(entry.get("soft", "")).lower() == "blocked",
```
The `rfkill -J` output can contain `"soft": "1"` / `"hard": "0"` (numeric strings) in addition to `"blocked"` / `"unblocked"`. The parser only checks for `"blocked"`.

**Impact:** On systems where rfkill outputs numeric values, soft/hard block detection fails silently.

**Test Case:** `{"soft": "1", "hard": "0"}` → parsed as `soft_blocked=False, hard_blocked=False` (should be `True, False`).

---

#### C3: MAC Address Redaction Misses Dot-Separated and No-Separator Formats
**File:** `src/bugbundle/privacy/redactor.py`, `MAC_RE` regex (lines 23-25)

**Evidence:**
```python
MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f:.\-])((?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:.\-])"
)
```
Only matches colon (`:`) or hyphen (`-`) separated MACs. Does not match:
- Dot-separated: `aa.bb.cc.11.22.33`
- No separator: `aabbcc112233`

**Impact:** MAC addresses in these formats leak unredacted.

**Test Case:** `redact_text("aa.bb.cc.11.22.33")` returns `"aa.bb.cc.11.22.33"` (unredacted).

---

#### C4: Missing GitHub Actions CI Workflow
**File:** N/A (missing `.github/workflows/`)

**Evidence:** No CI configuration found in repository.

**Impact:** No automated testing on push/PR, no packaging validation, no multi-Python-version testing.

---

### High

#### H1: CLI Overwrites Existing Files Without Warning
**File:** `src/bugbundle/cli.py`, `_collect_wifi()` (lines 140-148)

**Evidence:** `destination.write_text(text)` unconditionally overwrites. No `--force` flag, no prompt when file exists and `--yes` is used.

**Impact:** User data loss risk when re-running with same output path.

---

#### H2: Service State "failed" Not Properly Reported
**File:** `src/bugbundle/collector/wireless.py`, function `_service_state()`

**Evidence:** Related to C1. When a service is in `failed` state (systemd reports this), the code reports `inactive` because it only reads stdout on `result.ok == True`.

**Impact:** Users cannot distinguish between a service that is stopped vs. a service that crashed.

---

#### H3: Package Build Warning — Deprecated License Classifier
**File:** `pyproject.toml`, line 18

**Evidence:** `"License :: OSI Approved :: MIT License"` classifier is deprecated per PEP 639. Should use `license = { file = "LICENSE" }` or SPDX expression.

**Impact:** Build warnings, non-standard metadata.

---

#### H4: lspci Parser Device Field Includes PCI IDs
**File:** `src/bugbundle/collector/hardware.py`, function `parse_lspci_nnk()` (line 88)

**Evidence:** Device field gets the remainder after vendor name, which includes PCI IDs in brackets: `"Wireless 8260 [8086:24f3]"`.

**Impact:** Redundant data; PCI IDs already available in `pci_ids` field.

---

### Medium

#### M1: IPv6 Regex Could Match Invalid Addresses
**File:** `src/bugbundle/privacy/redactor.py`, `IPV6_RE` (lines 27-33)

**Evidence:** The regex is complex and may match invalid IPv6 addresses or fail to match valid compressed forms. No validation via `ipaddress.IPv6Address` before redaction (though the replacement function does validate).

**Impact:** Potential over/under-redaction of edge-case IPv6 addresses.

---

#### M2: No Coverage Reporting in Test Configuration
**File:** `pyproject.toml`, `tool.pytest.ini_options`

**Evidence:** No `--cov` or coverage configuration.

**Impact:** Cannot track test coverage trends.

---

#### M3: Missing Type Annotations in Some Modules
**Files:** Various collector modules

**Evidence:** Some functions lack return type annotations or have `Any` where specific types would improve maintainability.

**Impact:** Reduced IDE support, harder refactoring.

---

#### M4: Journalctl Log Limit Constants Not Configurable
**File:** `src/bugbundle/collector/logs.py` (lines 15-16)

**Evidence:** `MAX_LINES_PER_UNIT = 120` and `MAX_CHARS_PER_UNIT = 20_000` are hardcoded.

**Impact:** Cannot adjust for verbose logging environments without code change.

---

#### M5: Command Timeout Not Propagated to Subprocess Consistently
**File:** `src/bugbundle/utils/commands.py`, `run()` method (line 109)

**Evidence:** `limit = self.timeout if timeout is None else timeout` — per-call timeout override works, but the default timeout is set at runner creation and cannot be changed per-collector.

**Impact:** All commands share same timeout; some commands (e.g., `journalctl`) may need longer.

---

### Low

#### L1: Dot-Separated MAC in sysfs Not Handled
**File:** `src/bugbundle/utils/fs.py` — not directly, but sysfs sometimes exposes MACs in different formats.

**Impact:** Minor; sysfs typically uses colon format.

---

#### L2: Error Message for Invalid Timeout Could Be Clearer
**File:** `src/bugbundle/cli.py`, line 96-98

**Evidence:** `"error: --timeout must be greater than zero"` — doesn't show the invalid value.

**Impact:** Slightly confusing UX.

---

#### L3: No `--force` Flag for File Overwrite
**File:** `src/bugbundle/cli.py`

**Impact:** Automation scripts must handle file existence externally.

---

#### L4: Help Text for `--include-logs` Doesn't Mention Redaction Scope
**File:** `src/bugbundle/cli.py`, line 43-45

**Evidence:** Help says "include opt-in NetworkManager/iwd journal excerpts (redacted)" but doesn't mention that SSIDs from connection names are also scrubbed from logs.

**Impact:** Users may not realize full privacy protection scope.

---

## Positive Findings

- ✅ No `shell=True` usage anywhere
- ✅ No network imports (`socket`, `requests`, `urllib`, etc.)
- ✅ No privileged commands (`sudo`, `pkexec`, package managers)
- ✅ No environment variable collection
- ✅ Forbidden path guards for credential directories
- ✅ Interface name validation prevents command injection
- ✅ Symlink protection in file reads
- ✅ Output size limits (200k chars/command, 120 lines/log unit)
- ✅ Redaction is idempotent and deterministic
- ✅ Report fingerprint (SHA-256) for integrity
- ✅ Reports written with 0600 permissions
- ✅ Comprehensive test suite with mocked commands (84 passing)
- ✅ Clear separation of confirmed vs. possible findings
- ✅ Privacy policy accurately reflects implementation
- ✅ Wheel and sdist build successfully
- ✅ Editable install works

---

## Recommended Fix Priority

1. **C1, C2, C3** — Correctness bugs affecting core functionality
2. **C4** — CI workflow for ongoing quality
3. **H1, H2, H3** — User-facing issues and packaging
4. **M1-M5** — Maintainability and configurability
5. **L1-L4** — Polish and UX improvements

---

## Test Coverage Notes

Current test suite: **84 tests passing**

Coverage gaps identified:
- No tests for dot-separated / no-separator MAC redaction
- No tests for numeric rfkill blocked states
- No tests for service "failed" state
- No tests for file overwrite behavior
- No tests for CLI `--force` (doesn't exist yet)
- No integration tests for real command execution (by design — uses mocks)
- No property-based tests for redaction edge cases

---

## Environment Tested

- **Python:** 3.14.10 (also compatible with 3.10+)
- **OS:** Arch Linux (kernel 7.3.5-arch1-1)
- **Tools available:** ip, iw, iwconfig, nmcli, rfkill, lspci, lsusb, ethtool, modinfo, systemctl, journalctl, hostnamectl, uname

*Multi-distribution testing not performed — relies on mocked fixtures.*