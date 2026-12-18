"""Turn collected observations into clearly labelled findings.

A finding is either:

* ``confirmed`` — directly observed by a diagnostic command; or
* ``possible`` — a hypothesis that *may* explain a symptom.

Each finding also carries a safe ``next_step``: guidance a person can act on.
BugBundle never applies the step itself. The analysis never claims that a
problem was fixed.
"""

from __future__ import annotations

from typing import Any

from ..models import CommandIssue, Finding


def analyze(
    *,
    interfaces: list[Any],
    wireless_devices: list[Any],
    radio: Any,
    services: Any,
    adapters: list[Any],
    drivers: list[Any],
    utilities: dict[str, bool],
    routes: list[Any],
    routes_available: bool,
    command_issues: list[CommandIssue],
    logs_included: bool,
) -> list[Finding]:
    findings: list[Finding] = []

    def add(
        status: str,
        severity: str,
        category: str,
        title: str,
        detail: str,
        evidence: list[str] | None = None,
        next_step: str = "",
    ) -> None:
        findings.append(
            Finding(
                status=status,
                severity=severity,
                category=category,
                title=title,
                detail=detail,
                evidence=evidence or [],
                next_step=next_step,
            )
        )

    # --- Tool availability ------------------------------------------------
    missing = sorted(name for name, available in utilities.items() if not available)
    essential_missing = [name for name in ("ip", "iw", "rfkill") if name in missing]
    if essential_missing:
        add(
            "confirmed",
            "error" if "ip" in essential_missing else "warning",
            "environment",
            "Diagnostic utilities are missing",
            "Some information could not be collected. Missing utilities: "
            + ", ".join(essential_missing)
            + ". The report lists every missing utility below.",
            missing,
            "Install the missing diagnostic utilities with your distribution's "
            "package manager, then re-run BugBundle.",
        )
    elif missing:
        add(
            "confirmed",
            "info",
            "environment",
            "Optional utilities are unavailable",
            "Optional utilities not found: " + ", ".join(missing) + ".",
            missing,
            "No action is required unless a specific section below is unavailable; "
            "install the utility only if you need that extra detail.",
        )

    # --- Interfaces -------------------------------------------------------
    if not interfaces and utilities.get("ip"):
        add(
            "confirmed",
            "error",
            "network",
            "No network interfaces were detected",
            "`ip addr` returned no interfaces. The interface listing may be incomplete.",
            next_step="Confirm the kernel network stack is available and that `ip` is "
            "working, then re-run BugBundle.",
        )
    wireless_ifaces = [iface for iface in interfaces if iface.is_wireless]
    if not wireless_ifaces and not wireless_devices:
        if utilities.get("ip") and utilities.get("iw"):
            add(
                "confirmed",
                "info",
                "wireless",
                "No Wi-Fi interface was detected",
                "Neither sysfs nor `iw dev` reported a wireless interface. "
                "This is expected on systems without a Wi-Fi adapter.",
                next_step="If a Wi-Fi adapter is attached, check that its driver is "
                "loaded (`lspci -k`).",
            )
        else:
            add(
                "possible",
                "warning",
                "wireless",
                "Wi-Fi interface could not be determined",
                "Required detection utilities were unavailable, so the absence of a "
                "wireless interface is not confirmed.",
                next_step="Install `iw` (and `ip`) and re-run BugBundle to confirm "
                "whether a Wi-Fi interface exists.",
            )

    for iface in wireless_ifaces:
        if not iface.is_up:
            add(
                "confirmed",
                "warning",
                "wireless",
                f"Wireless interface {iface.name} is administratively down",
                "The interface flags do not include UP.",
                [f"{iface.name}: operstate={iface.operstate or 'unknown'}"],
                f"Enable {iface.name} through your network manager or desktop "
                "settings. BugBundle does not change interface state.",
            )
        elif not iface.has_carrier:
            add(
                "confirmed",
                "warning",
                "wireless",
                f"Wireless interface {iface.name} has no carrier",
                "The interface is up but reports no lower-layer link.",
                [f"{iface.name}: operstate={iface.operstate or 'unknown'}"],
                "Check that Wi-Fi is enabled and associated in your network manager, "
                "then reconnect to the network.",
            )
        elif (iface.operstate or "").upper() == "DORMANT":
            add(
                "possible",
                "info",
                "wireless",
                f"Wireless interface {iface.name} is in DORMANT state",
                "DORMANT can indicate an association or authentication problem, but "
                "it can also be normal for some drivers.",
                [f"{iface.name}: operstate=DORMANT"],
                "If connectivity is failing, reconnect to the network and re-run with "
                "--include-logs to inspect journal evidence.",
            )
        if not any(addr.family == "inet" for addr in iface.addresses):
            add(
                "confirmed",
                "warning",
                "network",
                f"No IPv4 address on {iface.name}",
                "The interface has no DHCP or static IPv4 lease at collection time.",
                next_step=f"Check the DHCP/client configuration for {iface.name} in "
                "your network manager.",
            )

    # --- Radio ------------------------------------------------------------
    if radio.hard_blocked:
        add(
            "confirmed",
            "error",
            "radio",
            "Wi-Fi radio is hard blocked",
            "A hardware rfkill switch or firmware state blocks the radio. "
            "BugBundle does not change this state.",
            next_step="Check the physical wireless switch or firmware setting; a hard "
            "block cannot be cleared from software.",
        )
    elif radio.soft_blocked:
        add(
            "confirmed",
            "error",
            "radio",
            "Wi-Fi radio is soft blocked",
            "A software rfkill block is active. BugBundle does not change this state.",
            next_step="Enable Wi-Fi from your network manager or desktop settings. "
            "BugBundle does not change radio state.",
        )
    elif not radio.available:
        add(
            "possible",
            "info",
            "radio",
            "Radio block state is unknown",
            "Neither rfkill nor sysfs rfkill data was available.",
            next_step="Install `rfkill` and re-run BugBundle to read the radio block "
            "state.",
        )

    # --- Routing ----------------------------------------------------------
    defaults = [route for route in routes if route.destination == "default"]
    if routes_available and not defaults:
        add(
            "confirmed",
            "warning",
            "routing",
            "No default route is configured",
            "Outbound traffic has no default gateway according to the routing table.",
            next_step="Check the connection and DHCP/gateway configuration in your "
            "network manager.",
        )
    elif len(defaults) > 1:
        add(
            "possible",
            "info",
            "routing",
            "Multiple default routes are present",
            "More than one default route exists; traffic may leave via an interface "
            "other than Wi-Fi.",
            [f"via {route.device or 'unknown'} (metric {route.metric if route.metric is not None else 'n/a'})" for route in defaults],
            "Confirm which interface should carry default traffic and review route "
            "metrics.",
        )
    wifi_connected = any(
        device.device_type in {"wifi", "wireless"} and device.state.startswith("connected")
        for device in services.nm_devices
    )
    if wifi_connected and defaults and not any(
        route.device in {dev.interface for dev in wireless_devices} for route in defaults
    ):
        add(
            "possible",
            "warning",
            "routing",
            "Default route may not use the Wi-Fi interface",
            "NetworkManager reports a connected Wi-Fi device, but the default route "
            "points to a different interface. This can explain apparent Wi-Fi "
            "connectivity problems.",
            next_step="Review route metrics and connection priorities if traffic should "
            "use the Wi-Fi interface.",
        )

    # --- Services ---------------------------------------------------------
    states = (
        services.network_manager.state,
        services.iwd.state,
        services.systemd_networkd.state,
    )
    if states and all(state in {"inactive", "unknown", "failed"} for state in states):
        add(
            "possible",
            "warning",
            "services",
            "No active network management service was detected",
            "NetworkManager, iwd and systemd-networkd were all reported as inactive "
            "or unavailable. Wi-Fi may need to be configured by another mechanism.",
            [f"NetworkManager={states[0]}", f"iwd={states[1]}", f"systemd-networkd={states[2]}"],
            "Start or configure a network manager (NetworkManager, iwd or "
            "systemd-networkd) for your system.",
        )
    if services.iwd.state == "active" and services.network_manager.state == "active":
        add(
            "possible",
            "info",
            "services",
            "Both iwd and NetworkManager are active",
            "Two wireless management services are running; which one controls an "
            "interface depends on the local configuration.",
            next_step="Confirm which service manages each wireless interface to avoid "
            "conflicting control.",
        )
    if not adapters and not drivers:
        add(
            "possible",
            "info",
            "hardware",
            "No wireless adapter details were collected",
            "lspci, lsusb, ethtool or sysfs data was unavailable, so hardware "
            "identification is incomplete.",
            next_step="Install `pciutils`/`usbutils` if needed and re-run BugBundle to "
            "identify the adapter.",
        )
    for driver in drivers:
        if not driver.driver:
            add(
                "possible",
                "warning",
                "driver",
                f"Driver for {driver.interface} could not be identified",
                "Neither ethtool nor sysfs reported a driver name.",
                next_step="Check that the kernel driver is loaded and bound to the "
                "device (`lspci -k`, `modinfo`).",
            )
        elif not driver.firmware_version:
            add(
                "possible",
                "info",
                "driver",
                f"No firmware version reported for {driver.interface}",
                "An absent firmware version is not proof of a firmware problem, but "
                "it may be worth checking the adapter's firmware package.",
                next_step="If driver problems are suspected, check the adapter firmware "
                "package with your distribution's package manager.",
            )

    # --- Command execution / privacy --------------------------------------
    for issue in command_issues:
        if issue.error == "timeout":
            add(
                "confirmed",
                "warning",
                "diagnostics",
                f"Diagnostic command timed out: {issue.command}",
                "The command was stopped after the configured timeout. Its output is "
                "not included in this report.",
                next_step="Re-run with a larger --timeout, or investigate why the "
                "command is slow on this system.",
            )
        elif issue.error in {"permission_denied", "nonzero_exit", "invalid_json", "os_error"}:
            add(
                "confirmed",
                "info",
                "diagnostics",
                f"Diagnostic command failed: {issue.command}",
                f"Failure type: {issue.error}. The collector continued without this data.",
                next_step="Review the command issue details in section 8, then re-run "
                "with a longer timeout or check permissions if the data is needed.",
            )

    if not logs_included:
        add(
            "confirmed",
            "info",
            "privacy",
            "Logs were not included",
            "Log collection is opt-in. Re-run with --include-logs if logs are needed; "
            "review them carefully because redaction is best-effort.",
            next_step="Re-run with --include-logs only if journal excerpts are needed, "
            "then read every line before sharing.",
        )

    return findings
