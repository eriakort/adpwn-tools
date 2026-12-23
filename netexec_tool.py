"""NetExec (nxc) wrappers.

Successor to CrackMapExec, maintained by the Pennyw0rth community.
Install: pipx install netexec   or   apt install netexec
"""
from __future__ import annotations

import shlex
from tools._async_runner import run_sync


def nxc_ldap(
    host: str,
    username: str,
    password: str,
    extra: str = "",
    timeout: int = 180,
) -> dict:
    """Generic nxc ldap runner. extra is additional flags/modules."""
    cmd = ["nxc", "ldap", host, "-u", username, "-p", password]
    if extra:
        cmd += shlex.split(extra)
    return run_sync(cmd, timeout=timeout)


def nxc_users(
    host: str,
    username: str,
    password: str,
    timeout: int = 120,
) -> dict:
    """Enumerate domain users via nxc ldap --users."""
    return nxc_ldap(host, username, password, "--users", timeout)


def nxc_kerberoast(
    host: str,
    username: str,
    password: str,
    output: str = "kerberoast.txt",
    timeout: int = 180,
) -> dict:
    """Kerberoast via nxc ldap --kerberoasting."""
    return nxc_ldap(host, username, password, f"--kerberoasting {output}", timeout)


def nxc_asreproast(
    host: str,
    username: str,
    password: str,
    output: str = "asreproast.txt",
    timeout: int = 180,
) -> dict:
    """AS-REP roast via nxc ldap --asreproast."""
    return nxc_ldap(host, username, password, f"--asreproast {output}", timeout)


def nxc_bloodhound(
    host: str,
    username: str,
    password: str,
    collection: str = "All",
    timeout: int = 600,
) -> dict:
    """Collect BloodHound data via nxc ldap --bloodhound --collection.

    Default collection is 'All'. Common alternatives: DCOnly, Session, etc.
    Outputs JSON files in the current directory for import into BloodHound.
    """
    extra = f"--bloodhound --collection {collection}"
    return nxc_ldap(host, username, password, extra, timeout)


def nxc_smb(
    host: str,
    username: str,
    password: str,
    extra: str = "",
    timeout: int = 180,
) -> dict:
    """Generic nxc smb runner."""
    cmd = ["nxc", "smb", host, "-u", username, "-p", password]
    if extra:
        cmd += shlex.split(extra)
    return run_sync(cmd, timeout=timeout)


def nxc_run(
    protocol: str,
    host: str,
    username: str,
    password: str,
    extra: str = "",
    timeout: int = 180,
) -> dict:
    """Generic nxc runner for any protocol."""
    cmd = ["nxc", protocol, host, "-u", username, "-p", password]
    if extra:
        cmd += shlex.split(extra)
    return run_sync(cmd, timeout=timeout)
