"""
adpwn-tools MCP server
Exposes BloodyAD-style LDAP privilege-escalation primitives
and the bloodyAD / autobloody / Certipy / NetExec subprocess wrappers.

All write operations produce a restore journal.
Use only against authorized lab or engagement targets.
"""

from fastmcp import FastMCP

import adpwn_tools
import bloodyad_tool
import autobloody_tool
import certipy_tool
import netexec_tool

mcp = FastMCP(
    "adpwn-tools",
    instructions=(
        "Active Directory privilege-escalation toolkit. "
        "All write operations produce a restore journal. "
        "Use only against authorized lab or engagement targets."
    ),
)

# ---------- Vendored LDAP primitives (from adpwn_tools.py) ----------

@mcp.tool
async def adpwn_add_generic_all(
    host: str, domain: str, username: str, password: str,
    target: str, trustee: str, nthash: str = ""
) -> dict:
    """Grant GenericAll on target to trustee. Writes restore journal."""
    return await adpwn_tools.adpwn_add_generic_all(
        host, domain, username, password, target, trustee, nthash
    )

@mcp.tool
async def adpwn_add_dcsync(
    host: str, domain: str, username: str, password: str,
    trustee: str, nthash: str = ""
) -> dict:
    """Grant DCSync rights (GetChanges + GetChangesAll) on the domain to trustee."""
    return await adpwn_tools.adpwn_add_dcsync(
        host, domain, username, password, trustee, nthash
    )

@mcp.tool
async def adpwn_add_group_member(
    host: str, domain: str, username: str, password: str,
    group: str, member: str, nthash: str = ""
) -> dict:
    """Add member to an AD group. Writes restore journal."""
    return await adpwn_tools.adpwn_add_group_member(
        host, domain, username, password, group, member, nthash
    )

@mcp.tool
async def adpwn_remove_group_member(
    host: str, domain: str, username: str, password: str,
    group: str, member: str, nthash: str = ""
) -> dict:
    """Remove member from an AD group."""
    return await adpwn_tools.adpwn_remove_group_member(
        host, domain, username, password, group, member, nthash
    )

@mcp.tool
async def adpwn_set_owner(
    host: str, domain: str, username: str, password: str,
    target: str, new_owner: str, nthash: str = ""
) -> dict:
    """Change owner of an AD object (WriteOwner abuse). Writes restore journal."""
    return await adpwn_tools.adpwn_set_owner(
        host, domain, username, password, target, new_owner, nthash
    )

@mcp.tool
async def adpwn_set_password(
    host: str, domain: str, username: str, password: str,
    target: str, new_password: str, nthash: str = ""
) -> dict:
    """Force-reset a user password (ForceChangePassword). Original password not stored."""
    return await adpwn_tools.adpwn_set_password(
        host, domain, username, password, target, new_password, nthash
    )

@mcp.tool
async def adpwn_add_rbcd(
    host: str, domain: str, username: str, password: str,
    target: str, trustee: str, nthash: str = ""
) -> dict:
    """Configure Resource-Based Constrained Delegation on a computer object."""
    return await adpwn_tools.adpwn_add_rbcd(
        host, domain, username, password, target, trustee, nthash
    )

@mcp.tool
async def adpwn_add_addmember_priv(
    host: str, domain: str, username: str, password: str,
    target: str, trustee: str, nthash: str = ""
) -> dict:
    """Grant AddMember right on a group to trustee. Writes restore journal."""
    return await adpwn_tools.adpwn_add_addmember_priv(
        host, domain, username, password, target, trustee, nthash
    )

@mcp.tool
async def adpwn_restore_journal(
    host: str, domain: str, username: str, password: str,
    restore_file: str, nthash: str = ""
) -> dict:
    """Replay a restore journal to undo prior LDAP changes."""
    return await adpwn_tools.adpwn_restore_journal(
        host, domain, username, password, restore_file, nthash
    )

# ---------- BloodyAD subprocess wrappers ----------

@mcp.tool
def bloodyad_writable(
    host: str, domain: str, username: str, password: str,
    detail: bool = True, otype: str = "ALL", right: str = "ALL"
) -> dict:
    """List writable objects via bloodyAD 'get writable'."""
    return bloodyad_tool.bloodyad_writable(
        host, domain, username, password, detail, otype, right
    )

@mcp.tool
def bloodyad_object(
    host: str, domain: str, username: str, password: str,
    target: str, attr: str = ""
) -> dict:
    """Get a single AD object (optionally specific attributes) via bloodyAD."""
    return bloodyad_tool.bloodyad_object(
        host, domain, username, password, target, attr
    )

@mcp.tool
def bloodyad_search(
    host: str, domain: str, username: str, password: str,
    ldap_filter: str, attr: str = ""
) -> dict:
    """LDAP search via bloodyAD 'get search'."""
    return bloodyad_tool.bloodyad_search(
        host, domain, username, password, ldap_filter, attr
    )

@mcp.tool
def bloodyad_run(
    host: str, domain: str, username: str, password: str,
    subcommand: str, secure: bool = False, extra: str = ""
) -> dict:
    """Generic bloodyAD runner. subcommand is everything after global flags."""
    return bloodyad_tool.bloodyad_run(
        host, domain, username, password, subcommand, secure, extra
    )

# ---------- autobloody wrapper ----------

@mcp.tool
def autobloody_run(
    host: str, dbsource: str, dbtarget: str, dbpassword: str,
    password: str = "", domain: str = "", username: str = "",
    dburi: str = "bolt://host.docker.internal:7687",
    dbuser: str = "neo4j", yes: bool = False
) -> dict:
    """Run autobloody pathfinding / exploitation against a BloodHound Neo4j instance."""
    return autobloody_tool.autobloody_run(
        host=host, dbsource=dbsource, dbtarget=dbtarget, dbpassword=dbpassword,
        password=password, domain=domain, username=username,
        dburi=dburi, dbuser=dbuser, yes=yes
    )

# ---------- Certipy (AD CS) wrappers — by Oliver Lyak (ly4k) ----------

@mcp.tool
def certipy_find(
    host: str, domain: str, username: str, password: str,
    vulnerable: bool = True, enabled: bool = True
) -> dict:
    """Enumerate AD CS configuration and vulnerable templates (ESC1-ESC17)."""
    return certipy_tool.certipy_find(
        host, domain, username, password, vulnerable, enabled
    )

@mcp.tool
def certipy_req(
    host: str, domain: str, username: str, password: str,
    ca: str, template: str, upn: str = ""
) -> dict:
    """Request a certificate from a (vulnerable) template."""
    return certipy_tool.certipy_req(
        host, domain, username, password, ca, template, upn
    )

@mcp.tool
def certipy_auth(
    pfx: str, password: str = ""
) -> dict:
    """Authenticate with a certificate (pass-the-cert) to obtain TGT / NTLM hash."""
    return certipy_tool.certipy_auth(pfx, password)

@mcp.tool
def certipy_run(subcommand: str) -> dict:
    """Generic Certipy runner."""
    return certipy_tool.certipy_run(subcommand)

# ---------- NetExec (nxc) wrappers — Pennyw0rth community ----------

@mcp.tool
def nxc_users(
    host: str, username: str, password: str
) -> dict:
    """Enumerate domain users via NetExec LDAP."""
    return netexec_tool.nxc_users(host, username, password)

@mcp.tool
def nxc_kerberoast(
    host: str, username: str, password: str, output: str = "kerberoast.txt"
) -> dict:
    """Kerberoast via NetExec LDAP."""
    return netexec_tool.nxc_kerberoast(host, username, password, output)

@mcp.tool
def nxc_asreproast(
    host: str, username: str, password: str, output: str = "asreproast.txt"
) -> dict:
    """AS-REP roast via NetExec LDAP."""
    return netexec_tool.nxc_asreproast(host, username, password, output)

@mcp.tool
def nxc_bloodhound(
    host: str, username: str, password: str, collection: str = "All"
) -> dict:
    """Collect BloodHound data via NetExec LDAP (--bloodhound --collection)."""
    return netexec_tool.nxc_bloodhound(host, username, password, collection)

@mcp.tool
def nxc_ldap(
    host: str, username: str, password: str, extra: str = ""
) -> dict:
    """Generic NetExec LDAP runner."""
    return netexec_tool.nxc_ldap(host, username, password, extra)

@mcp.tool
def nxc_run(
    protocol: str, host: str, username: str, password: str, extra: str = ""
) -> dict:
    """Generic NetExec runner for any protocol (smb, ldap, winrm, …)."""
    return netexec_tool.nxc_run(protocol, host, username, password, extra)

if __name__ == "__main__":
    mcp.run()  # stdio by default; use mcp.run(transport="streamable-http") for HTTP
