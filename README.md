# adpwn-tools

BloodyAD + aclpwn AD privilege-escalation MCP toolkit.

An MCP server that exposes Active Directory privilege-escalation primitives and modern pentesting tool wrappers so AI agents can perform authorized LDAP/ACL, AD CS, and enumeration work against lab or engagement targets. All write operations produce reversible restore journals.

---

## Security Disclaimer

**This toolkit is intended for authorized security testing only.**

- Use it solely against systems and domains for which you have explicit written permission (lab environments, red-team engagements with a signed rules-of-engagement document, or your own infrastructure).
- Unauthorized use against systems you do not own or have permission to test is illegal and may result in criminal or civil liability.
- The authors and contributors accept no responsibility or liability for misuse of this software.
- Write operations create restore journals to aid cleanup, but you are solely responsible for validating changes and restoring systems to their original state.
- Always test in isolated lab environments before any production use.

By using this toolkit you acknowledge that you understand these risks and will use it only for lawful, authorized purposes.

---

## Security considerations (OWASP Top 10)

This is an MCP server that exposes high-impact Active Directory tools to AI agents. The following maps relevant risks from the **OWASP Top 10:2025** (web applications) and the **OWASP Top 10 for LLM Applications** to the current design and recommended mitigations.

| Risk | Relevance to adpwn-tools | Current state / Recommended mitigation |
|------|--------------------------|----------------------------------------|
| **A01 Broken Access Control** | The server exposes powerful write tools (DCSync, GenericAll, RBCD, password reset, etc.). Any client that can reach the MCP server can call them. | Default transport is **stdio** (local process). If you enable HTTP (`mcp.run(transport="streamable-http")`), put it behind strong authentication, network controls, and allow-lists. Never expose the server to untrusted networks. |
| **A02 Security Misconfiguration** | Running with excessive privileges, default Neo4j credentials, or leaving the HTTP transport open. | Prefer stdio. Document and enforce least-privilege for the process that runs `server.py`. Change default Neo4j passwords. |
| **A03 Software Supply Chain Failures** | Depends on `fastmcp`, `ldap3`, BloodyAD, Certipy, NetExec, cryptography, etc. | Pin versions in a lockfile or constraints file. Audit dependencies regularly. Prefer system packages or pipx where possible. |
| **A04 Cryptographic Failures** | Credentials and NTLM hashes are passed as arguments and may appear in process lists, logs, or agent context. | Avoid logging full arguments. Prefer short-lived lab credentials. Do not commit credentials. |
| **A05 Injection** | Generic runners (`bloodyad_run`, `nxc_run`, `certipy_run`) accept free-form extra arguments / subcommands that are passed to subprocesses. | Input is shell-split but still powerful. Treat the MCP server as a privileged component; restrict who can call it. |
| **A07 Authentication Failures** | The MCP server itself has no built-in authentication. | Rely on the transport (stdio = local user, or an authenticated reverse proxy / MCP gateway for HTTP). |
| **A08 Software or Data Integrity Failures** | Restore journals are plain JSON written to `/tmp`. | Journals are for operator use. Protect the host and `/tmp`. Validate journal content before replaying. |
| **A09 Security Logging and Alerting Failures** | Tool calls are not centrally logged by the server. | Add external logging (MCP gateway, process accounting, or a wrapper) for audit trails, especially for write tools. |
| **A10 Mishandling of Exceptional Conditions** | Subprocess wrappers and LDAP operations can fail partially. | Wrappers return structured results. Operators must still verify system state after failures. Restore journals help for successful writes. |
| **LLM Excessive Agency / Prompt Injection** | An agent that can call these tools can perform real AD changes if the prompt is manipulated or the agent is overly permissive. | Run the server only in authorized labs. Use agent-level controls (tool allow-lists, human-in-the-loop for writes, scope limits). The server instructions already warn about authorized use only. |

**Practical recommendations**
- Keep the default **stdio** transport for local use.
- If HTTP is required, terminate TLS and enforce authentication in front of the server.
- Run the process as a low-privilege user with network access only to the intended lab targets.
- Log all tool invocations externally.
- Prefer read-only tools (`*_writable`, `*_find`, `nxc_users`, etc.) during reconnaissance; require explicit confirmation for write tools.
- Always keep restore journals and test the restore path in the lab.

---

## Capabilities

| Family | Tools | Purpose |
|--------|-------|---------|
| **adpwn_*** | `adpwn_add_generic_all`, `adpwn_add_dcsync`, `adpwn_add_group_member`, `adpwn_remove_group_member`, `adpwn_set_owner`, `adpwn_set_password`, `adpwn_add_rbcd`, `adpwn_add_addmember_priv`, `adpwn_restore_journal` | Vendored LDAP ACL primitives (GenericAll, DCSync, RBCD, group membership, WriteOwner, ForceChangePassword). Every write produces a `.restore` journal. |
| **bloodyad_*** | `bloodyad_writable`, `bloodyad_object`, `bloodyad_search`, `bloodyad_run` | Subprocess wrappers for BloodyAD (CravateRouge). Full PtH support. |
| **autobloody_*** | `autobloody_run` | Pathfinding / exploitation against a BloodHound Neo4j instance. |
| **certipy_*** | `certipy_find`, `certipy_req`, `certipy_auth`, `certipy_run` | AD CS enumeration and abuse (ESC paths) via Certipy (Oliver Lyak / ly4k). |
| **nxc_*** | `nxc_users`, `nxc_kerberoast`, `nxc_asreproast`, `nxc_bloodhound`, `nxc_ldap`, `nxc_run` | NetExec (Pennyw0rth) for scalable LDAP/SMB enumeration, Kerberoasting, AS-REP roasting, and BloodHound data collection. |

All tools are exposed through a single FastMCP server (`server.py`). Agents can list tools and call them via the standard MCP protocol (stdio or HTTP).

**Safety:** Use only against authorized lab or engagement targets. Write operations are journaled for easy rollback.

---

## Acknowledgements

This toolkit builds on the excellent work of:

- **BloodyAD** — CravateRouge (Baptiste Crepin) — https://github.com/CravateRouge/bloodyAD
- **aclpwn.py / Invoke-ACLPwn** — Fox-IT — https://github.com/fox-it/aclpwn.py
- **Certipy** — Oliver Lyak (ly4k) — https://github.com/ly4k/Certipy
- **NetExec** (nxc) — Pennyw0rth community (successor to CrackMapExec) — https://github.com/Pennyw0rth/NetExec

The vendored LDAP primitives and MCP wrappers are original to this project; the underlying techniques and reference implementations belong to the authors above.

---

## Directory layout (self-contained)

```
adpwn-tools/          ← clone / push this whole folder
├── adpwn/            ← vendored LDAP-primitive library
│   ├── __init__.py
│   ├── config.py     ← Identity, connect_ldap, AuthError
│   ├── primitives.py ← raw LDAP ACL operations
│   ├── exploitation.py ← ExploitState / restore-journal writer
│   └── restore.py    ← RestoreOperation / RestoreException
├── tools/
│   ├── __init__.py
│   └── _async_runner.py  ← run_sync, launch, fetch helpers
├── adpwn_cli.py      ← standalone CLI (no MCP required)
├── adpwn_tools.py    ← async MCP tool functions
├── autobloody_tool.py ← subprocess wrapper for autobloody
├── bloodyad_tool.py  ← subprocess wrapper for bloodyAD
├── certipy_tool.py   ← subprocess wrapper for Certipy (AD CS)
├── netexec_tool.py   ← subprocess wrapper for NetExec (nxc)
├── server.py         ← FastMCP server entry point
├── test_client.py    ← minimal MCP client sketch
├── examples/
│   ├── bloodhound_to_autobloody.py      ← direct-wrapper end-to-end example
│   └── mcp_bloodhound_autobloody.py   ← pure-MCP client end-to-end example
├── setup.py
├── requirements.txt
└── README.md
```

Everything is self-contained inside this repo — no sibling directories needed.

---

## Installation

### Recommended: virtual environment (required on Kali / PEP 668 systems)

Modern Debian-based systems (including Kali) mark the system Python as externally managed. Do **not** use `--break-system-packages`.

```bash
# From the cloned adpwn-tools directory
python3 -m venv .venv
source .venv/bin/activate

pip install -U pip
pip install -e .          # installs the package + ldap3 + fastmcp + bloodyAD
# optional additional tools
pip install autobloody
pip install certipy-ad    # or: apt install certipy-ad
pipx install netexec      # or: apt install netexec
pip install mcp           # for the pure-MCP client examples
```

After activation, use `python server.py` / `python test_client.py` as normal.

### Alternative: pipx (CLI only)

```bash
pipx install -e .
```

### Notes
- `bloodyAD` currently pulls `cryptography==44.0.2`. If you also have packages that require `cryptography>=45` (e.g. `joserfc`), you may see a resolver warning. The toolkit itself works; pin or upgrade carefully inside the venv if you need both.
- Pass-the-hash over pure LDAP (ldap3) has limitations; prefer the bloodyAD / autobloody subprocess wrappers for full PtH coverage.

---

## MCP server

```bash
# inside the activated venv
python server.py
```

Then point your MCP client (Claude Desktop, Cursor, etc.) at:

```json
{
  "mcpServers": {
    "adpwn-tools": {
      "command": "/absolute/path/to/.venv/bin/python",
      "args": ["/absolute/path/to/server.py"]
    }
  }
}
```

---

## End-to-end examples: BloodHound collection → autobloody

Two versions are provided:

1. **Direct wrappers** — `examples/bloodhound_to_autobloody.py`  
   Imports the Python modules directly. Useful for scripting outside MCP.

2. **Pure MCP** — `examples/mcp_bloodhound_autobloody.py`  
   Talks only to the FastMCP server over stdio. Demonstrates how an agent (or any MCP client) would drive the same flow.

Typical flow (both scripts):

```bash
# 1. Collect data (JSON files land in cwd)
python examples/mcp_bloodhound_autobloody.py

# 2. Import bloodhound_data.zip (or the raw *.json) into BloodHound / Neo4j
#    (GUI Upload Data, or bloodhound-python)

# 3. Once Neo4j is populated, autobloody finds (and optionally applies) paths
```

The pure-MCP script launches `server.py` itself via stdio, lists tools, calls `nxc_bloodhound`, pauses for the import step, then calls `autobloody_run`. Adjust the constants at the top of the file for your lab. BloodHound names are case-sensitive (usually `USER@DOMAIN` and `DOMAIN`).

---

## CLI quick-start

```bash
# Grant DCSync to a low-priv user
python adpwn_cli.py dcsync \
    --host 10.10.11.100 --domain corp.local \
    --user svc-alfresco --password s3rvice \
    --trustee svc-alfresco

# Add member to a group
python adpwn_cli.py add-member \
    --host 10.10.11.100 --domain corp.local \
    --user svc-alfresco --password s3rvice \
    --group "Account Operators" --member svc-alfresco

# Undo all changes from a restore journal
python adpwn_cli.py restore \
    --host 10.10.11.100 --domain corp.local \
    --user svc-alfresco --password s3rvice \
    --file /tmp/adpwn-20261025-090000-abc12.restore
```

Pass-the-hash: use `--nthash <NTHASH>` (bare or `LM:NT`) instead of `--password`.
Note: PtH over pure LDAP (ldap3) has limitations; for full PtH coverage use
`bloodyad_tool.py` or `autobloody_tool.py` which invoke bloodyAD/autobloody
via subprocess.

---

## Restore journals

Every write operation produces a `.restore` JSON file in `/tmp/`.
The file records the before-state of each LDAP write (original SD bytes, original
group membership, etc.).  Running `adpwn_cli.py restore --file <path>` replays
every recorded change in reverse to return the environment to its original state.

`reset_password` operations are marked non-reversible (original password is
never stored); the restore step will warn and skip.

---

## Changes from original repo

| File | Change |
|------|--------|
| `adpwn/` | **Added** – entire package was missing |
| `tools/_async_runner.py` | **Added** – was missing |
| `adpwn_tools.py` | Fixed `_HERE`/`_PARENT` sys.path; renamed `target_group` → `target` |
| `adpwn_cli.py` | No functional changes (parameter was already `target`) |
| `autobloody_tool.py` | Unchanged |
| `bloodyad_tool.py` | Unchanged |
| `server.py` | **Added** – FastMCP server |
| `test_client.py` | **Added** – MCP client sketch |
| `certipy_tool.py` | **Added** – Certipy wrapper |
| `netexec_tool.py` | **Added** – NetExec wrapper (incl. BloodHound collection) |
| `examples/bloodhound_to_autobloody.py` | **Added** – direct-wrapper end-to-end example |
| `examples/mcp_bloodhound_autobloody.py` | **Added** – pure-MCP client end-to-end example |
