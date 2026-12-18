# vm-access-mcp

An MCP server that lets Claude sessions run a small, fixed set of read-only
commands (ls, cat, tail) on dev/test VMs over SSH. The server holds the SSH
login; sessions never see it. The server arrives in REL-5087.

## AI use

Portions of the code in this repository were developed with the
assistance of AI tools (Claude Code). All AI-assisted code was reviewed
by NOIRLab engineering staff in accordance with NOIRL-POL-006 and the
Software Engineering Team AI Use Procedure.
