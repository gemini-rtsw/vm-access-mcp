# vm-access-mcp

An MCP server that lets Claude sessions run a small, fixed set of **read-only**
commands on VMs over SSH. The server holds the SSH login; a session only names
a host and a path, and never sees a key or password.

| Tool | Runs on the VM | Where |
|---|---|---|
| `list_hosts` | nothing: lists the configured hosts and their allowed paths | |
| `ls` | `ls -la --time-style=long-iso -- <path>` | under the host's `read_paths` |
| `cat` | `cat -- <path>` (first `max_bytes`, default 64 KiB) | under the host's `read_paths` |
| `tail` | `tail -n <lines> -- <path>` (at most 5000 lines, no follow) | under the host's `log_paths` |

That table is the whole allowlist (`ALLOWED` in `src/remote.py`, plus
`readlink -e`, used internally to resolve symlinks before the path check).
Anything that writes gets added later, on purpose, as its own tool.

## Scope: dev/test VMs only

Under SWENG-PROC-001 section 8, a team-built MCP server needs no registration
only while it connects to dev/test systems with no production credentials.
Register it with ITOps-Cybersecurity before pointing it at anything in
production. Claude gets no access to production in any case (team working
agreement).

## How it stays read-only and contained

- Clients never send a command line. Each tool builds argv from a fixed
  template; `remote._run` refuses any program not in `ALLOWED`. Arguments are
  shell-quoted.
- Paths must be absolute, use only `A-Z a-z 0-9 / . _ + @ : , = -`, contain no
  `..`, and lie under the host's configured directories (default `/var/log`).
  The server resolves symlinks on the VM (`readlink -e`) and checks the result
  again, so a link cannot lead outside.
- SSH: the host key must match `known_hosts`; no agent, no forwarding, no
  `~/.ssh/config`, key authentication only. Logging in as `root` is refused.
  Use a dedicated low-privilege account on each VM: it is the real boundary.
- Output is capped (`MAX_OUTPUT_BYTES`), each command times out
  (`CMD_TIMEOUT_S`), and at most `MAX_CONCURRENT` run at once.
- The HTTP endpoint requires a bearer token (`MCP_TOKEN`) and only answers
  requests addressed to the host's own name (DNS-rebinding guard).
- Every command and every refusal is logged (`journalctl -u vm-access-mcp` or
  `docker logs vm-access-mcp`).

## Credentials

The credentials go in the **deployment directory**, never in git:

- `config.toml`: hosts, login user, key reference (format:
  [`config.example.toml`](config.example.toml)),
- the private key (`id_ed25519`), or inline in `config.toml`,
- `known_hosts` for the VMs.

`.gitignore` excludes these names. Each file must be mode 600 and owned by
the account the server runs as; the server refuses to start otherwise.
`MCP_TOKEN` is in the settings file (`/etc/sysconfig/vm-access-mcp` or
`vm-access-mcp.env`), also mode 600.

Make a dedicated key pair, and on each VM a low-privilege account that has
the public key in its `authorized_keys`:

```
ssh-keygen -t ed25519 -N '' -C vm-access-mcp -f id_ed25519
ssh-keyscan -t ed25519 <vm-fqdn> >> known_hosts   # then compare the fingerprint on the VM
```

## Install

CI (gemini-rtsw-ci, type C lightweight, EL9) builds two things from each
commit on `main`: the image `ghcr.io/gemini-rtsw/vm-access-mcp:<version>-git<hash>`
and an RPM pinned to it. Both ways of running it use the same settings file
and the same container hardening (`--read-only`, `--cap-drop ALL`,
`no-new-privileges`, credentials mounted read-only at `/config`).

### RPM and systemd (hosts with sudo)

```
sudo dnf install vm-access-mcp-<full NVR>
sudo install -m 600 -o vm-access-mcp -g vm-access-mcp config.toml id_ed25519 known_hosts /etc/vm-access-mcp/
sudo vi /etc/sysconfig/vm-access-mcp        # set MCP_TOKEN (openssl rand -hex 32)
sudo systemctl enable --now vm-access-mcp
journalctl -u vm-access-mcp                 # "loaded N host(s): ..." then "Uvicorn running"
```

The RPM creates the `vm-access-mcp` system user; only it can read
`/etc/vm-access-mcp`, and the container runs as that user. The unit pins its
own image tag and pulls it as `software` when it is missing. Roll back with
`sudo dnf downgrade vm-access-mcp-<previous full NVR>` and
`sudo systemctl restart vm-access-mcp`.

### Container, no sudo

From the RPM of one build, on an open host:

```
rpm2cpio vm-access-mcp-<NVR>.rpm | cpio -idm './usr/share/vm-access-mcp/*'
docker save ghcr.io/gemini-rtsw/vm-access-mcp:<version>-git<hash> | gzip > vm-access-mcp-<version>-git<hash>.tar.gz
```

On the target host, in the deployment directory:

```
vm-access-mcp.yaml  vm-access-mcp.env  config/{config.toml,id_ed25519,known_hosts}
chmod 700 config; chmod 600 config/* vm-access-mcp.env    # and set MCP_TOKEN
docker load -i vm-access-mcp-<version>-git<hash>.tar.gz
RUN_AS=$(id -u):$(id -g) docker compose --env-file vm-access-mcp.env -f vm-access-mcp.yaml up -d
docker logs vm-access-mcp
```

Don't run both ways on one host: they use the same container name and port.

### Connect a client

```
claude mcp add -s user --transport http vm-access-mcp http://<host>:8002/mcp \
  --header "Authorization: Bearer <MCP_TOKEN>"
```

Then in a session: `list_hosts`, and `tail` of a log on one host.

## Develop

```
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt httpx
.venv/bin/python -m unittest discover -s tests          # offline safety-rule tests
mkdir -p config && chmod 700 config                      # dev credentials (gitignored)
.venv/bin/python src/server.py --config config/config.toml               # stdio
MCP_TOKEN=... .venv/bin/python src/server.py --http --config config/config.toml
MCP_TOKEN=... .venv/bin/python test_client.py http://localhost:8002/mcp <host> /var/log/messages
./gemini-rtsw-ci/build_rpm.sh --profile lightweight --el 9
```

## AI use

Portions of the code in this repository were developed with the
assistance of AI tools (Claude Code). All AI-assisted code was reviewed
by NOIRLab engineering staff in accordance with NOIRL-POL-006 and the
Software Engineering Team AI Use Procedure.
