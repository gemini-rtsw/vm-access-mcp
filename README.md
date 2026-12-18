# vm-access-mcp

An MCP server that lets Claude sessions run a small, fixed set of **read-only**
commands on VMs over SSH. The server holds the SSH login; a session only names
a host and a path, and never sees a key or password.

For investigating problems: files, processes, services, logs and logins.
Nothing writes, restarts, kills or changes state.

| Tool | Runs on the VM | Limits |
|---|---|---|
| `list_hosts` | nothing: lists the configured hosts and their allowed paths | |
| `ls` | `ls -la --time-style=long-iso -- <path>` | under `read_paths` |
| `cat` | `cat -- <path>` | under `read_paths`; first `max_bytes` (64 KiB) |
| `tail` | `tail -n <lines> -- <path>` | under `log_paths`; 5000 lines, no follow |
| `head` | `head -n <lines> -- <path>` | under `read_paths` or `log_paths`; 5000 lines |
| `wc` | `wc -l -c -- <path>` | under `read_paths` or `log_paths` |
| `grep` | `grep -n -H -I -m <n> -F\|-E [-i] [-r] -e <pattern> -- <path>` | under `read_paths` or `log_paths`; 5000 matches per file; `-r` does not follow symlinks |
| `host_info` | `uptime`, `hostname -f`, `uname -a`, `free -m` | |
| `df` | `df -hPT`, `df -iP` | |
| `ps` | `ps -eww -o pid,ppid,user,stat,etime,pcpu,pmem,rss,args --sort=-pcpu` | filtered here by `match`; 2000 lines |
| `top` | `top -b -n 1 -w 200` | one pass; summary plus `limit` (500) processes |
| `ss` | `ss -tulnp` | process names only for the login's own processes |
| `who` | `who -H` | |
| `last` | `last -F -w -n <n>` | 500 entries |
| `systemctl_status` | `systemctl status --no-pager --full --lines=<n> -- <unit>` | one plain unit name; 200 journal lines |
| `systemctl_is_active` | `systemctl is-active -- <units>` | 50 units |
| `journalctl` | `journalctl --no-pager -o short-iso -n <n> [--unit=] [--since=] [--until=] [--priority=] [--grep=] [--dmesg]` | 5000 lines; no follow; times and priorities validated |
| `rpm_query` | `rpm -q <name>`, or `rpm -qa --qf ...` filtered here by `match` | |

That table is the whole allowlist (`ALLOWED` in `src/remote.py`, plus
`readlink -e`, used internally to resolve symlinks before the path check).
`remote._read_only` checks again, independently of the tool code, that
`systemctl` gets only `status`/`is-active`, `rpm` only `-q`/`-qa`, `hostname`
no name, `top` batch mode, and `journalctl` only the options above. Every
command runs under `timeout` on the VM, so it ends there too. Anything that
writes gets added later, on purpose, as its own tool.

Deliberately left out: anything that needs root or sudo, and `docker`
(the Docker socket is root on the host).

## Deployment and scope

The server runs on a VM inside the bastion network, the only place that can
reach the target VMs. IT opens its port (8002) to the team's workstations;
clients connect directly over HTTPS, with a certificate from IT and the
`MCP_TOKEN` bearer token. No SSH tunnels, no stdio over SSH.

Gate before any production VM goes into `config.toml`:

- Register the server with ITOps-Cybersecurity. Under SWENG-PROC-001
  section 8, a team-built MCP server is exempt only while it connects to
  dev/test systems and holds no production credentials.
- The team working agreement gives Claude no access to production, not even
  reads. Production hosts stay out until the team lead changes that rule.

Until then, configure dev/test VMs only.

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
  Put it in the `systemd-journal` group so `journalctl` and
  `systemctl_status` can show system logs (read-only); nothing else.
- Output is capped (`MAX_OUTPUT_BYTES`), each command times out
  (`CMD_TIMEOUT_S`), and at most `MAX_CONCURRENT` run at once.
- The endpoint is HTTPS only: the server refuses to start without a valid
  certificate and key (checked at start; it logs the names and expiry, and
  warns 30 days ahead). It requires a bearer token (`MCP_TOKEN`) and only
  answers requests addressed to the host's own name (DNS-rebinding guard).
- Every command and every refusal is logged (`journalctl -u vm-access-mcp` or
  `docker logs vm-access-mcp`).

## Credentials and certificate

Everything secret or host-specific goes in the **config directory** on the
server VM (RPM: `/etc/vm-access-mcp`, mounted read-only at `/config`;
compose: `config/` next to the compose file), never in git:

| File | Holds | Mode |
|---|---|---|
| `config.toml` | hosts, login user, allowed paths ([`config.example.toml`](config.example.toml)) | 600 |
| `id_ed25519` | SSH private key (or inline in `config.toml`) | 600 |
| `known_hosts` | each VM's host key; required | 600 |
| `tls.crt` | IT's certificate: server certificate first, then intermediates | 644 or 600 |
| `tls.key` | its private key | 600 |

All owned by the account the server runs as; the server refuses to start if
`config.toml`, the SSH key or the TLS key can be read by others.
`.gitignore` excludes these names (and `*.key`, `*.pem`, `*.crt`, `*.env`).
`MCP_TOKEN` is in the settings file (`/etc/sysconfig/vm-access-mcp` or
`vm-access-mcp.env`), mode 600. The step-by-step setup is in the team doc
"vm-access-mcp: access token and VM login setup".

## Install

CI (gemini-rtsw-ci, type C lightweight, EL9) builds two things from each
commit on `main`: the image `ghcr.io/gemini-rtsw/vm-access-mcp:<version>-git<hash>`
and an RPM pinned to it. Both ways of running it use the same settings file
and the same container hardening (`--read-only`, `--cap-drop ALL`,
`no-new-privileges`, config directory mounted read-only at `/config`).

### RPM and systemd (the server VM, with sudo)

```
sudo dnf install vm-access-mcp-<full NVR>
sudo install -m 600 -o vm-access-mcp -g vm-access-mcp config.toml id_ed25519 known_hosts tls.key /etc/vm-access-mcp/
sudo install -m 644 -o vm-access-mcp -g vm-access-mcp tls.crt /etc/vm-access-mcp/
sudo sh -c 'sed -i "s/^MCP_TOKEN=.*/MCP_TOKEN=$(openssl rand -hex 32)/" /etc/sysconfig/vm-access-mcp'
sudo systemctl enable --now vm-access-mcp
journalctl -u vm-access-mcp   # "loaded N host(s)", "TLS certificate ... valid until", "Uvicorn running on https://"
```

The RPM creates the `vm-access-mcp` system user; only it can read
`/etc/vm-access-mcp`, and the container runs as that user. The unit pins its
own image tag and pulls it as `software` when it is missing. Roll back with
`sudo dnf downgrade vm-access-mcp-<previous full NVR>` and
`sudo systemctl restart vm-access-mcp`. A new certificate from IT: replace
`tls.crt` and `tls.key`, then restart.

### Container, no sudo

From the RPM of one build, on an open host:

```
rpm2cpio vm-access-mcp-<NVR>.rpm | cpio -idm './usr/share/vm-access-mcp/*'
docker save ghcr.io/gemini-rtsw/vm-access-mcp:<version>-git<hash> | gzip > vm-access-mcp-<version>-git<hash>.tar.gz
```

On the server VM, in the deployment directory:

```
vm-access-mcp.yaml  vm-access-mcp.env  config/{config.toml,id_ed25519,known_hosts,tls.crt,tls.key}
chmod 700 config; chmod 600 config/* vm-access-mcp.env
sed -i "s/^MCP_TOKEN=.*/MCP_TOKEN=$(openssl rand -hex 32)/" vm-access-mcp.env
docker load -i vm-access-mcp-<version>-git<hash>.tar.gz
RUN_AS=$(id -u):$(id -g) docker compose --env-file vm-access-mcp.env -f vm-access-mcp.yaml up -d
docker logs vm-access-mcp
```

Don't run both ways on one host: they use the same container name and port.

### Connect a client

If IT's certificate comes from an internal CA, Claude Code must trust that
CA: save the CA certificate (e.g. `~/.claude/noirlab-it-ca.crt`) and set
`"env": {"NODE_EXTRA_CA_CERTS": "<that path>"}` in `~/.claude/settings.json`
(the same way the universe MCP server is set up). Then:

```
read -rsp 'vm-access-mcp token: ' VM_MCP_TOKEN; echo
claude mcp add --transport http --scope user vm-access-mcp https://<server-vm-fqdn>:8002/mcp --header "Authorization: Bearer $VM_MCP_TOKEN"
unset VM_MCP_TOKEN
```

Use the name the certificate lists. Then in a session: `/mcp` shows it
connected; ask for `list_hosts`. Never `--scope project`: that writes the
token into the repo's `.mcp.json`.

## Develop

```
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt httpx
.venv/bin/python -m unittest discover -s tests          # offline safety-rule tests
mkdir -p config && chmod 700 config                      # dev credentials (gitignored)
.venv/bin/python src/server.py --config config/config.toml               # stdio
MCP_TOKEN=... TLS_CERT_FILE=config/tls.crt TLS_KEY_FILE=config/tls.key \
  .venv/bin/python src/server.py --http --config config/config.toml
MCP_TOKEN=... MCP_CA_FILE=<test CA> .venv/bin/python test_client.py https://localhost:8002/mcp <host> /var/log/messages
./gemini-rtsw-ci/build_rpm.sh --profile lightweight --el 9
```

`ALLOW_PLAIN_HTTP=1` serves plain HTTP for local tests without a certificate;
never on the server VM.

## AI use

Portions of the code in this repository were developed with the
assistance of AI tools (Claude Code). All AI-assisted code was reviewed
by NOIRLab engineering staff in accordance with NOIRL-POL-006 and the
Software Engineering Team AI Use Procedure.
