"""Load and check the deployment config (config.toml).

The config holds the SSH login credentials, so it lives only in the deployment
directory (RPM: /etc/vm-access-mcp/, container: mounted at /config), never in
git. config.example.toml in the repo shows the format with no real values.

    [defaults]                      # optional; every key can be set per host
    user = "mcpread"                # login on the VM; root is refused
    private_key_file = "id_ed25519" # relative to this file; or inline:
    # private_key = '''<the whole key file, PEM text>'''
    # passphrase = "..."            # only if the key has one
    known_hosts = "known_hosts"     # required: host keys are always checked
    read_paths = ["/var/log"]       # where ls and cat may look
    log_paths = ["/var/log"]        # where tail may look

    [hosts.example-dev]             # the name clients use
    hostname = "example-dev.example.invalid"
    port = 22

Like ssh, startup fails if the config or key file can be read by anyone but
its owner, so a copy with loose permissions is noticed at once.
"""

import os
import posixpath
import re
import stat
import tomllib
from dataclasses import dataclass

import asyncssh

_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
# Paths may only use these characters (see remote.SAFE_PATH).
_PATH = re.compile(r"/[A-Za-z0-9._/+@:,=-]*")
_HOST_KEYS = {"hostname", "port", "user", "private_key", "private_key_file",
              "passphrase", "known_hosts", "read_paths", "log_paths"}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Host:
    name: str
    hostname: str
    port: int
    user: str
    key: asyncssh.SSHKey
    known_hosts: str
    read_paths: tuple[str, ...]
    log_paths: tuple[str, ...]

    def public(self) -> dict:
        """What clients may see: no key, no passphrase."""
        return {"name": self.name, "hostname": self.hostname, "user": self.user,
                "read_paths": list(self.read_paths), "log_paths": list(self.log_paths)}


def check_private(path: str) -> None:
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"{path} is not a regular file")
    if st.st_mode & 0o077:
        raise ConfigError(f"{path} is readable by others (mode {oct(st.st_mode & 0o777)}); chmod 600 it")


def _roots(value, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{where}: needs a non-empty list of absolute paths")
    roots = []
    for r in value:
        if not isinstance(r, str) or not _PATH.fullmatch(r) or ".." in r.split("/"):
            raise ConfigError(f"{where}: bad path {r!r}")
        roots.append(posixpath.normpath(r) if r != "/" else "/")
    return tuple(roots)


def load(path: str) -> dict[str, Host]:
    check_private(path)
    base = os.path.dirname(os.path.abspath(path))
    with open(path, "rb") as f:
        doc = tomllib.load(f)
    unknown = set(doc) - {"defaults", "hosts"}
    if unknown:
        raise ConfigError(f"unknown top-level keys: {sorted(unknown)}")
    defaults = doc.get("defaults", {})
    hosts_doc = doc.get("hosts", {})
    if not hosts_doc:
        raise ConfigError("no [hosts.<name>] sections")

    hosts = {}
    for name, h in hosts_doc.items():
        where = f"hosts.{name}"
        if not _NAME.fullmatch(name):
            raise ConfigError(f"{where}: name may use only letters, digits, . _ -")
        bad = (set(h) | set(defaults)) - _HOST_KEYS
        if bad:
            raise ConfigError(f"{where}: unknown keys {sorted(bad)}")
        c = {**defaults, **h}

        hostname = c.get("hostname")
        user = c.get("user")
        if not hostname or not user:
            raise ConfigError(f"{where}: hostname and user are required")
        if user == "root":
            raise ConfigError(f"{where}: logging in as root is refused; use a low-privilege account")

        if "private_key" in c:
            try:
                key = asyncssh.import_private_key(c["private_key"], c.get("passphrase"))
            except (asyncssh.KeyImportError, ValueError) as e:
                raise ConfigError(f"{where}: private_key: {e}") from None
        elif "private_key_file" in c:
            kpath = os.path.join(base, c["private_key_file"])
            check_private(kpath)
            try:
                key = asyncssh.read_private_key(kpath, c.get("passphrase"))
            except (asyncssh.KeyImportError, OSError, ValueError) as e:
                raise ConfigError(f"{where}: private_key_file: {e}") from None
        else:
            raise ConfigError(f"{where}: private_key or private_key_file is required")

        kh = c.get("known_hosts")
        if not kh:
            raise ConfigError(f"{where}: known_hosts is required (host keys are always checked)")
        kh = os.path.join(base, kh)
        if not os.path.isfile(kh):
            raise ConfigError(f"{where}: known_hosts file {kh} not found")

        hosts[name] = Host(
            name=name, hostname=hostname, port=int(c.get("port", 22)), user=user,
            key=key, known_hosts=kh,
            read_paths=_roots(c.get("read_paths", ["/var/log"]), f"{where}.read_paths"),
            log_paths=_roots(c.get("log_paths", ["/var/log"]), f"{where}.log_paths"),
        )
    return hosts
