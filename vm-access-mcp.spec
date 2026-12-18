# vm-access-mcp: MCP server that runs read-only commands on VMs over SSH,
# shipped as a container for the gemini-rtsw-ci pipeline. The RPM installs a
# systemd unit (which pulls and runs the image built from this same commit),
# a system user that alone can read the credentials directory
# /etc/vm-access-mcp, and, for hosts without sudo, the docker compose files
# (%{_datadir}/%{name}). It ships no credentials: config.example.toml only.

# $GIT_HASH is passed in by build_rpm.sh; git is only the fallback.
%define git_hash %(if [ -n "$GIT_HASH" ]; then echo "$GIT_HASH"; else git rev-parse --short HEAD 2>/dev/null || echo nogit; fi)
%global appimage ghcr.io/gemini-rtsw/vm-access-mcp

Name:      vm-access-mcp
Version:   0.1.0
Release:   1.git%{git_hash}%{?dist}
Summary:   MCP server for read-only ls/cat/tail on VMs over SSH
License:   Proprietary
Source0:   %{name}-%{version}.tar.gz
BuildArch: noarch
BuildRequires: systemd-rpm-macros
Requires:  systemd
Requires(pre): shadow-utils

%description
Runs the vm-access-mcp container as a systemd service. It serves an MCP
endpoint over HTTPS (https://<host>:8002/mcp, certificate from IT, bearer
token required) whose tools run a fixed, read-only command allowlist (ls,
cat, tail) on configured VMs over SSH.
The server holds the SSH key; clients name only a host and a path, limited
per host to configured directories.

%prep
%autosetup

%build
# Pin the unit and the container settings to the exact image built alongside this RPM.
sed -e 's|@IMAGE@|%{appimage}:%{version}-git%{git_hash}|' deploy/%{name}.service.in > %{name}.service
sed -e 's|@IMAGE@|%{appimage}:%{version}-git%{git_hash}|' deploy/%{name}.sysconfig > %{name}.env
if grep -q '@IMAGE@' %{name}.service %{name}.env; then echo "ERROR: placeholder not substituted" >&2; exit 1; fi

%install
install -Dpm 0644 %{name}.service %{buildroot}%{_unitdir}/%{name}.service
# 0600: holds MCP_TOKEN.
install -Dpm 0600 %{name}.env %{buildroot}%{_sysconfdir}/sysconfig/%{name}
# Credentials directory, empty: the admin drops config.toml, key, known_hosts in.
install -dm 0700 %{buildroot}%{_sysconfdir}/%{name}
install -Dpm 0644 config.example.toml %{buildroot}%{_datadir}/%{name}/config.example.toml
# For the container rollout (README, Install).
install -Dpm 0644 deploy/%{name}.yaml %{buildroot}%{_datadir}/%{name}/%{name}.yaml
install -Dpm 0644 %{name}.env %{buildroot}%{_datadir}/%{name}/%{name}.env

%pre
getent group %{name} >/dev/null || groupadd -r %{name}
getent passwd %{name} >/dev/null || \
    useradd -r -g %{name} -d %{_sysconfdir}/%{name} -s /sbin/nologin \
            -c "vm-access-mcp (owns the SSH credentials)" %{name}
exit 0

%post
%systemd_post %{name}.service
%preun
%systemd_preun %{name}.service
%postun
%systemd_postun %{name}.service

%files
# Not a config file: the unit carries the image tag, so upgrades must overwrite it.
%{_unitdir}/%{name}.service
%config(noreplace) %{_sysconfdir}/sysconfig/%{name}
%dir %attr(0700, %{name}, %{name}) %{_sysconfdir}/%{name}
%{_datadir}/%{name}/

%changelog
* Thu Dec 17 2026 Hawi Stecher - 0.1.0-1
- Initial package: list_hosts, ls, cat and tail over SSH, read-only
  allowlist, per-host path limits, HTTPS with a bearer token.
