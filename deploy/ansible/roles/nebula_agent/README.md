# Ansible role: `nebula_agent`

Installs the per-host `nebula-agent` from the published `.deb` / `.rpm`,
runs `nebula-agent enroll` once (guarded by `data_dir/host.crt`), renders
`agent.yml`, and enables `nebula-agent.service`.

The role does **not** mint enrolment tokens; pass each host its token via
a per-host variable (typically pulled from Ansible Vault or a secret
manager). The role stages it in a root-only temporary file under `/run`
for `--token-file` and removes that file when the enrollment task finishes.

Requires ansible-core 2.16 or newer.

## Required variables

| Variable | Purpose |
|---|---|
| `nebula_agent_server_url` | Base URL of the management server. |
| `nebula_agent_enroll_token` | Per-host one-shot enrolment token. |

## Common optional variables

| Variable | Default | Purpose |
|---|---|---|
| `nebula_agent_release` | `latest` | Git tag to install. |
| `nebula_agent_data_dir` | `/etc/nebula` | Where host.crt/host.key/ca.crt/config.yml live. |
| `nebula_agent_poll_interval` | `30s` | How often to ask the server for updates. |
| `nebula_agent_nebula_pid_file` | `/run/nebula.pid` | SIGHUP'd on changes (empty disables reload signal). |
| `nebula_agent_nebula_reload_command` | (empty) | Shell command run on changes instead of the SIGHUP, e.g. `systemctl reload nebula`. Takes precedence over the PID file. Must not restart `nebula-agent` itself — see [Reload command contract](../../../../docs/agent.md#reload-command-contract). |

See [`defaults/main.yml`](defaults/main.yml).
