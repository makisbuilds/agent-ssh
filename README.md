# Agent SSH

**Give an AI agent read-only SSH operations on a Linux server you already use. No server setup required.**

You pick the host, operations, and expiry. The agent requests a named operation over a Unix socket. A local Rust broker checks the grant, runs the fixed command over OpenSSH, and records the decision in a private audit log.

```text
load on staging-api                → allowed
service.status for api.service    → allowed
service.restart                   → denied
load after revocation             → denied
```

The broker owns the SSH login. Run the agent in an isolated environment where the socket is its only route to the server. [Trust boundary](#trust-boundary) · [Reproducible Linux demo](#verify-locally) · [Vendor support](#support)

## Install

On Linux or macOS with Rust and OpenSSH:

```sh
cargo install --git https://github.com/makisbuilds/agent-ssh --locked
```

For a local checkout, use `cargo build --release --locked` and run `./target/release/agent-ssh`.

## Start a grant

From a trusted operator terminal, use an existing direct SSH alias. The example opens a 15-minute grant for a single server and a single systemd service:

```sh
grant_root="$(mktemp -d)"
agent-ssh serve \
  --host staging-api \
  --run-dir "$grant_root/grant" \
  --audit "$grant_root/audit.jsonl" \
  --allow load,disk,service.status \
  --service api.service \
  --ttl 900
```

The broker prints its Unix socket path. Give the isolated caller access to that socket and a copy of the executable. The caller asks for an operation by name:

```sh
agent-ssh call /mounted/grant/agent.sock load
agent-ssh call /mounted/grant/agent.sock service.status
```

A caller running in another terminal as the same user can use the printed path for a functional smoke test. Use a separate sandbox for actual agent access. See the boundary below.

Use `revoke` in the operator terminal to block subsequent launches while continuing to log denied requests. Use `quit` to close the broker and remove its socket. The audit file remains. An already-authorised SSH command has an eight-second local execution deadline. Closing the local connection cannot attest that the remote process stopped immediately.

| Operation | Server requirement | Scope |
| --- | --- | --- |
| `load` | `/usr/bin/uptime` | Load and uptime |
| `disk` | `/bin/df` | Filesystem usage |
| `service.status` | `/usr/bin/systemctl` | Active and substate for the operator-selected unit |

The broker uses noninteractive SSH and strict host key checking. The account must already authenticate without a prompt, and the host key must already be trusted. Use `--ssh-config FILE` for a trusted operator-owned client configuration other than the default. Direct host aliases are supported. The broker disables forwarding and proxy hops.

Responses are JSON. Exit codes are 0 for a successful inspection, 1 for a policy denial, 2 for an SSH failure or timeout, and 3 for a local CLI or broker communication error. The private JSONL audit records the grant, authorisation, denial and execution outcomes. Remote stdout and stderr are returned to the caller, with bounded output, and are excluded from the audit.

## Trust boundary

Treat the Unix socket as the grant credential. Run the broker separately with the operator's SSH credentials and trusted OpenSSH configuration. Give the agent access only to the grant socket and its own workspace. Keep the operator's files, SSH agent socket, audit path, broker controls, container engine socket, and direct route to the target outside the agent environment. The broker permits only its fixed inspection operations. The underlying SSH account retains its existing permissions.

On Linux, a network-isolated agent container can use a Unix socket shared at a read-only mount. For an agent that needs network access to a model provider, use a network policy that permits the model route while denying direct access to the SSH host. Agent SSH expects that isolation to be configured by the caller.

## Verify locally

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
sh tests/linux-smoke.sh
```

The smoke test requires Docker, Python 3, and the local `rust:1.94-alpine` Docker image. Fetch it with `docker pull rust:1.94-alpine` if needed. It creates a temporary Linux SSH server and credentials inside a disposable container, then uses a second container with networking disabled. Its systemctl fixture verifies the allowed invocation and response path without requiring systemd. It exercises real SSH, known and unknown operation denials, expiry, revocation, and the isolation of the caller from the server and credentials.

## Support

Agent SSH is free to self-host. If your team needs paid onboarding, deployment help, or a named vendor for procurement and ongoing support, [contact IMTG](https://imtg.com.au/contact). Mention Agent SSH and tell us what you need.

[MIT licence](LICENSE)
