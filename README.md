# op-gate

> [!WARNING]
> **This is a vibecoded personal project.** I built it with an AI coding agent for my own setup. Nobody has audited it, and I don't promise to maintain it. Read the [security model](#security-model) before you run it, and don't point it at secrets you can't afford to leak.

op-gate runs 1Password CLI (`op`) commands for remote agents, after you approve each one with a passkey on your phone. [op-forward](https://github.com/ekovshilovsky/op-forward) does the same job with Touch ID on a Mac, but only while someone is at the Mac.

op-gate speaks op-forward's protocol, so agents keep using op-forward's shim, a replacement `op` command that sends each call to a server. Point it at op-gate with one variable:

```sh
OP_FORWARD_ADDR=tcp://op-gate.example.com:18340 op read "op://Agents/GitHub Token/credential"
```

You get a Pushover notification that links to an approval page. The page shows which client asked and the exact command. When you approve it, op-gate runs `op` and returns the output to the caller.

```mermaid
sequenceDiagram
    participant C as op shim
    participant G as op-gate
    participant PO as Pushover
    participant P as Phone
    C->>G: POST /op/execute (port 18340)
    G->>G: check that the command is allowed
    G->>PO: generic message and link
    PO->>P: notification
    P->>G: open the approval page (port 8080)
    P->>G: approve with a passkey
    G->>G: verify the passkey, then run op
    G-->>C: output and exit code
```

The notification leaves out the command, because Pushover's servers would otherwise see your item names. It arrives at normal priority, so Quiet Hours silence it.

## Setup

You need a 1Password service account with read-only access, a Pushover application, and an HTTPS reverse proxy.

### 1. Run the server

The image is `ghcr.io/bojanrajkovic/op-gate`, for amd64 only. Configure it with environment variables:

| Variable | Required | Meaning |
|---|---|---|
| `OP_SERVICE_ACCOUNT_TOKEN` | yes | 1Password service account token |
| `APPROVAL_URL` | yes | Origin of the approval page, such as `https://op-gate.example.com`, with no path. Passkeys are bound to its host, so changing the host invalidates them. |
| `PASSKEYS_DIR` | yes | Directory of registered passkeys. It can start out empty. |
| `PUSHOVER_TOKEN_REF` | yes | `op://` reference to the Pushover application token. The service account must be able to read it. |
| `PUSHOVER_USER_REF` | yes | `op://` reference to your Pushover user key |
| `LISTEN_ADDR` | no | Address for `op` requests. Defaults to `:18340`. |
| `APPROVAL_LISTEN_ADDR` | no | Address for the approval page. Defaults to `:8080`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | Turns on traces and metrics, sent over OTLP/HTTP. The other standard `OTEL_*` variables work too. |

Keep both ports on a private network, such as a LAN, a VPN, or a tailnet:

| Port | Serves | How to expose it |
|---|---|---|
| 18340 | `op` requests, and `/health` | Plain TCP. The op-forward client can't use HTTPS. |
| 8080 | Approval and registration pages | Behind the HTTPS proxy, because browsers allow passkeys only over HTTPS |

Run one replica. Pending requests and cached approvals live in memory, so a restart clears both.

### 2. Register a passkey

1. Open `https://<approval host>/register` on your phone and tap **Create passkey**.
2. Save the line it shows as a new file in the passkeys directory, one file per passkey. The line holds a public key and an ID, nothing secret.
3. Restart op-gate, which reads the directory only at startup. If a file is invalid, op-gate exits with an error that includes the file name.

A synced passkey, such as one in iCloud Keychain, covers every device on that account. To remove a passkey, delete its file and restart op-gate.

On Kubernetes, you can mount a Secret as the passkeys directory, with one key per passkey.

### 3. Set up each client

Install op-forward's shim on the machine that runs the agent, then create a client token:

```sh
export OP_FORWARD_TOKEN_DIR=~/.cache/op-gate
mkdir -p "$OP_FORWARD_TOKEN_DIR" && chmod 700 "$OP_FORWARD_TOKEN_DIR"
name=$(hostname -s | tr 'A-Z' 'a-z' | tr -c 'a-z0-9.\n-' '-' | cut -c1-32)
printf '%s:%s\n2099-01-01T00:00:00Z\n' "$name" "$(openssl rand -hex 32)" > "$OP_FORWARD_TOKEN_DIR/access.token"
chmod 600 "$OP_FORWARD_TOKEN_DIR/access.token"
```

The first line of the file is the token, `<name>:<secret>`. The name can have up to 32 characters from `a-z`, `0-9`, `.`, and `-`, and the secret needs at least 32 characters. The second line is an expiry date. Keep it far in the future, because op-gate can't refresh tokens.

Set these variables wherever the agent runs `op`:

| Variable | Value |
|---|---|
| `OP_FORWARD_ADDR` | `tcp://<op-gate host>:18340` |
| `OP_FORWARD_TOKEN_DIR` | The directory that holds `access.token` |
| `OP_FORWARD_FETCH_TIMEOUT_MS` | `300000`. The default is 60 seconds, which is too short for most approvals. |

When the shim can't reach op-gate or gives up waiting, it runs the machine's own `op` instead, if there is one.

To teach a Claude Code agent how to use op-gate, copy [`skill/SKILL.md`](skill/SKILL.md) to `~/.claude/skills/op-gate/SKILL.md`.

## Approving requests

You have 4 minutes to choose:

- **Approve with passkey** runs the command once. Your device must verify you with Face ID, Touch ID, or its passcode.
- **Approve and cache for 1 hour** needs the same passkey check, and also lets the client repeat that command without asking you.
- **Deny** needs no passkey, because denying can't release anything.

### Cached approvals

A cached approval covers one client and one exact list of arguments. Adding a flag makes it a different command.

It ends after 5 minutes without use, or an hour after you approved it, whichever comes first. To end one early, restart op-gate, which clears them all.

op-gate caches the approval, not the output. `op` runs again each time, so the client always gets the current secret.

### Names for IDs

Agents often refer to vaults and items by ID. The approval page lists the name of each one under the command:

```
vault a1b2c3d4 = Agents
item c3d4e5f6 = GitHub Token
```

| Line | Meaning |
|---|---|
| `item c3d4e5f6 not found` | The service account can't see an item with that ID. |
| `item c3d4e5f6 not found in Agents` | The item exists, but in a different vault from the one in the command. |
| `Couldn't look up names.` | The lookup failed or took more than 5 seconds. The command might still work. |

Names can be up to 10 minutes old. A vault or item whose name is 26 lowercase letters and digits looks like an ID, so it shows as `not found` even when the command would work.

To find names, op-gate runs `op vault list` and `op item list`, which don't return secrets.

## Allowed commands

op-gate accepts these commands and rejects everything else without notifying you:

- `op read`
- `op item get`, `op item list`
- `op vault get`, `op vault list`
- `op document get`
- `op whoami`

The subcommand must come first: `op item get X --format json`, not `op --format json item get X`.

`op run` and `op inject` stay off the list because they can expose op-gate's own service account token. For example, `op run -- env` would print it.

## Errors

When op-gate rejects a request or can't finish it, the caller gets exit code 1 and one of these messages on stderr. Otherwise, the caller gets `op`'s own output and exit code.

| Message | Cause |
|---|---|
| `op-gate: this client has no token` | The client's token is missing or malformed. Setup steps follow the message. |
| `op-gate: "<command>" is not allowed` | The command isn't on the list above. |
| `op-gate: denied` | You tapped **Deny**. |
| `op-gate: no approval within 4m0s` | Nobody answered in time. |
| `op-gate: sending notification: ...` | Pushover rejected the notification or couldn't be reached. |
| `op-gate: op did not finish in time` | `op` ran for more than 30 seconds. |
| `op-gate: op exited 127` | `op` exited with code 127. op-gate changes it to 1, because the shim reads 127 as "run the local `op` instead". |

## Monitoring

op-gate writes JSON logs to stdout, with one `request` line per request. Its `outcome` field is one of:

| Outcome | Meaning |
|---|---|
| `approved` | You approved the command once. |
| `approved_and_cached` | You approved the command and cached the approval. |
| `cache_hit` | A cached approval covered the command. |
| `denied` | You denied it. |
| `timeout` | Nobody answered in time. |
| `disconnected` | The client gave up first. |
| `rejected` | The command isn't allowed. |
| `no_client` | The client's token is missing or malformed. |
| `error` | The notification couldn't be sent. |

After a cache hit, the `cached approval used` log line and the request's span include the ID of the request that you approved. The log field is `approved_by`, and the span attribute is `op_gate.approved_by`.

With `OTEL_EXPORTER_OTLP_ENDPOINT` set, op-gate also sends traces, Go runtime metrics, and these metrics:

| Metric | Meaning |
|---|---|
| `op_gate.requests` | Number of requests, by outcome, subcommand, client, and whether `op` failed |
| `op_gate.request.duration` | Seconds per request, including the wait for approval, with the same attributes |
| `op_gate.approvals.pending` | Requests waiting for an answer at the time of export |
| `op_gate.cache.entries` | Cached approvals that still work |

Request logs, traces, and metrics leave out the command's arguments and output, because those name your items and contain secrets.

## Security model

op-gate stops an agent from quietly reading secrets through `op`. It isn't built to stop a determined attacker.

**What it prevents.** A program on the calling machine can't fake an approval. Each approval needs a registered passkey, and your device must verify you before it uses the passkey.

**What it can't prevent.** An agent that can reach the secrets another way doesn't need op-gate. For example, an agent with admin access to your Kubernetes cluster can read op-gate's service account token, or add its own passkey to the passkeys directory.

- **Client tokens identify a client, but they don't authorize it.** Anything that can read a client's `access.token` can use that client's cached approvals. That includes every agent on the machine that shares the file.
- **Client names aren't verified.** Two clients can claim the same name. The 8 characters after the name on the approval page come from a hash of the token, so they tell the clients apart.
- **Requests, tokens, and secrets cross port 18340 unencrypted.** Keep it on a private network.
- **Anyone who can open the registration page can create a passkey.** It does nothing until you add it to the passkeys directory.

## Development

```sh
go test -race ./...
```

`TestPageScripts` runs the pages in headless Chromium, and is skipped when Chromium isn't installed.

## License

MIT. See [LICENSE](LICENSE).
