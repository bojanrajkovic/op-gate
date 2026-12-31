---
name: op-gate
description: op-gate runs 1Password `op` commands after the owner approves each one with a passkey on their phone. Use when running `op` where OP_FORWARD_ADDR is set, or when `op` returns an op-gate error (denied, no approval in time, not allowed, no token).
---

# op-gate

`op` here is the op-forward shim. It sends each command to op-gate, which notifies the owner's phone and runs the real `op` only after they approve. The owner has 4 minutes to answer, so give each `op` command a timeout of at least 5 minutes.

## Running commands

op-gate allows only these commands, and rejects anything else without asking the owner:

| Command | Reads |
|---|---|
| `op read "op://Vault/Item/field"` | one field |
| `op item get`, `op item list` | items |
| `op vault get`, `op vault list` | vaults |
| `op document get` | documents |
| `op whoami` | the service account |

Put the subcommand first, then its arguments and flags: `op item get X --format json`.

Ask for exactly what the task needs, in as few commands as possible. The owner has to approve each different command.

The owner can approve a command once, or approve it and cache the approval. A cached approval lets you repeat that command without asking, until it goes 5 minutes without use or an hour passes. It covers only the exact same arguments in the same order, so when you need a secret again, reuse the command line unchanged.

If `op` says "no active session", you reached the real 1Password CLI instead of the shim. Run `type -a op` to list both, and call the shim by its full path.

## When a command fails

op-gate's own errors start with `op-gate:` on stderr and exit with code 1:

- `denied` or `no approval within 4m0s`: stop, and tell the owner which secret you needed and why. Don't retry, because each retry sends them another notification.
- `"<command>" is not allowed`: use one of the commands above, with the subcommand first.
- `this client has no token`: check the client token as described below, then retry once.

`op-forward: no authentication token found` means that `access.token` is missing. Create it as described below, then retry once.

## Client token

op-gate identifies this machine by the token in `access.token`. The file is in `$OP_FORWARD_TOKEN_DIR`. If that's unset, it's in `~/.cache/op-forward` on Linux or `~/Library/Caches/op-forward` on macOS.

Create a token only when `access.token` is missing or holds `placeholder`. If it holds anything else, keep it. Cached approvals work only with the token that requested them. If op-gate rejects that token, ask the owner what to do.

To create the token, run these commands. On macOS, first replace `$HOME/.cache/op-forward` with `$HOME/Library/Caches/op-forward`:

```sh
dir="${OP_FORWARD_TOKEN_DIR:-$HOME/.cache/op-forward}"
mkdir -p "$dir" && chmod 700 "$dir"
name=$(hostname -s | tr 'A-Z' 'a-z' | tr -c 'a-z0-9.\n-' '-' | cut -c1-32)
printf '%s:%s\n2099-01-01T00:00:00Z\n' "$name" "$(openssl rand -hex 32)" > "$dir/access.token"
chmod 600 "$dir/access.token"
```

The name before the colon appears on the owner's approval page.
