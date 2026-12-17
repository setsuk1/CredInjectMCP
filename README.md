# CredInject

CredInject is a local MCP server that injects credentials into HTTP requests and programs on the machine where it runs. The agent never receives secret values. It refers to a credential by ID and field name, and CredInject fills in the value at the moment it sends a request or starts a program.

## What it does

- Stores credentials encrypted at rest in a local SOPS store, in OpenBao, or in both for one identity:
  - **SOPS + age (default).** Encrypted files in a store directory, protected by one age key. `credinject setup` makes one shared key and one shared store for all identities on the machine.
  - **OpenBao (`credinject-openbao`).** Reads and writes KV v2 secrets on an OpenBao server through a separate adapter executable. See [OpenBao backend](#openbao-backend) and [Local store and OpenBao together](#local-store-and-openbao-together).
- Serves MCP tools over stdio so an agent can list credentials, call HTTP APIs with them, run programs with them, and, if enabled, manage loans and transfers.
- Writes a secret-free audit log.

Every MCP connection names an **identity**, such as `claude`, `codex`, `opencode` or `agy`. An identity sees the credentials it owns and the ones lent to it.

## Requirements

- A current stable Rust toolchain (edition 2024), to build.
- `sops` and `age`. The `age-keygen` program comes with age. CredInject looks for each tool next to the `credinject` executable first, then on `PATH`.
- For OpenBao only: an OpenBao server with a KV v2 mount and AppRole or token authentication.
- Approval prompts: on Windows, the default `dialog` prompt level shows a dialog, and the `uac` prompt level uses a UAC (`runas`) prompt. On Linux, polkit (`pkexec`) is used, and the policy file `packaging/linux/dev.credinject.approve.policy` must be installed as `/usr/share/polkit-1/actions/dev.credinject.approve.policy`.

## Install

```sh
cargo install --path .
```

This installs the `credinject` binary and the `credinject-openbao` adapter. `credinject-approve` is the Linux approval helper and is only used on Linux.

## Quick start

```sh
credinject setup
```

`setup` creates the following under `~/.config/credinject/`. It never overwrites an existing key, store or configuration file, so running it again is safe.

| Path | Purpose |
| --- | --- |
| `key.txt` | Private age key. Keep it out of Git and back it up. |
| `store/` | Shared SOPS store for credentials. |
| `state/` | State store (transfers, loans, audit log). |
| `daemon.json` | Trusted configuration. Lists the identities `claude`, `codex`, `opencode` and `agy`, all using the shared store and key. |

`setup` prints an MCP entry for each identity. Add a credential with hidden prompts:

```sh
credinject add --interactive
```

Register CredInject in each agent. The entry has no environment variables. For Claude it is:

```json
{
  "command": "/path/to/credinject",
  "args": ["serve", "claude"]
}
```

Use `"args": ["serve", "codex"]`, `["serve", "opencode"]` or `["serve", "agy"]` for the other agents. On Windows, point `command` at `credinject.exe`.

Management tools are on by default. Add `--no-management` to `serve` to leave out `manage_credential`.

Global options for every command: `--store`, `--key-file` (or the `SOPS_AGE_KEY_FILE` variable), `--config` (cannot be combined with `--store` or `--key-file`) and `--ca-file` (extra PEM CA certificates for upstream HTTPS; verification stays on). When `--config` is omitted, `~/.config/credinject/daemon.json` is used if it exists. Without `--store` or `--key-file`, CLI commands take the store and key from that file's top-level `store` and `key_file`; with no `daemon.json`, they use `~/.config/credinject/store` and `~/.config/credinject/key.txt` (the key only if that file exists). Explicit flags win. Commands that take a credential (`edit`, `remove`, `status`, `grant issue`, `transfer start`, `handoff prepare`) accept its exact name. Omit the argument to choose from a numbered list, shown as `N) name — service — owner`; no UUID is needed.

## MCP tools

Credential tools:

- `list_credentials`: credentials visible to this identity, with IDs, purposes, field names and loan status. Merges the local store and OpenBao when both are configured. Never values.
- `describe_credential`: field names and purpose of one credential. Never values.
- `http_request`: sends an HTTP(S) request built from `credential_id`, `url` and `curl_config`. Put `{{credential.FIELD}}` placeholders in the curl config; they are filled in when the request is sent.
- `run_with_credentials`: runs a program (no shell) with a rendered template. Credentials are bound by alias. The template can refer to `{{credential_file}}`, the path of the rendered file. This is the preferred way to run deployments.
- `write_credential_file`: fallback for an application that needs a plaintext file. It writes the rendered file to `output_path` on the CredInject host.
- `save_credential`: creates or updates a credential from values the agent generated. On create, `location` (`local` or `backend`) chooses the source when the identity has both. Secrets pass through the request, so avoid it for secrets the agent did not create.
- `update_credential_metadata`: changes the name or description of a credential you own. Does not touch the secret.
- `manage_credential` (on by default): owner and borrower actions, described in the next section.

## Identities, ownership, loans and transfers

- **Owner.** The identity that owns a credential can edit its metadata, grant or revoke loans, delete it, and transfer it.
- **Loans (grants).** `manage_credential` with `action: "grant"` lends a credential to another configured identity (`target`) for `duration_seconds` (1 to 86400, default 1800). Loans allow HTTP use only and cannot be passed on by the borrower.
  - `mode: "exclusive"` (default): the owner's use is suspended while the loan is active.
  - `mode: "shared"`: the owner keeps using the credential, and several borrowers may hold shared loans at once.
  - The borrower returns a loan early with `release` and the `grant_id`. The owner ends it with `revoke`.
- **Transfers.** `transfer` moves ownership to another configured identity. Only the receiving identity needs `"allow_transfers": true` in `daemon.json`. Identities that use an external backend cannot allow transfers. How a transfer runs depends on the stores. Identities that share one store and key (the default from `setup`) get a single state update: the owner switches, the epoch is bumped and grants are cleared, and no ciphertext is moved. Identities with separate stores verify the transfer, move the material, and then commit ownership. If such a transfer is interrupted, `resume_transfer` continues it. `cancel_transfer` stops it, but only before commit.
- **Approval.** An owner can set an approval policy on a credential with `credinject add --interactive` or `credinject edit`. The mode is `none`, `every_use` or `window:<minutes>` (1 to 1440). The prompt level is `dialog` or `uac`. When a request needs approval, the owner gets an OS prompt. The request waits for `approval.timeout_seconds` (default 90, allowed 10 to 120, set in `daemon.json`). If the owner denies it or it times out, the call fails. The agent should report that, not retry in a loop.
- **Audit.** Diagnostics are appended to `audit.log` in the state store, with timestamps and no secret values. Use `serve --log-file <path>` to choose another file.

## CLI reference

| Command | Purpose |
| --- | --- |
| `credinject setup` | Create the key, shared store, state store and `daemon.json`; print the MCP entries. |
| `credinject init [--recipient <age-public-key>]...` | Create an encrypted store and register public recipients. Without `--recipient`, one recipient is derived from `--key-file`. |
| `credinject identity generate --key-file <path>` | Create a new private age key. Refuses to overwrite an existing file. |
| `credinject identity public --key-file <path>` | Print the public recipient. Never prints the private key. |
| `credinject add [--interactive] [--name] [--description] [--username]` | Add a credential. Secret values are always entered at a hidden prompt. |
| `credinject list` | List the credentials the key can decrypt, metadata only: one tab-separated line each with id, name, service, owner and description (`-` when unknown). Records the key cannot open are reported on stderr, never silently skipped. |
| `credinject edit [CREDENTIAL] [--editor <command>]` | Edit a credential by exact name. Without an argument, a numbered list is shown. The editor is `--editor`, else `code --wait` if `code` is on `PATH`, else the OS default. Plaintext is never printed to MCP. |
| `credinject remove [CREDENTIAL] [--yes] [--identity <id>]` | Permanently delete a credential. `--yes` skips the name confirmation. |
| `credinject status [CREDENTIAL] [--identity <id>]` | Show a credential's owner, loans and transfer progress. |
| `credinject grant issue [CREDENTIAL] --borrower <id> [--duration-seconds N] [--mode exclusive\|shared]` | Owner issues a loan. |
| `credinject grant revoke [CREDENTIAL] [GRANT_ID]` | Owner revokes a loan. Without arguments, numbered lists choose the credential, then the loan. |
| `credinject grant release [CREDENTIAL] [GRANT_ID]` | Borrower returns its own loan. Without arguments, numbered lists choose the credential, then the loan. |
| `credinject transfer start [CREDENTIAL] --target <id>` | Start a transfer to another configured identity. |
| `credinject transfer resume [CREDENTIAL] [TRANSFER_ID]` | Continue an interrupted transfer. Without arguments, numbered lists choose the credential, then the transfer. |
| `credinject transfer cancel [CREDENTIAL] [TRANSFER_ID]` | Cancel a transfer before commit. Without arguments, numbered lists choose the credential, then the transfer. |
| `credinject handoff prepare [CREDENTIAL] --recipient <age-public-key> --output <file>` | Write encrypted ciphertext for an offline handoff. The source is unchanged. |
| `credinject handoff verify [CREDENTIAL] --input <file>` | Check that a recipient can decrypt the file. Changes nothing. Without a credential, the file's credential is shown as a numbered list to confirm. |
| `credinject handoff receive [CREDENTIAL] --input <file>` | Import the ciphertext into another initialized store. Without a credential, the file's credential is shown as a numbered list to confirm. |
| `credinject migrate-store --dry-run` | Show what would change (counts, owners, conflicts, target paths). Writes nothing. |
| `credinject migrate-store --apply [--target-store <dir>] [--target-key-file <file>]` | Re-encrypt per-identity stores into the shared store and key, and replace `daemon.json` (a backup is kept). Defaults are the setup locations. |
| `credinject expand [--identity <id>]` | Expand placeholders in JSON read from stdin. See below. |
| `credinject serve [IDENTITY] [--identity <id>] [--no-management] [--log-file <path>]` | Serve the MCP tools over stdio. |

There is no default identity: commands that act on a credential take `--identity <id>`, one of `claude`, `codex`, `opencode` or `agy` for the setup identities, or another name configured in `daemon.json`. With a `daemon.json` an explicit name must be one of the configured identities. Omitting it uses the only configured identity; with several, a terminal shows a numbered list, and without a terminal the command fails naming the configured identities. `serve` owns stdio for MCP and never shows a list, so it also needs `--identity` when several identities are configured. Without a `daemon.json` (`--store`/`--key-file`), the explicit name is used as given and omission keeps the legacy `default`.

### `expand`

`expand` replaces `{{credential.<ref>.<field>[:<encoding>]}}` in the string values of a JSON document and prints the result on stdout. It does not need a running server.

- `<ref>` is a credential UUID or an exact name. A name that contains `.` must be given as its UUID.
- The optional encoding is `raw`, `json`, `base64` or `urlencode`.
- Input is limited to 1 MiB.
- It fails closed: on any error, nothing is printed on stdout, and error messages never contain a value.

```sh
echo '{"url":"https://api.example.com/v1/items","headers":{"Authorization":"Bearer {{credential.github-api.secret}}"}}' \
  | credinject expand --identity codex
```

## Integrating another program or MCP server

Make the program pipe its JSON arguments through `credinject expand --identity <id>` before it uses them. The agent writes placeholders and the values never reach the model. The identity is passed to the program at startup by that agent's MCP registration. For example, `--credinject-identity codex` is a flag of the calling program, not a CredInject flag. Never hardcode it in the program.

## OpenBao backend

`credinject-openbao` is a separate executable that speaks the CredInject backend protocol. It is configured per identity in `daemon.json`. Each adapter instance uses one KV v2 mount and one prefix.

1. **Enable KV v2 and write a policy.** These examples use mount `kv` and prefix `credinject/app`. Policy `credinject-app` needs these capabilities:
   - `kv/data/credinject/app` and `kv/data/credinject/app/*`: `create`, `read`, `update`
   - `kv/delete/credinject/app/*`: `update`
   - `kv/metadata/credinject/app` and `kv/metadata/credinject/app/*`: `create`, `read`, `update`, `patch`, `list`

```sh
bao secrets enable -path=kv kv-v2
bao policy write credinject-app credinject-app.hcl
```

2. **Create AppRole credentials.** Enable AppRole, create the role, and save the RoleID and a SecretID in a private directory:

```sh
bao auth enable approle
bao write auth/approle/role/credinject-app token_policies=credinject-app token_ttl=15m token_max_ttl=1h secret_id_ttl=24h secret_id_num_uses=0
bao read -format=json auth/approle/role/credinject-app/role-id | jq -r '.data.role_id' > private/role-id
bao write -format=json -f auth/approle/role/credinject-app/secret-id | jq -r '.data.secret_id' > private/secret-id
```

   A periodic token file (`bao token create -field=token -policy=credinject-app -period=24h`) can be used instead of AppRole.

3. **Write the adapter configuration** (`private/openbao-adapter.json`):

```json
{
  "address": "https://openbao.example:8200",
  "mount": "kv",
  "prefix": "credinject/app",
  "role_id": "<contents of role-id>",
  "secret_id_file": "secret-id"
}
```

   Use `"token_file": "openbao.token"` instead of `role_id` and `secret_id_file` for token authentication. Add `"ca_file"` for a private CA. Relative paths are read from the configuration file's folder. On Unix, keep these files unreadable by group and others. The address must be an API root without a path. HTTPS is required except for loopback addresses. Redirects are disabled.

4. **Point an identity at the adapter.** This example gives `claude` only the OpenBao backend, with no local store. `claude` then reads its credentials from OpenBao, and transfers are not allowed for it. To keep a local store as well, see [Local store and OpenBao together](#local-store-and-openbao-together):

```json
{
  "identities": {
    "claude": {
      "backend": {
        "command": "credinject-openbao",
        "args": ["--config", "<absolute path>/private/openbao-adapter.json"]
      },
      "allow_transfers": false
    }
  }
}
```

   The adapter must be on `PATH` or next to `credinject`; a bare `command` name is looked up next to `credinject` first, then on `PATH`. Then run `credinject serve claude` and call `list_credentials`. An empty list is expected until items exist.

**Storing credentials in OpenBao.** Each leaf path under the prefix is one credential. The data key `secret` holds the secret value. Every other data key becomes a field of the same name. The non-secret metadata comes from KV v2 `custom_metadata`: `name`, `description`, and optionally `credinject_approval`. Set `credinject_approval` in the OpenBao UI, not through an agent, to `every_use`, `window:<minutes>` or either with a `:dialog` or `:uac` suffix. An invalid value fails closed to `every_use` with the UAC prompt.

**Limits.** KV v2 only. Listing returns at most 1,000 credentials and does not paginate. Removing a credential writes an empty version and soft-deletes it; older versions remain under OpenBao's retention policy, so removal does not destroy every earlier secret version.

## Local store and OpenBao together

One identity can use a local SOPS store and an OpenBao backend at the same time. A typical split keeps credentials that belong to one machine in the local store, and shared infrastructure credentials in OpenBao, reached over VPN or LAN.

Configure both sources on the identity. The local store is used when the identity's `store` is set, or when `backend` is absent and a top-level `store` is configured. The backend is used when `backend` is set. At least one source is required.

```json
{
  "identities": {
    "claude": {
      "store": "private/store",
      "key_file": "private/key.txt",
      "backend": {
        "command": "credinject-openbao",
        "args": ["--config", "private/openbao-adapter.json"]
      }
    }
  }
}
```

- **Listing.** `list_credentials` merges both sources. Local items are listed as before. Each OpenBao item carries `"source": "backend"`:

```json
{
  "credentials": [
    {
      "id": "e65784d0-4bda-4650-b0a1-f1240f50891c",
      "name": "Local test account",
      "description": "Exists only on this machine"
    },
    {
      "id": "1f0c3a52-7b1e-4c8e-9d2a-6b5f0e4c9a13",
      "name": "Shared API token",
      "description": "Kept in OpenBao",
      "source": "backend"
    }
  ]
}
```

  If the same UUID appears in both sources, the list fails closed and does not pick one copy. If one source cannot be read, the items from the other source are still returned, and the response adds `"unavailable_sources": ["backend"]`. Local credentials keep working when OpenBao is unreachable, for example when the VPN is down, including at startup.

- **Creating.** `save_credential` accepts an optional `location` of `"local"` or `"backend"` when it creates a credential. The default is `local` when the identity has a SOPS store, otherwise `backend`. Updates, metadata changes and deletes follow the item's own source:

```json
{
  "name": "Shared API token",
  "description": "Generated for the shared service",
  "location": "backend",
  "secret": "example-disposable-token"
}
```

- **Access to OpenBao items.** The OpenBao policy decides, not CredInject ownership. An identity can use exactly the backend items that its own adapter configuration's OpenBao policy lists or resolves. CredInject never records backend items as owned, so discovery, startup registration and the `owners` map ignore them. To separate identities, give each one its own AppRole or token with its own policy. Several identities may list the same OpenBao item; that is normal. Backend items cannot be lent or transferred. Such requests are refused with `access to backend items is controlled by the backend's policy`. Approval (`credinject_approval`) and audit apply as usual, and deleting an OpenBao item still goes through the approval gate.

## Security notes

- Secret values are not returned to the agent. Tools return IDs, field names and status. Values are used only inside CredInject, in HTTP requests and in program environments or rendered files. Do not paste secrets into a chat. Use `credinject add --interactive` or the OpenBao UI.
- The trust model assumes that the agents and the user run as the same operating-system user. Any process that can run arbitrary commands as that user can read `key.txt` and the store. Identity names are not a security boundary against an untrusted agent on the same account.
- Protect `key.txt`. Losing it means losing access to the store.
- `write_credential_file` creates a plaintext file on the host. Prefer `run_with_credentials`.
- Set approval policies with `credinject add --interactive` or `credinject edit` (the `approval` field), or for OpenBao with the `credinject_approval` custom metadata. `requires_approval` is only the status agents see. Use it for credentials that need an owner's confirmation on each use or time window.

## Development

```sh
cargo build
cargo test
```

Formatting and lint checks use `cargo fmt` and `cargo clippy`.

## License

Apache-2.0. See [LICENSE](LICENSE).
