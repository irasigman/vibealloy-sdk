# vibealloy-sdk

MCP server and CLI for [Vibe Alloy](https://vibealloy.app). Coding agents call `vault_status`, `activate`, `request_access`, and `request_status` to use granted GitHub, AWS, Google Cloud, and Hugging Face connections. Tool results never include secret values.

`initialize` and `tools/list` need no Vault session. `tools/call` does. Connect a session from the Agents page, then add the server:

```json
{
  "mcpServers": {
    "vibealloy": {
      "command": "npx",
      "args": ["-y", "--package=https://vault.vibealloy.app/sdk/vibealloy-sdk-0.12.1.tgz", "vibealloy", "mcp", "--session"]
    }
  }
}
```

Loads granted Vibe Alloy secrets and short-lived cloud sessions into apps and coding agents. Requests are signed with a private key that never leaves the machine (DPoP, RFC 9449). Zero runtime dependencies, and loading fails closed.

See [AGENTS.md](AGENTS.md) for the complete coding agent, MCP, enrollment, grant-request, and HTTP API contract, or browse the live reference at [vault.vibealloy.app/docs](https://vault.vibealloy.app/docs).

## Quick start (Node.js 20.6+)

```sh
npm install https://vault.vibealloy.app/sdk/vibealloy-sdk-0.12.1.tgz
npx --no vibealloy enroll --name prod-1   # approve the key in Vault
```

Then run your app with one of:

```sh
vibealloy run -- node server.js            # in a package.json script
node --import vibealloy-sdk/load server.js # preload without code changes
```

```js
import { load } from 'vibealloy-sdk';
await load(); // before anything reads process.env
```

`npx --no vibealloy check` verifies the enrolled key and lists granted connection states without printing values. `vibealloy rotate` replaces the key on demand; file keys also rotate automatically after two thirds of their lifetime.

## Coding agent sessions & native CLIs

Start a session using the one-time code from **Agents → Connect** in Vault, or authorize a machine once with `vibealloy agent login "<agent>"`:

```sh
npx --no vibealloy session start --code ABCD-EFGH --agent "Claude Code"
npx --no vibealloy status --session --json
npx --no vibealloy run --session session-abcd1234 --use aws -- aws sts get-caller-identity
```

For native CLIs in a persistent Bash 4.4+ shell:

```sh
eval "$(vibealloy shell-init)"
vibealloy activate --session session-abcd1234 aws github
vibealloy status --active
vibealloy deactivate
```

For AWS jobs longer than 15 minutes, configure a renewing profile:

```sh
npx --no vibealloy aws configure <connection> --profile <profile> --session session-abcd1234
AWS_PROFILE=<profile> terraform apply
```

For MCP clients, run the signed stdio bridge with `vibealloy mcp --session <name>` using the config shown on the agent detail page in Vault.

## Long-running Node applications

For services that outlive short-lived credentials or rotated tokens, use `connectionProvider` (or `awsCredentials` for AWS SDK v3 clients):

```js
import { connectionProvider, awsCredentials } from 'vibealloy-sdk';
import { S3Client } from '@aws-sdk/client-s3';

const huggingFace = connectionProvider('huggingface:default');
const s3 = new S3Client({ region: 'us-east-1', credentials: awsCredentials('publisher') });
```

`connectionProvider` pins the connection ID, revision, and Vault URL on first use, shares concurrent renewals, caches credentials for up to five minutes when an expiry is known, and refreshes on demand before expiry.

## Programmatic helpers

- `status({ selector, fields, scopes })` — inspect granted connections, health, and permission evidence without loading secrets.
- `fetchEnv()` / `fetchSelected(selectors)` — fetch granted credentials without mutating `process.env`.
- `activate(...selectors)` / `deactivate()` — temporarily export selected provider variables into `process.env` and restore prior bindings.
- `enrollSecret(name, { onApproval })` — enroll an environment variable with owner approval.
- `requestGrant(spec)` / `grantStatus(id)` — submit and poll owner-reviewed scoped access requests for AWS, GCP, GitHub, or OpenCode.

## Development

```sh
npm test
```

The web release packs this directory with `npm pack` and serves each version at `https://vault.vibealloy.app/sdk/vibealloy-sdk-<version>.tgz`. Released versions are never replaced, so bump `version` in `package.json` and the URL in `AGENTS.md` and `README.md` together.
