export const usage = `Usage:
  vibealloy shell-init
      Install the current-shell function with eval "$(vibealloy shell-init)" in Bash 4.4+.
  vibealloy activate [--session [name] | --app] <service[:name]> ...
      Export credentials into this Bash shell. Defaults to an agent session. Use --app for a project key.
  vibealloy deactivate
      Restore the environment from before activation.
  vibealloy status --active
      List activated selectors in the current Bash shell without loading values.
  vibealloy status [--session] [--json] [--fields] [--scopes]
      List granted connections and recorded health. Add --fields to include variable names.
  vibealloy describe <service[:name]> [--session] [--fields] [--json]
      Inspect permissions, native client variables and recovery options for one connection.
  vibealloy run [--session] --use <service[:name][,...]> -- <command> [args...]
      Fetch only the selected connections. Use a default by service or pin a name.
  vibealloy request [--session] gcp --project <id> --resource <bucket-or-dataset> --access <storage-read|storage-publish|bigquery-read> [--name <name>] [--reason <text>]
  vibealloy request [--session] aws --access <readonly|full|s3|metrics|s3,metrics> [--bucket <name>] [--name <name>] [--reason <text>]
  vibealloy request [--session] opencode [--reason <text>]
  vibealloy request [--session] github --owner <owner> --repos <repo,…> --scopes <permission:level,…> [--expires <days>] [--name <name>] [--reason <text>]
      Permissions: contents, pull_requests, issues, actions (read or write),
      workflows:write. Expiry 1 to 90 days, 30 by default.
  vibealloy request status <id>
      Check owner approval status for an existing access request.
  vibealloy mcp [--session]
      Start the signed stdio bridge to this Vault's hosted MCP server.
  vibealloy enroll [--name <name>] [--key-file <path>]
      Create this machine's app key and wait for you to approve it in Vault.
      The private key stays on this machine. Without --key-file it is saved
      under ~/.config/vibealloy/keys and ALLOY_KEY is written to ./.env.
  vibealloy enroll NAME --from-env
      Save a new secret with owner approval and grant it to this app.
  vibealloy connections [list] [--session] [--json]
      List granted connections and authorization state without reading values.
  vibealloy aws configure <connection> --profile <profile> [--session [<session>]]
      An AWS profile that renews its credentials for long jobs, through this
      app's key or, with --session, the agent session while it lasts.
  vibealloy run [--override] [--session] [--connection <name>]... -- <command> [args...]
      Start <command> with this app's secrets in its environment.
      Variables already set win unless --override is given.
      Each service gives its default connection unless --connection (or
      ALLOY_CONNECTION) names another: <name> or <service>:<name>.
  vibealloy check [--session] [--connection <name>]...
      Confirm the app key works, list the granted names and the state of each
      connection. Never prints values.
  vibealloy rotate
      Replace the app key now. Its app, name and allowed addresses stay.
  vibealloy agent login "<agent>" [--name <name>]
      Authorize this computer for an agent's sessions, such as "Claude Code".
      Prints a link to approve in Vault; the key stays under
      ~/.config/vibealloy/agents.
  vibealloy session start --code <code> [--agent "<agent>"]
      Start an agent session with the one-time code from Connect on the
      Agents page in Vault. The agent is listed there by this name.
  vibealloy session start [--agent "<agent>"] [--auto-renew]
      Start an agent session with a fresh key. Uses ALLOY_AGENT_KEY (a cloud
      environment's key) or this computer's agent key, and asks for approval
      first if there is neither. run, check and connections then use it.
  vibealloy session end [<session>]
      End an active agent session in Vault and remove its local session file.
  --session [<session>]
      Use an agent session: the one named, or the only one open here.
  vibealloy --version
      Print the installed SDK version.`;
