# Scan Slack

`slack` scans messages, threads, and attachments your Slack login or supplied token can access.

## Before you start

- Download [Sift for your system](../../README.md#download).
- For browser sign-in, have an account in the workspace and an installed Edge or Chrome browser.
- For token sign-in, have permission to install a Slack app or obtain a suitable bot/user token from its owner.

## 1. Sign in with your browser

The release binary can open an isolated browser profile. Sign in to Slack, complete SSO or MFA, wait for the workspace to load, then press Enter in the terminal:

```powershell
.\sift.exe slack --browser --workspace-url https://example.slack.com --enum-only
.\sift.exe slack --browser --workspace-url https://example.slack.com --output findings.log
```

On Windows, Edge is the default. Pass `--browser-channel chrome` to use Chrome. The scan uses your own workspace access. You can resume a browser scan by signing in again.

## 2. Or create a Slack token

1. [Create a Slack app](https://docs.slack.dev/app-management/quickstart-app-settings/) in the target workspace.
2. Under **OAuth & Permissions → Bot Token Scopes**, add read scopes for the conversations you need:

   - Public channels: `channels:read`, `channels:history`
   - Private channels: `groups:read`, `groups:history`
   - Direct messages: `im:read`, `im:history`
   - Group direct messages: `mpim:read`, `mpim:history`
   - File attachments: `files:read`

3. Select **Install to Workspace**, approve the installation, and copy the **Bot User OAuth Token** (`xoxb-...`). [Slack's message guide](https://docs.slack.dev/messaging/retrieving-messages) explains history access. Invite the bot to private conversations it must read.

## 3. Set the token

In PowerShell, set it for the current terminal session without placing it in the scan command:

```powershell
$secret = Read-Host 'Slack token' -AsSecureString
$env:SLACK_BOT_TOKEN = [System.Net.NetworkCredential]::new('', $secret).Password
```

On Linux or macOS with Bash:

```bash
read -rsp 'Slack token: ' SLACK_BOT_TOKEN; printf '\n'
export SLACK_BOT_TOKEN
```

Use `./sift` instead of `.\sift.exe` below.

## 4. Check access and scan

List accessible conversations, then scan their messages and attachments:

```powershell
.\sift.exe slack --enum-only
.\sift.exe slack --binary --output findings.log
```

`--binary` extracts text from [supported attached documents](../../README.md#binary-documents). A normal run reads full accessible history. After the run, clear the token with `Remove-Item Env:SLACK_BOT_TOKEN` in PowerShell or `unset SLACK_BOT_TOKEN` in Bash.

## 5. Select conversations or resume

| Option | When to use it |
| --- | --- |
| `--channel general` | Select a channel by name or ID; repeat for more. |
| `--enum-only` | List accessible conversations without scanning content. |
| `--rules <folder>` | Use a [custom rules folder](../../README.md#sifting-rules). |
| `--resume` | Continue with the same token, settings, and output path. Fails if no saved progress matches. |

For example, scan one channel:

```powershell
.\sift.exe slack --channel general --binary --output general-findings.log
```

### Resume

Use [`sift resume`](../../README.md#resume-a-scan) with the original `SLACK_BOT_TOKEN`, or sign in again for a browser scan. Sift resumes saved history and reply positions per conversation, then checks for new or edited messages. Unfinished pages may replay.

## Troubleshooting

- **No channels appear:** Check the workspace, token, scopes, and conversation membership. Use `--enum-only` to see what the token can list.
- **Slack reports `missing_scope`:** Add the relevant read scope under **OAuth & Permissions**, then reinstall the app so the token has it.
- **Private content is absent:** Confirm the bot was invited to that conversation and has the matching `groups`, `im`, or `mpim` scopes.

Run `.\sift.exe slack --help` (or `./sift slack --help`) for the complete option list.
