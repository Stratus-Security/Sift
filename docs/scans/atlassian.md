# Scan Jira and Confluence

Sift reads the Atlassian Cloud content your account can access. The command is `atlassian` for both products.

| Source | Content scanned |
| --- | --- |
| Jira | Issues, descriptions, comments, custom fields, and attachments |
| Confluence | Pages, blog posts, comments, and attachments |

## Before you start

- Download [Sift for your system](../../README.md#download).
- Have your Atlassian site URL (for example, `https://example.atlassian.net`) and the email address of an account that can read the projects or spaces you want to scan.
- Create an **unscoped Atlassian account API token**. Sift uses the account email and token against your site URL; it cannot use a scoped API token with this sign-in method.

## 1. Create an API token

1. Open [Atlassian account API tokens](https://id.atlassian.com/manage-profile/security/api-tokens) and sign in with the account you will scan as.
2. Select **Create API token** (not **Create API token with scopes**). Give it a name and expiration date.
3. Copy the token. Atlassian shows it only once. See [Atlassian's token instructions](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/) if the controls have changed.

Scoped tokens use Atlassian's `api.atlassian.com` gateway. Sift's email/token path calls the site URL directly, which is why this guide uses an unscoped token.

## 2. Set the token

Naughty pentesters put tokens in the terminal (use --token).
Everyone else in PowerShell, set it for the current terminal session:

```powershell
$secret = Read-Host 'Atlassian API token' -AsSecureString
$env:ATLASSIAN_API_TOKEN = [System.Net.NetworkCredential]::new('', $secret).Password
```

On Linux or macOS with Bash:

```bash
read -rsp 'Atlassian API token: ' ATLASSIAN_API_TOKEN; printf '\n'
export ATLASSIAN_API_TOKEN
```

## 3. Check access and scan

First, list the Jira projects and Confluence spaces the account can reach:

```powershell
.\sift.exe atlassian --url https://example.atlassian.net --email YOUR_EMAIL --enum-only
```

Then scan their content. `--binary` extracts text from supported attached documents; JSON output can be replayed with [`analyze`](analyze.md).

```powershell
.\sift.exe atlassian --url https://example.atlassian.net --email YOUR_EMAIL --binary --output findings.json --output-format json
```

To narrow the scan, select projects or spaces and optionally filter Jira issues with JQL:

```powershell
.\sift.exe atlassian --url https://example.atlassian.net --email YOUR_EMAIL --project SEC --space ENG --jql 'status != Done' --binary --output findings.log
```

`--project` filters Jira only; `--space` filters Confluence only. Specifying a Jira project **does not** exclude other accessible Confluence spaces. There is currently no Jira-only switch. Repeat either flag to select multiple projects or spaces. Omit both to scan everything the account can read.

| Option | When to use it |
| --- | --- |
| `--project SEC`, `--space ENG` | Select Jira projects or Confluence spaces. |
| `--jql 'status != Done'` | Filter issues within each selected Jira project. |
| `--enum-only` | Check accessible roots without reading content. |
| `--binary` | Extract content from supported attachments. |
| `--rules <folder>` | Use a [custom rules folder](../../README.md#sifting-rules). |
| `--resume` | Use saved progress for the same site, account, settings, and output path. The count is per Jira project or Confluence space; one without a checkpoint starts at the beginning. Fails if none match. |

After the run, clear the token from the terminal session: `Remove-Item Env:ATLASSIAN_API_TOKEN` in PowerShell or `unset ATLASSIAN_API_TOKEN` in Bash. You can also set `ATLASSIAN_URL` and `ATLASSIAN_EMAIL` instead of passing `--url` and `--email`.

### Resume

Use [`sift resume`](../../README.md#resume-a-scan) with `ATLASSIAN_API_TOKEN` set to the original token. Jira saves update times and search pages per project. Confluence saves update times and page or blog positions per space. An unfinished page may replay. For a legacy checkpoint, repeat the original command with `--resume`; Windows x64 v0.1.68, v0.1.72, and v0.1.73 checkpoints are supported when the scan settings match.

## Existing OAuth access token

If you already have an Atlassian [OAuth 2.0 (3LO) access token](https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/), set it as `ATLASSIAN_API_TOKEN` and **omit `--email`**. Sift discovers the site's Cloud ID from the token; supply `--cloud-id` if discovery fails. The token must grant access to the chosen site and APIs.

## Troubleshooting

- **No projects or spaces appear:** Check the `--enum-only` output, site URL, account email, and whether the account can open the target content in Atlassian.
- **Authentication fails:** Check that the token is active, belongs to the email used, and was created without scopes for the email/token path.
- **One product is missing:** Sift attempts Jira and Confluence separately. Check the scan warnings and the account's access to that product.
- **An interrupted scan needs finishing:** Repeat the same command and add `--resume`. A normal run starts a full scan.

Run `.\sift.exe atlassian --help` (or `./sift atlassian --help`) for the complete option list.
