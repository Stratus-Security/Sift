# Scan SMB hosts and shares

`network` scans one target source per run: a host or UNC path, an IPv4 subnet, or a target file.

## Before you start

- Download [Sift for your system](../../README.md#download).
- Choose a target your machine can reach over SMB. On Windows, Sift can use your current identity; use explicit credentials when needed.

## 1. Choose a target

Use `--device` for one host, share, or folder. A UNC folder limits the scan to that folder and its descendants:

```powershell
.\sift.exe network --device '\\SRV01\Shared\Parent' --output folder-findings.log
```

Use `--subnet` for an IPv4 address or CIDR, or `--targets-file` for a mixed list:

```powershell
.\sift.exe network --subnet 10.20.30.0/24 --output subnet-findings.log
.\sift.exe network --targets-file targets.txt --output findings.log
```

An example `targets.txt`:

```text
# One host or CIDR per line
10.20.30.0/24
SRV01
fileserver.example.test
2001:db8::/120
```

Target files accept IPv4/IPv6 addresses, hostnames, CIDRs, and `#`, `;`, or `//` comments. Repeated hosts and overlapping ranges are deduplicated. Files are limited to 8 MiB, 200,000 lines, and 65,536 expanded targets. Specify **exactly one** of `--device`, `--subnet`, or `--targets-file`.

## 2. Check access and scan

`--enum-only` lists reachable shares without reading their content. Then run a scan, adding `--binary` for [supported documents](../../README.md#binary-documents):

```powershell
.\sift.exe network --device SRV01 --enum-only
.\sift.exe network --device SRV01 --binary --output findings.log
```

For an explicit AD account, pass `--username`, `--password`, and `--domain`. Use `--local` for a target-local account:

```powershell
.\sift.exe network --device SRV01 --username pentester --password '<password>' --domain contoso.com --output findings.log
```

Passwords on the command line can remain in shell history or process listings. For targeted scans with an NT hash, keep the hash out of arguments:

```powershell
$secret = Read-Host 'NT hash' -AsSecureString
$env:SIFT_NT_HASH = [System.Net.NetworkCredential]::new('', $secret).Password
.\sift.exe network --device SRV01 --username Administrator --local --nt-hash-env SIFT_NT_HASH --output findings.log
Remove-Item Env:SIFT_NT_HASH
```

`--nt-hash-env` accepts a 32-character NT hash, `:NT`, `LM:NT`, or a pwdump record; only the NT portion is used.

## 3. Refine or resume

| Option | When to use it |
| --- | --- |
| `--kerberos` | Require Kerberos and disable NTLM fallback; use DNS hostnames. |
| `--smb-timeout 20s` | Bound individual SMB operations. |
| `--threads 8 --max-read-mib-per-second 32` | Limit workers and aggregate read rate. |
| `--rules <folder>` | Use a [custom rules folder](../../README.md#sifting-rules). |
| `--resume` | Retry pending work with the same target, identity, rules, and output path. Fails if no saved progress matches. |

Failed files or folders remain pending and produce exit code `3` for an incomplete scan.

### Resume

Use [`sift resume`](../../README.md#resume-a-scan) with the same account. Supply an explicit password through `SIFT_SMB_PASSWORD` or an NT hash through the original `--nt-hash-env` variable or `SIFT_SMB_NT_HASH`. Sift rediscovers shares, continues saved positions, and skips completed files with unchanged size and timestamps.

## Troubleshooting

- **The command rejects the target:** Provide exactly one target option. Use `--device` for UNC paths; `--subnet` accepts IPv4 only.
- **No shares appear:** Check SMB reachability, the account's access, and the `--enum-only` output.
- **A scan ends incomplete:** Review the failed paths, then run the same command with `--resume` to retry them.

Run `.\sift.exe network --help` (or `./sift network --help`) for the complete option list.
