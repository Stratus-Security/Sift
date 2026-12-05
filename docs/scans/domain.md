# Scan Active Directory shares

`domain` discovers computers through Active Directory and scans the SMB shares your identity can read.

## Before you start

- Download [Sift for your system](../../README.md#download).
- Use a domain identity that can query AD and read the target shares. On a domain-joined Windows machine, Sift can use your current identity.
- Ensure the machine can resolve the AD domain and reach its domain controllers and SMB hosts.

## 1. Check discovered shares

On domain-joined Windows, list the roots without opening file content:

```powershell
.\sift.exe domain --enum-only
```

## 2. Run the scan

```powershell
.\sift.exe domain --binary --output findings.log
```

`--binary` extracts text from supported documents. Omit it for a names and text scan. To use an explicit account or controller:

```powershell
.\sift.exe domain --domain contoso.com --username pentester --password '<password>' --domain-controller dc01.contoso.com --output findings.log
```

Passing a password on the command line can leave it in shell history or process listings. On Linux, supply the AD domain and, if needed, its DNS server:

```bash
./sift domain --domain contoso.com --username pentester --password '<password>' --dns-server 10.0.0.10 --output findings.log
```

Password-based Linux discovery uses LDAPS. Trust the controller certificate's issuing CA; an explicit `--domain-controller` should match the certificate name. A Kerberos ticket can be selected with `KRB5CCNAME=FILE:/path/to/cache` and `--kerberos`.

## 3. Refine or resume

| Option | When to use it |
| --- | --- |
| `--kerberos` | Require Kerberos and disable per-host NTLM fallback; use DNS hostnames. |
| `--smb-timeout 20s` | Bound individual SMB operations. |
| `--threads 8 --max-read-mib-per-second 32` | Limit workers and aggregate read rate. |
| `--rules <folder>` | Use a [custom rules folder](../../README.md#sifting-rules). |
| `--resume` | Retry pending work with the same target, identity, rules, and output path. Fails if no saved progress matches. |

Failed files or folders remain pending and produce exit code `3` for an incomplete scan. `--nt-hash` is available for targeted [network scans](network.md), not AD discovery.

### Resume

Use [`sift resume`](../../README.md#resume-a-scan) with the same account. If the original command used an explicit password, supply it through `SIFT_SMB_PASSWORD`. Sift rediscovers computers and shares, continues saved positions, and skips completed files with unchanged size and timestamps.

## Troubleshooting

- **No computers or shares appear:** Check the domain, DNS, AD identity, and `--enum-only` output. On Windows, `--dns-server` also requires `--domain-controller`.
- **Linux LDAPS fails:** Trust the issuing CA and use a controller hostname that matches its certificate.
- **Ticket-based LDAP fails:** Install the system LDAP GSSAPI SASL module and confirm the Kerberos ticket is available.

Run `.\sift.exe domain --help` (or `./sift domain --help`) for the complete option list.
