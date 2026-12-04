# Scan local files

`local` scans a folder, mounted filesystem, or mapped drive using your current account.

## Before you start

- Download [Sift for your system](../../README.md#download).
- Choose an existing path that your account can read. The examples use PowerShell on Windows; use `./sift` on Linux or macOS.

## 1. Run a scan

```powershell
.\sift.exe local --path C:\Data --output findings.log
```

Sift checks names and supported text content by default. Add `--binary` to extract text from [supported PDF, Office, and other binary files](../../README.md#binary-documents). Save JSON when you want to replay findings with [`analyze`](analyze.md):

```powershell
.\sift.exe local --path C:\Data --binary --output findings.json --output-format json
```

## 2. Refine or resume

| Option | When to use it |
| --- | --- |
| `--rules C:\rules` | Use your JSON rule folder instead of bundled rules. |
| `--threads 8 --max-read-mib-per-second 32` | Limit workers and aggregate read rate. |
| `--resume` | Continue a run with the same path, rules, and output path. Fails if no saved progress matches. |

For example, continue the JSON scan above after an interruption:

```powershell
.\sift.exe local --path C:\Data --binary --output findings.json --output-format json --resume
```

A new scan replaces its output file; a resumed scan appends to it.

### Resume

Sift walks the folder again and skips files with a durable result and unchanged path, size, and modification time. Changed or unfinished files are scanned again; if nothing was saved, `--resume` fails. Bundled-rule changes invalidate progress; older binary checkpoints may not match.

## Troubleshooting

- **Path cannot be opened:** Confirm that `--path` exists and the current account can read it.
- **Document text is missing:** Add `--binary` and check the [supported formats and extraction limits](../../README.md#binary-documents).
- **An interrupted run starts over:** Keep the same path, rules, scan options, and output path when adding `--resume`.

Run `.\sift.exe local --help` (or `./sift local --help`) for the complete option list.
