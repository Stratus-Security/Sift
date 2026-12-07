# Analyze saved findings

`analyze` replays Sift JSON findings and can filter them with a local Ollama model. It does not rescan the source.

## Before you start

- Download [Sift for your system](../../README.md#download).
- Have a JSON results file created with `--output-format json`. For LLM validation, [install Ollama and a local model](https://docs.ollama.com/quickstart).

## 1. Save findings as JSON

Add `--output` and `--output-format json` to any scan. For example:

```powershell
.\sift.exe local --path C:\Data --output findings.json --output-format json
```

## 2. Replay the file

Replay the findings as text without reading `C:\Data` again:

```powershell
.\sift.exe analyze --input findings.json --output findings.log
```

## 3. Review with a local model

Start Ollama and replace `MODEL_NAME` below with an installed model.

### Use your own filter

```powershell
.\sift.exe analyze --input findings.json --ollama-model MODEL_NAME --llm-filter "Keep findings that expose sensitive data. Exclude examples and blank templates." --output reviewed.log
```

Describe what to keep and what to exclude. Ollama reviews the evidence in your original report, and matches show the model's reason when available. The same flag works on live scans, and resume restores the saved criteria.

### Validate rule matches

Use `--llm-validate --ollama-model MODEL_NAME` to check whether saved content and metadata findings fit their rules. Sift's default Ollama endpoint is `http://localhost:11434`. Generation waits for a response by default. Press `Ctrl+C` to cancel.

| Option | When to use it |
| --- | --- |
| `--ollama-url URL` | Use a different local Ollama endpoint. |
| `--llm-timeout-seconds 120` | Set a 120-second deadline per generation request. Use `0` to wait without a deadline. |
| `--output reviewed.json --output-format json` | Save machine-readable replay output. |
| `--snaffler` | Render CLI text in Snaffler style. |

## Troubleshooting

- **The input is rejected:** `--input` must point to a Sift CLI JSON results file, not a text log.
- **Ollama cannot be reached:** Start the local server or set `--ollama-url` to its actual address.
- **The model is unavailable:** Confirm the name of a locally installed model and pass it with `--ollama-model`.

Run `.\sift.exe analyze --help` (or `./sift analyze --help`) for the complete option list.
