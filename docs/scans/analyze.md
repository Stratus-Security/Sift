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

## 2. Replay or filter the file

Replay the findings as text without reading `C:\Data` again:

```powershell
.\sift.exe analyze --input findings.json --output findings.log
```

Add `--sensitive-only` to keep findings already marked sensitive in the saved file.

## 3. Validate with a local model

Start Ollama, choose an installed model, and replace `MODEL_NAME` below with its name:

```powershell
.\sift.exe analyze --input findings.json --llm-validate --ollama-model MODEL_NAME --sensitive-only --output reviewed.log
```

`--llm-validate` reviews saved content and metadata findings. `--sensitive-only` uses the new verdict. Sift's default Ollama endpoint is `http://localhost:11434`.

| Option | When to use it |
| --- | --- |
| `--ollama-url URL` | Use a different local Ollama endpoint. |
| `--llm-timeout-seconds 120` | Allow more time per validation request. |
| `--output reviewed.json --output-format json` | Save machine-readable replay output. |
| `--snaffler` | Render CLI text in Snaffler style. |

## Troubleshooting

- **The input is rejected:** `--input` must point to a Sift CLI JSON results file, not a text log.
- **Ollama cannot be reached:** Start the local server or set `--ollama-url` to its actual address.
- **The model is unavailable:** Confirm the name of a locally installed model and pass it with `--ollama-model`.

Run `.\sift.exe analyze --help` (or `./sift analyze --help`) for the complete option list.
