# Changelog

## Unreleased

### Slack browser sign-in

- Support `slack --browser` in Native AOT releases with an installed Edge or Chrome browser, including resumed browser scans.

### Rule matching

- Add an offline rule editor with .NET regex validation, live testing, and ruleset import and export.
- Use .NET regex by default for every detection target. Bundled rules keep their existing matches. See [upgrading custom rules](README.md#upgrading-custom-rules).

### Saved scan resume

- Add `sift resume` and `sift resume --list` to reopen saved scans by short ID, restore scan settings, and export earlier and new findings together. Continue with changed rules after confirmation, or register matching legacy checkpoints using the original command with `--resume`.
- Recognize the Windows x64 v0.1.73 bundled-rule checkpoint ID so interrupted Atlassian scans can resume from that release.

### SMB scan stalls

- Prefer `--smb-timeout` with durations such as `20s`, `2m` and `1h`, while retaining bare seconds and the `--smb-timeout-seconds` alias. Keep the default, bounds and resume identity unchanged.
- Add `--smb-timeout-seconds` (1–3600, default 120) to `network` and `domain`. Apply it to managed SMB discovery and scan calls, cap underlying response waits when a shorter deadline is chosen, and preserve resume identities when changing the timeout.
- Actively disconnect timed-out/cancelled scan transports on a separate bounded interrupt path. Keep late-call ownership and buffer safety while releasing call capacity when the transport unwinds; discard sessions without additional graceful SMB cleanup requests. Cover more than 32 successive failures followed by healthy work.
- Apply a two-minute deadline and cancellation to synchronous SMB scan connections, file opens/reads/closes and directory listings. Discard timed-out sessions, continue remaining work and retain failed files/subtrees for resume instead of waiting indefinitely at a checkpoint.
- Isolate late calls from scanner buffers and session reuse, and bound outstanding SMB calls and cleanup across shares. Add regression coverage for blocked reads, cancellation, late connections, cleanup, sibling traversal and checkpoint completion.

### Dependency security

- Pin `System.Security.Cryptography.Pkcs` to 8.0.2 to resolve the two CMS denial-of-service advisories inherited through Kerberos.NET. Refresh the CLI, test and all six platform lockfiles.
- Bundle the patched .NET 10.0.14 runtime/compiler in Native AOT releases to resolve the Brotli decoder advisory found while validating platform restores.

### Analyze evidence highlighting

- Preserve marked match locations when replaying standard CLI logs and saving results as JSON. Repeated analysis keeps a single highlight on the original occurrence; evidence without a reliable match location is displayed without a guessed highlight.
- Match literal asterisks before interpreting legacy masks, and avoid matching masked prefixes inside unrelated words or choosing between ambiguous tokens.
- Recover raw metadata paths from their display wrappers without accumulating highlight markers or removing literal bracket pairs in filenames and parent directories.

### LLM validation

- Wait for Ollama generation by default. Use `--llm-timeout-seconds` to set a deadline or override the deadline in a saved scan.
- Use `--llm-filter` on scans and `analyze` to keep findings that match your own criteria. It replaces the sensitive-only flags in help and guides. Legacy flags still work for existing scripts and checkpoints.
- Require an explanation for sensitive matches and ask Ollama once to repair a missing or copied reason. Keep the verdict when the retry fails and preserve it when replaying text reports.
- Validate metadata as well as content when `--llm-validate` is enabled. Built-in validators run first, and rule-level LLM opt-outs have been removed.
- Use the full prompt to identify reusable verdicts. Report skipped and failed validations in the scan summary, and reject incomplete model replies as errors.
- Disable Ollama thinking by default with an explicit `think: false`. Add `--llm-think off|on|low|medium|high|xhigh` to all scan commands and `analyze` to choose a mode or a model-supported level.
- Include the thinking setting in validation cache keys and LLM-enabled scan resume scopes so changing it does not reuse earlier validation results.

### Binary scan diagnostics

- Keep expected PDF OCR, malformed/encrypted Office document, embedded-content and archive-limit failures at debug level, including the remote scanner's follow-up diagnostics. Preserve extracted-text findings, incomplete counts, exit code 3 and pending resume entries.
- Preserve exception details for debug logging and distinguish unexpected extraction faults, including faults inside embedded content, so scanner bugs still produce warnings.
- Handle empty or very short PDFs before the parser's header search, avoiding an out-of-range seek reported as a scanner fault.
- Native Windows CLI proof: 21 unreadable synthetic documents produced no default warnings, retained a valid text finding and returned exit code 3; debug logging exposed all 21 reasons and available exception stacks.

### Microsoft 365 coverage

- Scan storage and all nine implemented service adapters by default using existing access: Teams, Planner, To Do, OneNote, shared mail, SharePoint Embedded, Viva Engage, Power BI and Power Platform. Only additional permission consent requires `--request-additional-permissions`; Global Administrator is not required for content already accessible through a suitably consented application.
- Include hidden, specialized and custom file libraries, Site Assets, page libraries, galleries and accessible preservation libraries. Exclude only each library's system `Forms` directory, while including ordinary and nested folders with similar names.
- Inspect subsites, generic-list fields and attachments, custom library columns, modern page canvas text, historical files and recycle-bin metadata. Reconcile OneDrive discovery and supplement accessible/shared files through supported search APIs.
- Follow accessible OneDrive/SharePoint shortcuts with target-identity deduplication, cycle detection, bounded depth and continuation limits. Target changes remain discoverable on resume without relying on the source shortcut's delta state.
- Inspect sharing identities, roles, inheritance and guest membership. Reconcile delegated Graph permissions against native SharePoint permissions; preserve unknown/incomplete exposure when access cannot establish a complete assessment.
- Convert `.loop`, `.fluid`, `.whiteboard` and `.wbtx` files to bounded searchable text through Graph HTML conversion. Retain original file identity and metadata, and leave unsupported historical conversions incomplete. Converted HTML does not trigger link crawling.
- Support explicit shared-mailbox targets, including directory SMTP aliases, nested/hidden folders, message bodies and supported attachments. Exclude the signed-in user's own mailbox. Embedded containers require explicit container/type targets and associated grants.

### Document and archive inspection

- Add PowerPoint and OneNote binary extraction alongside Word, Excel and PDF, including supported Office 97–2003 formats and Excel `.xlsb`. Include hidden worksheets/slides, notes, comments, stored formulas, related text parts and supported embedded documents.
- Extend OneNote extraction to notebook packages, supported attachments and stored recognition text. Bound document history, nested documents, expanded bytes and extraction output; retain available findings when extraction is incomplete.
- Inspect supported archive entries even when no rule matches the outer archive filename. Include ZIP, 7z, RAR, TAR and common compressed TAR wrappers, with shared entry, nesting, buffering and expansion limits.
- Recognize valid empty TAR archives and report zero-byte, unrecognizable or malformed payloads as incomplete with concise diagnostics. Preserve archive entry paths and partial findings; unavailable content remains pending.
- Enable bounded image/PDF OCR for binary CLI scans when Tesseract is installed. Report unavailable OCR as incomplete when required to inspect content. Office installation, macro execution and external-document link traversal are not required.
- Extend bundled document rule profiles and identity/financial rules to the supported formats. Custom rule extension lists remain authoritative.

### Network scans and resume

- Keep bundled-rule resume keys stable across rebuilds when rules are unchanged, and recover matching Atlassian Windows x64 v0.1.68 and v0.1.72 checkpoints.
- Honor the complete UNC folder path supplied to `network --device` (`-d`) instead of scanning its entire share. Keep nested targets separate in resume state and preserve the folder suffix when rewriting hosts through custom DNS.
- Match literal path separators in wildcard directory ignores, including full UNC paths with Japanese names.
- Make full UNC ignores tolerate short hostnames and FQDNs in either direction without conflating different explicit domains, shares or IP addresses. Normalize extended UNC paths and canonically equivalent Unicode text.
- Accept raw NT hashes, leading-colon hashes, LM:NT pairs, labelled hashes and pwdump/secretsdump records through both direct and environment-variable inputs. Normalize them to the same NT hash bytes and reject challenge/response captures.
- Decode rule files with strict UTF-8 or BOM-marked UTF-16/UTF-32. Stop startup with conversion instructions for invalid encodings, and fail on unreadable or malformed rules instead of silently omitting exclusions.
- Add `network --targets-file` (`--target-file`, `-t`) for mixed IPv4/IPv6 addresses, hostnames and CIDRs, one per line. Accept comments, whitespace, optional quotes, UTF-8 and BOM-marked UTF-16; validate entries before discovery and deduplicate repeated hosts/ranges within bounded expansion limits.
- Keep interrupted or failed files/subtrees pending, and advance checkpoints only after processing and journal updates succeed. Detect same-size remote edits using server versions/timestamps; refresh metadata and skip unchanged content downloads on resume.
- Harden resume-journal recovery, cleanup and synchronization with `System.Threading.Lock` for synchronous state and an asynchronous gate for durable writes. Keep partial progress usable without treating omitted content as complete.
- Honor server throttling across workers and enforce configured head-sampling limits even when a server ignores byte ranges. Large ordinary text files continue to use deliberate sampling for efficiency.
- Group expected access, missing-file, lock and unavailable-source diagnostics. Keep genuine failures visible through bounded warning samples and summaries, with exit code `3` for incomplete scans.
- Refresh locked dependencies, licensed interoperability fixtures and cross-platform Native AOT build inputs.

### API correctness fixes

- Correct SharePoint accessible-file search sorting to `docid:ascending`, eliminating the misleading search-syntax HTTP 400.
- Continue native sharing reconciliation when delegated Graph directory lookups encounter unavailable principals; retain incomplete results when reconciliation also fails.
- Exclude Graph's current version from historical downloads and count only earlier versions against the history limit.
- Normalize CAML `FileRef` paths that omit the leading slash, reject sibling-library paths, and consume rowset pagination independently of change-token pagination. Repeated continuations stop without premature checkpoints.
- Classify wrapped Graph library-field 403/404 failures as expected while retaining content findings and incomplete state. Genuine request errors remain visible.

### Validation and limits

- 1,117 regression tests passed. Windows x64 Native AOT publication, executable smoke checks and public-boundary verification passed.
- Bounded read-only tenant checks returned 60 successful baseline API responses and 21 successful production-reader rechecks. Sampled storage, Teams, OneNote, Planner, To Do list and shared-mail content requests succeeded. Current Loop/Whiteboard conversion and Loop history also passed with existing delegated access.
- Live checks do not establish an entire tenant inventory or equivalent permissions for every app registration. Empty collections verify request acceptance only. Power BI, Viva Engage, Power Apps/Dataverse and Embedded APIs remain unverified live where grants or targets were unavailable; app-only and sovereign-cloud modes were not exercised live.
- An older sampled Whiteboard version remained unreadable as converted text, and an unresolved directory sharing group remained unknown/incomplete. These conditions preserve other findings and prevent false completion.
- Forms questions/responses, Planner Premium/Project completeness, Power Platform content outside Dataverse, semantic-model row queries and original recycle-bin payload downloads remain outside the implemented coverage. Supported storage exports can still be scanned.
- Ollama is optional and is called only when local LLM validation is explicitly enabled. Normal scans and the tenant validation above require no LLM.
