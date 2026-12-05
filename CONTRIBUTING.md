# Contributing

Bug reports and focused pull requests are welcome. Open an issue before starting a large change so the approach can be agreed first if it's not clear.
PLEASE check your work if it was done by an AI.

Keep changes limited to Sift, include tests where practical and run the following commands before opening a pull request:

```powershell
dotnet restore .\Stratus.Sift.slnx --locked-mode
dotnet build .\Stratus.Sift.slnx --configuration Release --no-restore
dotnet test .\Stratus.Sift.slnx --configuration Release --no-build
```

Use an installed .NET 10 runtime version 10.0.14 or later for source or framework-dependent runs. The documented Native AOT release flow bundles the patched runtime pinned in the CLI project; custom non-AOT self-contained builds should also target a patched runtime.

By contributing, you confirm that you have the right to submit the work under the repository's AGPL-3.0-only licence.

Record user-visible upgrades and fixes under `Unreleased` in [CHANGELOG.md](CHANGELOG.md), and update the relevant README examples or coverage limits. The release workflow includes those notes in GitHub release descriptions. Build outputs, local scan results and tenant-validation logs belong in Git-ignored local directories such as `artifacts/`; keep required, licensed test fixtures under `tests/`.

## Update the rule editor

- After changing bundled rules in `src/Stratus.Sift.Core/Defaults/Data`, run `pwsh -File eng/Update-RuleEditorDefaults.ps1`.
- After changing the regex bridge in `eng/RuleEditor.Regex`, run `pwsh -File eng/Publish-RuleEditor.ps1` to rebuild the embedded .NET runtime and bridge.

## How to add a connector
To add a connector, simply add a folder under src/Status.Sift.Connectors for the service, keep all your code in there and implement the interfaces: IConnector, IConnectorDiscoveryReportProvider, IConnectorCheckpointScopeProvider.

Keep all code for that connector in the single folder and everyone will be happy... probably.
