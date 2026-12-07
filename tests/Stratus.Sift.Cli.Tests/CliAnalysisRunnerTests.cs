using System.Text.Json;
using Stratus.Sift.Cli;
using Stratus.Sift.Core.Enums;
using Stratus.Sift.Core.Validation;

namespace Stratus.Sift.Cli.Tests;

public sealed class CliAnalysisRunnerTests : IDisposable
{
    private readonly string _tempDirectory = Path.Combine(Path.GetTempPath(), "snare-cli-analysis-tests", Guid.NewGuid().ToString("n"));

    public CliAnalysisRunnerTests()
    {
        Directory.CreateDirectory(_tempDirectory);
    }

    [Fact]
    public async Task RunAnalyzeAsync_ReplaysJsonFindingsToOutputFile()
    {
        var inputPath = Path.Combine(_tempDirectory, "input.json");
        var outputPath = Path.Combine(_tempDirectory, "output.json");
        await File.WriteAllTextAsync(inputPath, JsonSerializer.Serialize(new CliJsonOutputDocument
        {
            Title = "Saved scan",
            SummaryTitle = "Scan complete",
            FilesDiscovered = 3,
            FilesScanned = 2,
            Findings = 1,
            FindingsList =
            [
                new CliOutputFindingRecord
                {
                    RuleName = "OpenAI API Key",
                    ClassifierName = "OpenAI API Key",
                    ResourcePath = "/repo/.env",
                    Severity = "High",
                    ConfidenceLevel = "High",
                    Exposure = "Unknown",
                    Owner = "Unknown",
                    RedactedValue = "sk********",
                    Snippet = "OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456",
                    DetectedAtUtc = DateTime.UtcNow
                }
            ]
        }));

        await CliAnalysisRunner.RunAnalyzeAsync(
            inputPath,
            sensitiveOnly: false,
            llmOptions: null,
            outputOptions: new CliOutputOptions(outputPath, CliOutputFormat.Json, CliOutputStyle.Default));

        var replayed = await CliAnalysisRunner.LoadAsync(outputPath);
        var finding = Assert.Single(replayed.FindingsList);
        Assert.Equal("OpenAI API Key", finding.RuleName);
        Assert.Equal("/repo/.env", finding.ResourcePath);
    }

    [Fact]
    public async Task LoadAsync_AutoDetectsStandardCliTextOutput()
    {
        var inputPath = Path.Combine(_tempDirectory, "saved.cli");
        await File.WriteAllTextAsync(inputPath, """
            Saved scan
            Finding: OpenAI API Key
              Risk: High
              Path: /repo/.env
              Evidence: OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456
              Reason: Looks like a real secret in an environment file.
              Sensitive reason: likely live credential in env file

            Analysis complete
            Elapsed: 00:00:03
            Files scanned: 1
            Findings: 1
            """);

        var document = await CliAnalysisRunner.LoadAsync(inputPath);

        Assert.Equal("Saved scan", document.Title);
        Assert.Equal(1, document.Findings);

        var finding = Assert.Single(document.FindingsList);
        Assert.Equal("OpenAI API Key", finding.RuleName);
        Assert.Equal("/repo/.env", finding.ResourcePath);
        Assert.Equal("OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456", finding.Snippet);
        Assert.Equal(LlmValidationStatus.Accepted, finding.LlmValidationStatus);
        Assert.Equal("Looks like a real secret in an environment file.", finding.LlmValidationReason);
        Assert.Equal("likely live credential in env file", finding.LlmSensitivityReason);
    }

    [Fact]
    public async Task LoadAsync_LegacyClassifierReasonDoesNotMarkFindingSensitive()
    {
        var inputPath = Path.Combine(_tempDirectory, "legacy-reason.cli");
        await File.WriteAllTextAsync(inputPath, """
            Saved scan
            Finding: Example
              Risk: Medium
              Path: /repo/file.txt
              Reason: The artifact matches the rule.
              LLM: match, not sensitive via fixture-model
            """);

        var finding = Assert.Single((await CliAnalysisRunner.LoadAsync(inputPath)).FindingsList);
        Assert.Equal("The artifact matches the rule.", finding.LlmValidationReason);
        Assert.Null(finding.LlmSensitivityReason);
        Assert.False(finding.LlmIsSensitive);
    }

    [Fact]
    public async Task LoadAsync_PreservesVerboseCliMetadata()
    {
        var inputPath = Path.Combine(_tempDirectory, "verbose.cli");
        await File.WriteAllTextAsync(inputPath, """
            Saved scan
            Finding: Example
              Risk: Medium
              Path: /repo/file.txt
              Owner: alice
              Last edit (UTC): 2026-10-01T12:30:00.0000000+00:00
            """);

        var finding = Assert.Single((await CliAnalysisRunner.LoadAsync(inputPath)).FindingsList);
        Assert.Equal("alice", finding.Owner);
        Assert.Equal(new DateTimeOffset(2026, 10, 1, 12, 30, 0, TimeSpan.Zero), finding.LastEditedAtUtc);
    }

    [Fact]
    public async Task LoadAsync_ReadsLocalVerboseCliMetadata()
    {
        var inputPath = Path.Combine(_tempDirectory, "local-verbose.cli");
        var edited = new DateTimeOffset(2026, 10, 1, 23, 30, 0, TimeSpan.FromHours(11));
        await File.WriteAllTextAsync(inputPath, $"""
            Saved scan
            Finding: Example
              Risk: Medium
              Path: /repo/file.txt
              Owner: alice
              Last edit (local): {edited:O}
            """);

        var finding = Assert.Single((await CliAnalysisRunner.LoadAsync(inputPath)).FindingsList);
        Assert.Equal("alice", finding.Owner);
        Assert.Equal(edited, finding.LastEditedAtLocal);
        Assert.Equal(edited.UtcDateTime, CliAnalysisRunner.ToIssue(finding).LastEditedAtUtc?.UtcDateTime);
    }

    [Theory]
    [InlineData(false, LlmValidationStatus.Accepted, "likely live credential in env file", "Reason: likely live credential in env file")]
    [InlineData(true, LlmValidationStatus.Accepted, "likely live credential in env file", "Reason: likely live credential in env file")]
    [InlineData(false, LlmValidationStatus.Accepted, "…", "Sensitive: Yes")]
    [InlineData(false, LlmValidationStatus.Rejected, "likely live credential in env file", "Reason: likely live credential in env file")]
    public async Task RunAnalyzeAsync_SensitiveFinding_RoundTripsThroughText(bool metadata, LlmValidationStatus classifierStatus,
        string reason, string expectedLine)
    {
        var inputPath = Path.Combine(_tempDirectory, "input.json");
        var outputPath = Path.Combine(_tempDirectory, "output.cli");
        await File.WriteAllTextAsync(inputPath, JsonSerializer.Serialize(new CliJsonOutputDocument
        {
            Title = "Saved scan",
            Findings = 1,
            FindingsList =
            [
                new CliOutputFindingRecord
                {
                    RuleName = "OpenAI API Key",
                    ClassifierName = "OpenAI API Key",
                    ResourcePath = "/repo/.env",
                    Severity = "High",
                    ConfidenceLevel = "High",
                    Exposure = "Unknown",
                    Owner = "Unknown",
                    RedactedValue = "sk********",
                    Snippet = "OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456",
                    LlmValidationStatus = classifierStatus,
                    LlmValidationModel = "llama3.2:latest",
                    LlmIsSensitive = true,
                    IsMetadata = metadata,
                    LlmSensitivityReason = reason,
                    DetectedAtUtc = DateTime.UtcNow
                }
            ]
        }));

        await CliAnalysisRunner.RunAnalyzeAsync(
            inputPath,
            sensitiveOnly: true,
            llmOptions: null,
            outputOptions: new CliOutputOptions(outputPath, CliOutputFormat.Cli, CliOutputStyle.Default));

        var replayedText = await File.ReadAllTextAsync(outputPath);
        Assert.DoesNotContain("LLM:", replayedText);
        Assert.DoesNotContain("LLM classifier match:", replayedText);
        Assert.DoesNotContain("Sensitive reason:", replayedText);
        Assert.Contains(expectedLine, replayedText);
        var replayedFinding = Assert.Single((await CliAnalysisRunner.LoadAsync(outputPath)).FindingsList);
        Assert.Equal(metadata, replayedFinding.IsMetadata);
        Assert.Null(replayedFinding.LlmValidationStatus);
        Assert.True(replayedFinding.LlmIsSensitive);
        Assert.Equal($"  {expectedLine}", Assert.Single(CliFindingFormatter.FormatLlmReasonLines(CliAnalysisRunner.ToIssue(replayedFinding))));
    }

    [Fact]
    public async Task RunAnalyzeAsync_SensitiveFinding_FallsBackToEvidenceSummaryWhenSensitivityReasonMissing()
    {
        var inputPath = Path.Combine(_tempDirectory, "input-fallback.json");
        var outputPath = Path.Combine(_tempDirectory, "output-fallback.cli");
        await File.WriteAllTextAsync(inputPath, JsonSerializer.Serialize(new CliJsonOutputDocument
        {
            Title = "Saved scan",
            Findings = 1,
            FindingsList =
            [
                new CliOutputFindingRecord
                {
                    RuleName = "PowerShell Credential Usage",
                    ClassifierName = "PowerShell Credential Usage",
                    ResourcePath = "/repo/build.ps1",
                    Severity = "High",
                    ConfidenceLevel = "High",
                    Exposure = "Unknown",
                    Owner = "Unknown",
                    Snippet = "$cred = ConvertTo-SecureString \"hunter2\" -AsPlainText -Force",
                    LlmValidationStatus = LlmValidationStatus.Accepted,
                    LlmValidationModel = "gpt-oss:120b-cloud",
                    LlmValidationReason = "Looks valid",
                    LlmValidationEvidenceSummary = "Inline credential appears live in script",
                    LlmIsSensitive = true,
                    LlmSensitivityReason = string.Empty,
                    DetectedAtUtc = DateTime.UtcNow
                }
            ]
        }));

        await CliAnalysisRunner.RunAnalyzeAsync(
            inputPath,
            sensitiveOnly: true,
            llmOptions: null,
            outputOptions: new CliOutputOptions(outputPath, CliOutputFormat.Cli, CliOutputStyle.Default));

        var replayedText = await File.ReadAllTextAsync(outputPath);
        Assert.DoesNotContain("LLM:", replayedText);
        Assert.Contains("Reason: Inline credential appears live in script", replayedText);
    }

    [Fact]
    public async Task RunAnalyzeAsync_DoesNotRenderLegacyReasonLineForAcceptedFinding()
    {
        var inputPath = Path.Combine(_tempDirectory, "accepted.json");
        var outputPath = Path.Combine(_tempDirectory, "accepted.cli");
        await File.WriteAllTextAsync(inputPath, JsonSerializer.Serialize(new CliJsonOutputDocument
        {
            Title = "Saved scan",
            Findings = 1,
            FindingsList =
            [
                new CliOutputFindingRecord
                {
                    RuleName = "HTTP Basic Auth Header",
                    ClassifierName = "HTTP Basic Auth Header",
                    ResourcePath = "/repo/request.txt",
                    Severity = "Medium",
                    ConfidenceLevel = "High",
                    Exposure = "Unknown",
                    Owner = "Unknown",
                    Snippet = "Authorization: Basic ZGVtbzpzZWNyZXQ=",
                    LlmValidationStatus = LlmValidationStatus.Accepted,
                    LlmValidationModel = "gpt-oss:120b-cloud",
                    LlmValidationReason = "Decoded credentials and surrounding context indicate a real basic auth header.",
                    LlmIsSensitive = false,
                    DetectedAtUtc = DateTime.UtcNow
                }
            ]
        }));

        await CliAnalysisRunner.RunAnalyzeAsync(
            inputPath,
            sensitiveOnly: false,
            llmOptions: null,
            outputOptions: new CliOutputOptions(outputPath, CliOutputFormat.Cli, CliOutputStyle.Default));

        var replayedText = await File.ReadAllTextAsync(outputPath);
        Assert.DoesNotContain("LLM:", replayedText);
        Assert.DoesNotContain("Reason:", replayedText);
    }

    [Fact]
    public async Task RunAnalyzeAsync_TracksProcessedFindingCountInSummary()
    {
        var inputPath = Path.Combine(_tempDirectory, "progress.json");
        var outputPath = Path.Combine(_tempDirectory, "progress.cli");
        await File.WriteAllTextAsync(inputPath, JsonSerializer.Serialize(new CliJsonOutputDocument
        {
            Title = "Saved scan",
            FindingsList =
            [
                new CliOutputFindingRecord
                {
                    RuleName = "OpenAI API Key",
                    ClassifierName = "OpenAI API Key",
                    ResourcePath = "/repo/.env",
                    Severity = "High",
                    ConfidenceLevel = "High",
                    Exposure = "Unknown",
                    Owner = "Unknown",
                    Snippet = "OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456",
                    DetectedAtUtc = DateTime.UtcNow
                }
            ]
        }));

        await CliAnalysisRunner.RunAnalyzeAsync(
            inputPath,
            sensitiveOnly: false,
            llmOptions: null,
            outputOptions: new CliOutputOptions(outputPath, CliOutputFormat.Cli, CliOutputStyle.Default));

        var replayedText = await File.ReadAllTextAsync(outputPath);
        Assert.Contains("Files scanned: 1", replayedText);
        Assert.Contains("Findings: 1", replayedText);
    }

    [Fact]
    public async Task RunAnalyzeAsync_StandardCliInput_ReplaysEvidenceToCliOutput()
    {
        var inputPath = Path.Combine(_tempDirectory, "saved.cli");
        var outputPath = Path.Combine(_tempDirectory, "replayed.cli");
        await File.WriteAllTextAsync(inputPath, """
            Saved scan
            Finding: OpenAI API Key
              Risk: High
              Path: /repo/.env
              Evidence: OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456

            Analysis complete
            Elapsed: 00:00:03
            Files scanned: 1
            Findings: 1
            """);

        await CliAnalysisRunner.RunAnalyzeAsync(
            inputPath,
            sensitiveOnly: false,
            llmOptions: null,
            outputOptions: new CliOutputOptions(outputPath, CliOutputFormat.Cli, CliOutputStyle.Default));

        var replayedText = await File.ReadAllTextAsync(outputPath);
        Assert.Contains("Evidence:", replayedText);
        Assert.Contains("OPENAI_API_KEY=", replayedText);
    }

    [Fact]
    public async Task LoadAsync_AutoDetectsSnafflerCliTextOutput()
    {
        var inputPath = Path.Combine(_tempDirectory, "saved-snaffler.cli");
        await File.WriteAllTextAsync(inputPath, """
            [tester@HOST] 2026-04-08 10:00:00Z [Info] Saved scan
            [tester@HOST] 2026-04-08 10:00:01Z [File] {Red}<OpenAI API Key|R|sk-prod-abcdefghijklmnopqrstuvwxyz123456|52B|2026-04-08 09:59:00Z>(/repo/.env) OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456
            [tester@HOST] 2026-04-08 10:00:02Z [Info] Snaffler out.
            """);

        var document = await CliAnalysisRunner.LoadAsync(inputPath);

        Assert.Equal("Saved scan", document.Title);

        var finding = Assert.Single(document.FindingsList);
        Assert.Equal("OpenAI API Key", finding.ClassifierName);
        Assert.Equal("High", finding.Severity);
        Assert.Equal("/repo/.env", finding.ResourcePath);
        Assert.Equal("sk-prod-abcdefghijklmnopqrstuvwxyz123456", finding.RedactedValue);
        Assert.Equal("OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456", finding.Snippet);
    }

    [Fact]
    public void PopulateReplayValidationPayload_ExtractsCandidateFromSavedSnippet()
    {
        var storedFinding = new CliOutputFindingRecord
        {
            RuleName = "OpenAI API Key",
            ClassifierName = "OpenAI API Key",
            ResourcePath = "/repo/.env",
            Severity = "High",
            ConfidenceLevel = "High",
            Exposure = "Unknown",
            Owner = "Unknown",
            RedactedValue = "sk********",
            Snippet = "OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456",
            DetectedAtUtc = DateTime.UtcNow
        };

        var issue = CliAnalysisRunner.ToIssue(storedFinding);
        CliAnalysisRunner.PopulateReplayValidationPayload(issue, storedFinding);

        Assert.Equal("sk-prod-abcdefghijklmnopqrstuvwxyz123456", issue.LlmValidationCandidate);
        Assert.Equal(storedFinding.Snippet, issue.LlmValidationContext);
        Assert.Equal(OllamaLlmClassifierValidator.PromptVersion, issue.LlmPromptVersion);
    }

    [Fact]
    public void PopulateReplayValidationPayload_FallsBackToSavedEvidenceWhenRedactedValueIsUnavailable()
    {
        var storedFinding = new CliOutputFindingRecord
        {
            RuleName = "OpenAI API Key",
            ClassifierName = "OpenAI API Key",
            ResourcePath = "/repo/.env",
            Severity = "High",
            ConfidenceLevel = "High",
            Exposure = "Unknown",
            Owner = "Unknown",
            Evidence = "OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456",
            Snippet = "OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456",
            DetectedAtUtc = DateTime.UtcNow
        };

        var issue = CliAnalysisRunner.ToIssue(storedFinding);
        CliAnalysisRunner.PopulateReplayValidationPayload(issue, storedFinding);

        Assert.Equal("OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456", issue.LlmValidationCandidate);
        Assert.Equal(storedFinding.Snippet, issue.LlmValidationContext);
    }

    [Fact]
    public void IsMetadataFinding_ReturnsFalseForReplayContentFindingWithoutRedactedValue()
    {
        var finding = new Stratus.Sift.Core.Models.ScanFinding
        {
            ResourcePath = "/repo/.env",
            RedactedValue = string.Empty,
            Snippet = "OPENAI_API_KEY=sk-prod-abcdefghijklmnopqrstuvwxyz123456"
        };

        Assert.False(CliFindingFormatter.IsMetadataFinding(finding));
    }

    [Fact]
    public void BuildRootCommand_IncludesAnalyzeCommand()
    {
        var parseResult = CliCommandFactory.BuildRootCommand().Parse("analyze --input saved.json");

        Assert.Empty(parseResult.Errors);
    }

    [Fact]
    public void PromptForModelSelection_ReturnsSelectedModel()
    {
        var outputs = new List<string>();
        var prompts = new List<string>();
        var reads = new Queue<string?>(["2"]);

        var selected = CliLlmValidationSupport.PromptForModelSelection(
            ["llama3.2:latest", "qwen3:8b"],
            () => reads.Dequeue(),
            outputs.Add,
            prompts.Add);

        Assert.Equal("qwen3:8b", selected);
        Assert.Contains("Select an Ollama model for findings review:", outputs);
        Assert.Contains("Model number (or q to cancel): ", prompts);
    }

    [Fact]
    public void PromptForModelSelection_RepromptsAfterInvalidInput()
    {
        var outputs = new List<string>();
        var prompts = new List<string>();
        var reads = new Queue<string?>(["9", "1"]);

        var selected = CliLlmValidationSupport.PromptForModelSelection(
            ["llama3.2:latest"],
            () => reads.Dequeue(),
            outputs.Add,
            prompts.Add);

        Assert.Equal("llama3.2:latest", selected);
        Assert.Contains(outputs, line => line.Contains("Invalid selection '9'.", StringComparison.Ordinal));
        Assert.Equal(2, prompts.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("q")]
    [InlineData("quit")]
    [InlineData("exit")]
    public void PromptForModelSelection_CancelsCleanly(string? input)
    {
        var reads = new Queue<string?>([input]);

        var exception = Assert.Throws<InvalidOperationException>(() => CliLlmValidationSupport.PromptForModelSelection(
            ["llama3.2:latest"],
            () => reads.Dequeue(),
            _ => { },
            _ => { }));

        Assert.Equal("Interactive model selection was canceled.", exception.Message);
    }

    [Fact]
    public async Task RunAnalyzeAsync_PreservesMarkedOccurrenceAcrossTextAndJsonReplays()
    {
        const string evidence = "token=same before actual=[[same]] after";
        const string snippet = "token=same before actual=same after";
        const int matchStart = 25;
        var input = Path.Combine(_tempDirectory, "marked.cli");
        await File.WriteAllTextAsync(input, $"""
            Saved scan
            Finding: Credential
              Risk: High
              Path: /synthetic/settings.txt
              Evidence: {evidence}
            """);

        for (var iteration = 0; iteration < 3; iteration++)
        {
            var output = Path.Combine(_tempDirectory, $"replay-{iteration}.cli");
            await CliAnalysisRunner.RunAnalyzeAsync(input, false,
                outputOptions: new CliOutputOptions(output, CliOutputFormat.Cli, CliOutputStyle.Default));
            var evidenceLine = Assert.Single(await File.ReadAllLinesAsync(output), line => line.StartsWith("  Evidence: "));
            Assert.Equal($"  Evidence: {evidence}", evidenceLine);
            var finding = Assert.Single((await CliAnalysisRunner.LoadAsync(output)).FindingsList);
            Assert.Equal(snippet, finding.Snippet);
            Assert.Equal("same", finding.RedactedValue);
            Assert.Equal(matchStart, finding.SnippetMatchStart);
            input = output;
        }

        var json = Path.Combine(_tempDirectory, "replay.json");
        await CliAnalysisRunner.RunAnalyzeAsync(input, false,
            outputOptions: new CliOutputOptions(json, CliOutputFormat.Json, CliOutputStyle.Default));
        var stored = Assert.Single((await CliAnalysisRunner.LoadAsync(json)).FindingsList);
        Assert.Equal(matchStart, stored.SnippetMatchStart);
        var issue = CliAnalysisRunner.ToIssue(stored);
        Assert.Equal(evidence, CliFindingFormatter.FormatFindingEvidence(issue, issue.ResourcePath));
        CliAnalysisRunner.PopulateReplayValidationPayload(issue, stored);
        Assert.Equal("same", issue.LlmValidationCandidate);
        Assert.Equal(snippet, issue.LlmValidationContext);
    }

    [Theory]
    [InlineData("password=TopSecret42; ordinary context ordinary context ordinary context ordinary context")]
    [InlineData("password=TopSecret42; literal [[unclosed bracket")]
    [InlineData("first=[[one]] second=[[two]]")]
    public async Task RunAnalyzeAsync_UnknownMatchLocationDoesNotInventHighlights(string evidence)
    {
        var input = Path.Combine(_tempDirectory, "unknown.cli");
        var output = Path.Combine(_tempDirectory, "unknown-replay.cli");
        await File.WriteAllTextAsync(input, $"""
            Saved scan
            Finding: Credential
              Risk: High
              Path: /synthetic/settings.txt
              Evidence: {evidence}
            """);

        await CliAnalysisRunner.RunAnalyzeAsync(input, false,
            outputOptions: new CliOutputOptions(output, CliOutputFormat.Cli, CliOutputStyle.Default));

        var evidenceLine = Assert.Single(await File.ReadAllLinesAsync(output), line => line.StartsWith("  Evidence: "));
        Assert.Equal($"  Evidence: {evidence}", evidenceLine);
        var stored = Assert.Single((await CliAnalysisRunner.LoadAsync(output)).FindingsList);
        Assert.Equal(evidence, stored.Snippet);
        Assert.Empty(stored.RedactedValue);
        Assert.Null(stored.SnippetMatchStart);
    }

    [Theory]
    [InlineData("/synthetic/passwords.txt")]
    [InlineData("/synthetic/[[literal]].txt")]
    [InlineData("/synthetic/[[folder]]/passwords.txt")]
    [InlineData("/synthetic/[[literal]]")]
    [InlineData("https://example.test/[[folder]]/passwords.txt?tag=[[literal]]")]
    public async Task RunAnalyzeAsync_MetadataReplaysPreserveRawPathsAndLiteralBrackets(string path)
    {
        var input = Path.Combine(_tempDirectory, "metadata.json");
        await File.WriteAllTextAsync(input, JsonSerializer.Serialize(new CliJsonOutputDocument
        {
            FindingsList =
            [
                new CliOutputFindingRecord
                {
                    RuleName = "Credential filename", ClassifierName = "Credential filename", ResourcePath = path,
                    IsMetadata = true, RedactedValue = "[METADATA MATCH]"
                }
            ]
        }));
        string? firstPathLine = null;
        for (var iteration = 0; iteration < 3; iteration++)
        {
            var output = Path.Combine(_tempDirectory, $"metadata-{iteration}.cli");
            await CliAnalysisRunner.RunAnalyzeAsync(input, false,
                outputOptions: new CliOutputOptions(output, CliOutputFormat.Cli, CliOutputStyle.Default));
            var pathLine = Assert.Single(await File.ReadAllLinesAsync(output), line => line.StartsWith("  Path: "));
            firstPathLine ??= pathLine;
            Assert.Equal(firstPathLine, pathLine);
            var stored = Assert.Single((await CliAnalysisRunner.LoadAsync(output)).FindingsList);
            Assert.True(stored.IsMetadata);
            Assert.Equal(path, stored.ResourcePath);
            Assert.Equal("[METADATA MATCH]", stored.RedactedValue);
            input = output;
        }

        var json = Path.Combine(_tempDirectory, "metadata-replay.json");
        await CliAnalysisRunner.RunAnalyzeAsync(input, false,
            outputOptions: new CliOutputOptions(json, CliOutputFormat.Json, CliOutputStyle.Default));
        Assert.Equal(path, Assert.Single((await CliAnalysisRunner.LoadAsync(json)).FindingsList).ResourcePath);
    }

    [Fact]
    public async Task LoadAsync_PreservesLiteralBracketPairsInsideMarkedValue()
    {
        var input = Path.Combine(_tempDirectory, "literal-brackets.cli");
        await File.WriteAllTextAsync(input, """
            Saved scan
            Finding: Credential
              Risk: High
              Path: /synthetic/settings.txt
              Evidence: password=[[[[literal]]]] end
            """);

        var stored = Assert.Single((await CliAnalysisRunner.LoadAsync(input)).FindingsList);

        Assert.Equal("password=[[literal]] end", stored.Snippet);
        Assert.Equal("[[literal]]", stored.RedactedValue);
        Assert.Equal(9, stored.SnippetMatchStart);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDirectory))
        {
            Directory.Delete(_tempDirectory, recursive: true);
        }
    }
}
