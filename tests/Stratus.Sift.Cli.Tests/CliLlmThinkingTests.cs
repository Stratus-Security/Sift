using System.CommandLine;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Stratus.Sift.Cli;
using Stratus.Sift.Core.Enums;
using Stratus.Sift.Core.Models;
using Stratus.Sift.Core.Validation;

namespace Stratus.Sift.Cli.Tests;

public sealed class CliLlmThinkingTests
{
    [Fact]
    public async Task Validator_DefaultSendsThinkingOff()
    {
        using var handler = new OllamaHandler();
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "qwen3.8" });

        var result = await validator.ValidateAsync(new LlmValidationRequest { ClassifierName = "Secret", Candidate = "secret-value" });

        Assert.Equal(LlmValidationStatus.Accepted, result.Status);
        Assert.Equal("false", handler.ThinkJson);
        Assert.Equal(1, handler.Requests);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ody")]
    public async Task Validator_RecoversTheExplanationWithoutRepeatingTheVerdict(string? initialReason)
    {
        const string recovered = "The file exposes a credential in plain text.";
        var initialVerdict = initialReason is null
            ? """{"isMatch":true,"isSensitive":true,"evidenceSummary":"..."}"""
            : JsonSerializer.Serialize(new { isMatch = true, isSensitive = true, evidenceSummary = "...", sensitivityReason = initialReason });
        var reply = 0;
        using var handler = new OllamaHandler(_ => ++reply == 1 ? initialVerdict :
            JsonSerializer.Serialize(new { sensitivityReason = recovered, isMatch = false, isSensitive = false }));
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var request = new LlmValidationRequest { ClassifierName = "Fixture", Candidate = "sample-value", Snippet = "Body includes sample-value" };

        var result = await validator.ValidateAsync(request);
        Assert.Equal(LlmValidationStatus.Accepted, result.Status);
        Assert.True(result.IsSensitive);
        Assert.Equal(recovered, result.SensitivityReason);
        Assert.Equal(recovered, (await validator.ValidateAsync(request)).SensitivityReason);
        Assert.Equal(2, handler.Requests);
        Assert.Equal(1, handler.Schemas[0].GetProperty("properties").GetProperty("sensitivityReason").GetProperty("minLength").GetInt32());
        Assert.Equal("sensitivityReason", Assert.Single(handler.Schemas[1].GetProperty("required").EnumerateArray()).GetString());
        Assert.False(handler.Schemas[1].GetProperty("properties").TryGetProperty("isMatch", out _));
    }

    [Theory]
    [InlineData(false, "...")]
    [InlineData(true, "A credential is visible in the configuration.")]
    public async Task Validator_UnavailableExplanationKeepsTheAcceptedSensitiveVerdict(bool timeout, string summary)
    {
        var reply = 0;
        using var handler = new OllamaHandler(_ =>
        {
            if (++reply == 1)
                return JsonSerializer.Serialize(new { isMatch = true, isSensitive = true, evidenceSummary = summary, sensitivityReason = "..." });
            if (timeout) throw new TaskCanceledException("Explanation request timed out.");
            throw new HttpRequestException("Explanation request failed.");
        });
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });

        var result = await validator.ValidateAsync(new LlmValidationRequest { ClassifierName = "Fixture", Candidate = "sample-value" });

        Assert.Equal(LlmValidationStatus.Accepted, result.Status);
        Assert.True(result.IsSensitive);
        Assert.Equal(summary == "..." ? string.Empty : summary, result.SensitivityReason);
        Assert.Equal(2, handler.Requests);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task Validator_DoesNotRequestAnExplanationForNonSensitiveVerdicts(bool isMatch, bool isSensitive)
    {
        using var handler = new OllamaHandler(_ => JsonSerializer.Serialize(new { isMatch, isSensitive }));
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });

        var result = await validator.ValidateAsync(new LlmValidationRequest { ClassifierName = "Fixture", Candidate = "sample-value" });

        Assert.Equal(isMatch ? LlmValidationStatus.Accepted : LlmValidationStatus.Rejected, result.Status);
        Assert.Equal(1, handler.Requests);
    }

    [Theory]
    [InlineData(false, true, true, true)]
    [InlineData(false, true, false, false)]
    [InlineData(true, false, true, false)]
    [InlineData(true, false, false, true)]
    public async Task ValidateFinding_UsesTheRequestedVerdictToFilter(bool isMatch, bool isSensitive, bool sensitiveOnly, bool kept)
    {
        const string reason = "The service password is exposed in clear text.";
        using var handler = new OllamaHandler(_ => JsonSerializer.Serialize(new
        {
            isMatch, isSensitive, sensitivityReason = isSensitive ? reason : "Not applicable."
        }));
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var options = new CliLlmOptions(true, "http://localhost:11434", "fixture-model", 20, sensitiveOnly);
        var finding = new ScanFinding
        {
            ClassifierName = "Environment Secret Assignment",
            RuleName = "Environment Secret Assignment",
            ResourcePath = "fixture.txt",
            RedactedValue = "fixture-value",
            Snippet = "FTP Username: fixture-account ● FTP Password: fixture-value",
            LlmValidationCandidate = "Password: fixture-value"
        };
        await using var display = new CliProgressDisplay("Filter verdict test");

        var result = await CliLlmValidationSupport.ValidateFindingAsync(validator, finding, options, display);

        Assert.Equal(kept, result is not null);
        Assert.Equal(isMatch ? LlmValidationStatus.Accepted : LlmValidationStatus.Rejected, finding.LlmValidationStatus);
        Assert.Equal(isSensitive, finding.LlmIsSensitive);
        if (isSensitive) Assert.Equal(reason, finding.LlmSensitivityReason);
        Assert.Equal(1, handler.Requests);
    }

    [Theory]
    [InlineData("...", "ody", "", "  Sensitive: Yes")]
    [InlineData("ody", "ody", "", "  Sensitive: Yes")]
    [InlineData("ody", "A credential is stored in plain text.", "A credential is stored in plain text.", "  Reason: A credential is stored in plain text.")]
    [InlineData("Sensitive reason: Cleartext\r\ncredential.\u001b[0m", "ody", "Cleartext credential.", "  Reason: Cleartext credential.")]
    [InlineData("Reason: Cleartext credential.", "ody", "Cleartext credential.", "  Reason: Cleartext credential.")]
    public async Task Validator_KeepsTheSensitivityVerdictWhenTheReasonIsAnExcerptOrPlaceholder(
        string reason, string summary, string expectedReason, string expectedLine)
    {
        var verdict = JsonSerializer.Serialize(new { isMatch = true, isSensitive = true, evidenceSummary = summary, sensitivityReason = reason });
        using var handler = new OllamaHandler(_ => verdict);
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var finding = new ScanFinding
        {
            ClassifierName = "Fixture",
            RedactedValue = "sample-value",
            Snippet = "Body includes sample-value",
            LlmValidationCandidate = "sample-value"
        };
        await using var display = new CliProgressDisplay("Sensitive explanation test");

        Assert.Same(finding, await CliLlmValidationSupport.ValidateFindingAsync(validator, finding, null, display));

        Assert.True(finding.LlmIsSensitive);
        Assert.Equal(expectedReason, finding.LlmSensitivityReason);
        Assert.Equal(expectedLine, Assert.Single(CliFindingFormatter.FormatLlmReasonLines(finding)));
    }

    [Theory]
    [InlineData(RuleTarget.FileName, "example.txt", "example.txt")]
    [InlineData(RuleTarget.FileExtension, "", "(no extension)")]
    [InlineData(null, null, "https://example.test/archive/view")]
    public async Task Validator_CanReviewMetadataFromNewAndOldReports(RuleTarget? target, string? value, string expected)
    {
        var prompt = string.Empty;
        using var handler = new OllamaHandler(text => { prompt = text; return AcceptedVerdict; });
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var finding = CliAnalysisRunner.ToIssue(new CliOutputFindingRecord
        {
            IsMetadata = true,
            MetadataTarget = target,
            MetadataValue = value,
            ResourcePath = "https://example.test/archive/view",
            ClassifierName = "Example metadata"
        });
        await using var display = new CliProgressDisplay("Metadata validation test");

        var accepted = await CliLlmValidationSupport.ValidateFindingAsync(validator, finding, null, display);

        Assert.Same(finding, accepted);
        Assert.Equal(LlmValidationStatus.Accepted, finding.LlmValidationStatus);
        Assert.Contains($"MetadataValue:{Environment.NewLine}{expected}{Environment.NewLine}", prompt, StringComparison.Ordinal);
        if (target.HasValue) Assert.Contains($"MetadataTarget: {target}", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("[METADATA MATCH]", prompt, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Validator_ReusesVerdictsOnlyForTheSamePrompt()
    {
        using var handler = new OllamaHandler(prompt =>
            prompt.Contains("/fixtures/", StringComparison.Ordinal) || prompt.Contains("Sample template.", StringComparison.Ordinal)
                ? """{"isMatch":false,"isSensitive":false}"""
                : AcceptedVerdict);
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var request = new LlmValidationRequest
        {
            ClassifierName = "Fixture",
            ResourcePath = "/fixtures/config.txt",
            Candidate = "fixture-value",
            Snippet = "assignment=fixture-value",
            Context = "Application configuration."
        };

        Assert.Equal(LlmValidationStatus.Rejected, (await validator.ValidateAsync(request)).Status);
        request.ResourcePath = "/app/config.txt";
        Assert.Equal(LlmValidationStatus.Accepted, (await validator.ValidateAsync(request)).Status);
        Assert.Equal(LlmValidationStatus.Accepted, (await validator.ValidateAsync(request)).Status);
        request.Context = "Sample template.";
        Assert.Equal(LlmValidationStatus.Rejected, (await validator.ValidateAsync(request)).Status);
        Assert.Equal(3, handler.Requests);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"isMatch\":true}")]
    [InlineData("")]
    public async Task Validator_RetriesAfterAnIncompleteVerdict(string invalidVerdict)
    {
        var answer = invalidVerdict;
        using var handler = new OllamaHandler(_ => answer);
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var request = new LlmValidationRequest { ClassifierName = "Fixture", Candidate = "fixture-value" };

        Assert.Equal(LlmValidationStatus.Error, (await validator.ValidateAsync(request)).Status);
        answer = AcceptedVerdict;
        Assert.Equal(LlmValidationStatus.Accepted, (await validator.ValidateAsync(request)).Status);
        Assert.Equal(LlmValidationStatus.Accepted, (await validator.ValidateAsync(request)).Status);
        Assert.Equal(2, handler.Requests);
    }

    [Theory]
    [InlineData(LlmThinkingLevel.Off, "false")]
    [InlineData(LlmThinkingLevel.On, "true")]
    [InlineData(LlmThinkingLevel.Low, "\"low\"")]
    [InlineData(LlmThinkingLevel.Medium, "\"medium\"")]
    [InlineData(LlmThinkingLevel.High, "\"high\"")]
    [InlineData(LlmThinkingLevel.Xhigh, "\"xhigh\"")]
    public async Task CreateValidatorAsync_ForwardsThinkingAsOllamaBooleanOrLevel(LlmThinkingLevel level, string expectedJson)
    {
        using var handler = new OllamaHandler();
        using var client = new HttpClient(handler);
        using var services = new ServiceCollection()
            .AddSingleton<IHttpClientFactory>(new TestHttpClientFactory(client))
            .BuildServiceProvider();
        var options = new CliLlmOptions(true, "http://localhost:11434", "qwen3.8", 20, false, level);
        var validator = await CliLlmValidationSupport.CreateValidatorAsync(services, options);

        Assert.NotNull(validator);
        var result = await validator.ValidateAsync(new LlmValidationRequest { ClassifierName = "Secret", Candidate = "secret-value" });

        Assert.Equal(LlmValidationStatus.Accepted, result.Status);
        Assert.Equal(expectedJson, handler.ThinkJson);
    }

    [Theory]
    [InlineData("local", "--path", ".")]
    [InlineData("domain", null, null)]
    [InlineData("network", "--device", "server.example.test")]
    [InlineData("m365", null, null)]
    [InlineData("slack", "--token", "xoxb-test")]
    [InlineData("atlassian", "--url", "https://example.atlassian.net")]
    [InlineData("analyze", "--input", "findings.json")]
    public void AllCommands_DefaultThinkingOffAndAcceptExplicitLevels(string commandName, string? requiredOption, string? requiredValue)
    {
        var root = Program.BuildRootCommand();
        var command = root.Subcommands.Single(item => item.Name == commandName);
        var option = Assert.IsType<Option<LlmThinkingLevel>>(command.Options.Single(item => item.Name == "--llm-think"));
        List<string> arguments = [commandName, "--llm-validate", "--ollama-model", "qwen3.8"];
        if (requiredOption != null)
        {
            arguments.Add(requiredOption);
            arguments.Add(requiredValue!);
        }

        var defaults = root.Parse(arguments.ToArray());
        Assert.Empty(defaults.Errors);
        Assert.Equal(LlmThinkingLevel.Off, defaults.GetValue(option));

        var filterOption = Assert.IsType<Option<string>>(command.Options.Single(item => item.Name == "--llm-filter"));
        Assert.False(filterOption.Hidden);
        var filtered = root.Parse([.. arguments.Where(argument => argument != "--llm-validate"), "--llm-filter", "Keep payroll records."]);
        Assert.Empty(filtered.Errors);
        Assert.Equal("Keep payroll records.", filtered.GetValue(filterOption));

        var legacyName = commandName == "analyze" ? "--sensitive-only" : "--llm-sensitive-only";
        var legacyOption = Assert.IsType<Option<bool>>(command.Options.Single(item => item.Name == legacyName));
        Assert.True(legacyOption.Hidden);
        var legacy = root.Parse([.. arguments, legacyName]);
        Assert.Empty(legacy.Errors);
        Assert.True(legacy.GetValue(legacyOption));

        foreach (var level in Enum.GetValues<LlmThinkingLevel>())
        {
            var parsed = root.Parse([.. arguments, "--llm-think", level.ToString().ToLowerInvariant()]);
            Assert.Empty(parsed.Errors);
            Assert.Equal(level, parsed.GetValue(option));
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("invalid")]
    [InlineData("1")]
    [InlineData("off,on")]
    [InlineData("999")]
    public void ThinkingOption_RejectsMissingOrInvalidLevels(string? level)
    {
        List<string> arguments = ["local", "--path", ".", "--llm-think"];
        if (level != null) arguments.Add(level);

        var parsed = Program.BuildRootCommand().Parse(arguments.ToArray());

        Assert.NotEmpty(parsed.Errors);
    }

    [Fact]
    public void ResumeScopes_ChangeWhenThinkingChanges()
    {
        var off = new CliLlmOptions(true, "http://localhost:11434", "qwen3.8", 20, false);
        var high = off with { ThinkingLevel = LlmThinkingLevel.High };
        var target = new FileSystemScanTarget(FileSystemScanMode.Folder, ".");

        Assert.NotEqual(
            CliResumeIdentity.CreateFilesystemScope(target, ".", "rules", false, off, null, false, null),
            CliResumeIdentity.CreateFilesystemScope(target, ".", "rules", false, high, null, false, null));
        Assert.NotEqual(
            CliResumeIdentity.CreateConnectorScope("Test", new Dictionary<string, string>(), "account", "rules", false, off),
            CliResumeIdentity.CreateConnectorScope("Test", new Dictionary<string, string>(), "account", "rules", false, high));
    }

    [Fact]
    public void OllamaClient_HasNoHttpDeadline()
    {
        using var host = Program.CreateHost();
        var factory = host.Services.GetRequiredService<IHttpClientFactory>();
        using var ollama = factory.CreateClient(CliLlmValidationSupport.HttpClientName);
        using var standard = factory.CreateClient();

        Assert.Equal(Timeout.InfiniteTimeSpan, ollama.Timeout);
        Assert.NotEqual(Timeout.InfiniteTimeSpan, standard.Timeout);
    }

    [Fact]
    public async Task OllamaFilter_ReportsAnExplicitTimeout()
    {
        using var handler = new OllamaHandler(waitForResponse: cancellation => Task.Delay(Timeout.InfiniteTimeSpan, cancellation));
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model", TimeoutSeconds = 1 });
        var request = new LlmValidationRequest { ClassifierName = "Fixture", Candidate = "fixture-value", Filter = "Keep the fixture." };

        var result = await validator.ValidateAsync(request).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(LlmValidationStatus.Error, result.Status);
        Assert.Contains("configured 1-second request timeout", result.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OllamaFilter_StillHonorsCallerCancellation()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var handler = new OllamaHandler(waitForResponse: cancellation =>
        {
            started.TrySetResult();
            return Task.Delay(Timeout.InfiniteTimeSpan, cancellation);
        });
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        using var cancellation = new CancellationTokenSource();
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var request = new LlmValidationRequest { ClassifierName = "Fixture", Candidate = "fixture-value", Filter = "Keep the fixture." };

        var review = validator.ValidateAsync(request, cancellation.Token);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => review.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Theory]
    [InlineData("analyze", "--input", "findings.json")]
    [InlineData("local", "--path", ".")]
    [InlineData("resume", "local-1", null)]
    public void TimeoutOption_DistinguishesOmittedFromExplicitUnlimited(string commandName, string argument, string? value)
    {
        var root = Program.BuildRootCommand();
        var command = root.Subcommands.Single(item => item.Name == commandName);
        var option = Assert.IsType<Option<int?>>(command.Options.Single(item => item.Name == "--llm-timeout-seconds"));
        string[] arguments = value is null ? [commandName, argument] : [commandName, argument, value];

        var defaults = root.Parse(arguments);
        Assert.Empty(defaults.Errors);
        Assert.Null(defaults.GetValue(option));

        foreach (var seconds in new[] { 0, 120 })
        {
            var parsed = root.Parse([.. arguments, "--llm-timeout-seconds", seconds.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
            Assert.Empty(parsed.Errors);
            Assert.Equal(seconds, parsed.GetValue(option));
        }
    }

    [Fact]
    public void SavedScanMatch_IgnoresTheOllamaTimeout()
    {
        var llm = new CliLlmOptions(true, "http://localhost:11434", "fixture-model", 20, false, Filter: "Keep the fixture.");
        var saved = new CliSavedScanSettings("local", ".", false, null, llm, null, false, false);
        var current = saved with { Llm = llm with { TimeoutSeconds = 0 } };

        Assert.Equal(saved.MatchKey(), current.MatchKey());
    }

    private sealed class TestHttpClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task Filter_UsesTheCustomVerdictForContentAndMetadata(bool metadata, bool matches)
    {
        const string criteria = "Keep payroll records with bank details.";
        const string reason = "The evidence describes payroll account details.";
        using var handler = new OllamaHandler(prompt =>
        {
            Assert.Contains(criteria, prompt, StringComparison.Ordinal);
            Assert.Contains("payroll.txt", prompt, StringComparison.Ordinal);
            return JsonSerializer.Serialize(new { matchesFilter = matches, filterReason = reason });
        });
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var options = new CliLlmOptions(true, "http://localhost:11434", "fixture-model", 20, false, Filter: criteria);
        var finding = new ScanFinding
        {
            ResourcePath = "/data/payroll.txt",
            MetadataTarget = metadata ? RuleTarget.FileName : null,
            RedactedValue = "fixture-value",
            LlmValidationCandidate = metadata ? string.Empty : "fixture-value"
        };
        await using var display = new CliProgressDisplay("Custom filter test");

        var result = await CliLlmValidationSupport.ValidateFindingAsync(validator, finding, options, display);

        Assert.Equal(matches, result is not null);
        Assert.Null(finding.LlmIsSensitive);
        Assert.Null(finding.LlmValidationStatus);
        if (matches)
        {
            Assert.True(finding.LlmFilterMatched);
            Assert.Equal($"  Filter: {reason}", Assert.Single(CliFindingFormatter.FormatLlmReasonLines(finding)));
        }
        var required = Assert.Single(handler.Schemas).GetProperty("required").EnumerateArray().Select(value => value.GetString());
        Assert.Equal(new[] { "matchesFilter", "filterReason" }, required);
    }

    [Fact]
    public async Task Filter_MissingVerdictIsReportedAsAnError()
    {
        using var handler = new OllamaHandler(_ => """{"filterReason":"A required decision is missing."}""");
        using var client = new HttpClient(handler);
        var validator = new OllamaLlmClassifierValidator(client, new OllamaLlmValidatorOptions { Model = "fixture-model" });
        var options = new CliLlmOptions(true, "http://localhost:11434", "fixture-model", 20, false, Filter: "Review this fixture.");
        var finding = new ScanFinding { ResourcePath = "fixture.txt", LlmValidationCandidate = "fixture" };
        await using var display = new CliProgressDisplay("Incomplete filter test");

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            CliLlmValidationSupport.ValidateFindingAsync(validator, finding, options, display));

        Assert.Contains("invalid or incomplete filter verdict", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("local", "--path", ".", "--llm-sensitive-only")]
    [InlineData("analyze", "--input", "findings.json", "--sensitive-only")]
    public void Filter_RejectsEmptyCriteriaAndConflictingFilters(string command, string option, string value, string sensitiveOnly)
    {
        var root = Program.BuildRootCommand();
        var blank = root.Parse([command, option, value, "--llm-filter", " "]);
        Assert.Contains(blank.Errors, error => error.Message.Contains("Provide criteria for --llm-filter", StringComparison.Ordinal));

        var conflicting = root.Parse([command, option, value, "--llm-filter", "Keep payroll records.", "--llm-validate", sensitiveOnly]);
        Assert.Contains(conflicting.Errors, error => error.Message == $"Remove {sensitiveOnly} when using --llm-filter.");
    }

    [Fact]
    public void ResumeScopes_ChangeWhenFilterChanges()
    {
        var first = new CliLlmOptions(true, "http://localhost:11434", "fixture-model", 20, false, Filter: "First filter");
        var second = first with { Filter = "Second filter" };
        var target = new FileSystemScanTarget(FileSystemScanMode.Folder, ".");
        var config = new Dictionary<string, string>();

        Assert.NotEqual(
            CliResumeIdentity.CreateFilesystemScope(target, ".", "rules", false, first, null, false, null),
            CliResumeIdentity.CreateFilesystemScope(target, ".", "rules", false, second, null, false, null));
        Assert.NotEqual(
            CliResumeIdentity.CreateConnectorScope("Test", config, "account", "rules", false, first),
            CliResumeIdentity.CreateConnectorScope("Test", config, "account", "rules", false, second));
    }

    private const string AcceptedVerdict = """{"isMatch":true,"isSensitive":true,"evidenceSummary":"Real secret.","sensitivityReason":"Exposes a credential."}""";

    private sealed class OllamaHandler(Func<string, string>? verdict = null, Func<CancellationToken, Task>? waitForResponse = null) : HttpMessageHandler
    {
        public string? ThinkJson { get; private set; }
        public int Requests { get; private set; }
        public List<JsonElement> Schemas { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("/api/generate", request.RequestUri?.AbsolutePath);
            using var document = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
            ThinkJson = document.RootElement.GetProperty("think").GetRawText();
            Schemas.Add(document.RootElement.GetProperty("format").Clone());
            Requests++;
            if (waitForResponse is not null) await waitForResponse(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new
                {
                    response = verdict?.Invoke(document.RootElement.GetProperty("prompt").GetString()!) ?? AcceptedVerdict
                }))
            };
        }
    }
}
