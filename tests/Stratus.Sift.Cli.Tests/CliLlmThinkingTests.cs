using System.CommandLine;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Stratus.Sift.Cli;
using Stratus.Sift.Core.Enums;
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

    private sealed class TestHttpClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    private const string AcceptedVerdict = """{"isMatch":true,"isSensitive":true,"evidenceSummary":"Real secret.","sensitivityReason":"Exposes a credential."}""";

    private sealed class OllamaHandler(Func<string, string>? verdict = null) : HttpMessageHandler
    {
        public string? ThinkJson { get; private set; }
        public int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("/api/generate", request.RequestUri?.AbsolutePath);
            using var document = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
            ThinkJson = document.RootElement.GetProperty("think").GetRawText();
            Requests++;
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
