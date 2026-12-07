using Stratus.Sift.Core.Enums;

namespace Stratus.Sift.Core.Validation;

public sealed class OllamaLlmValidatorOptions
{
    public string BaseUrl { get; set; } = "http://localhost:11434";
    public string Model { get; set; } = string.Empty;
    public LlmThinkingLevel ThinkingLevel { get; set; } = LlmThinkingLevel.Off;
    /// <summary>Maximum time per generation request in seconds. Zero leaves cancellation to the caller.</summary>
    public int TimeoutSeconds { get; set; }
    public int MaxCandidateLength { get; set; } = 512;
    public int MaxSnippetLength { get; set; } = 1200;
    public int MaxContextLength { get; set; } = 1800;
    public int MaxConcurrentRequests { get; set; } = 2;
}
