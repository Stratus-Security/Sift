using System.Text.RegularExpressions;
using Stratus.Sift.Core.Enums;

namespace Stratus.Sift.Core.Validation;

public sealed partial class LlmValidationResult
{
    [GeneratedRegex(@"\u001B\[[0-9;]*[A-Za-z]", RegexOptions.CultureInvariant)]
    private static partial Regex AnsiSequence();

    [GeneratedRegex(@"[\s\p{Cc}]+", RegexOptions.CultureInvariant)]
    private static partial Regex ExplanationWhitespace();

    public static string? GetUsableExplanation(string? value, params string?[] evidence)
    {
        var reason = NormalizeExplanation(value);
        const string legacyLabel = "Sensitive reason:";
        const string label = "Reason:";
        if (reason.StartsWith(legacyLabel, StringComparison.OrdinalIgnoreCase)) reason = reason[legacyLabel.Length..].TrimStart();
        else if (reason.StartsWith(label, StringComparison.OrdinalIgnoreCase)) reason = reason[label.Length..].TrimStart();

        var excerpt = reason.Trim(' ', '.', '…', '\'', '"', '`', '*');
        if (!excerpt.Any(char.IsLetter) || excerpt.Equals("n/a", StringComparison.OrdinalIgnoreCase)
            || excerpt.Equals("none", StringComparison.OrdinalIgnoreCase) || excerpt.Equals("unknown", StringComparison.OrdinalIgnoreCase)
            || excerpt.Equals("not applicable", StringComparison.OrdinalIgnoreCase))
            return null;

        return evidence.Any(source => NormalizeExplanation(source).Contains(excerpt, StringComparison.OrdinalIgnoreCase))
            ? null : reason;
    }

    private static string NormalizeExplanation(string? value)
        => ExplanationWhitespace().Replace(AnsiSequence().Replace(value ?? string.Empty, string.Empty), " ").Trim();

    public static LlmValidationResult Skipped(string reason, string promptVersion) => new()
    {
        Status = LlmValidationStatus.Skipped,
        Reason = reason,
        PromptVersion = promptVersion
    };

    public static LlmValidationResult Error(string reason, string promptVersion, string? model = null) => new()
    {
        Status = LlmValidationStatus.Error,
        Reason = reason,
        PromptVersion = promptVersion,
        Model = model ?? string.Empty
    };

    public LlmValidationStatus Status { get; set; } = LlmValidationStatus.Skipped;
    public string Model { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string EvidenceSummary { get; set; } = string.Empty;
    public bool? IsSensitive { get; set; }
    public string SensitivityReason { get; set; } = string.Empty;
    public string PromptVersion { get; set; } = string.Empty;
    public string RawResponse { get; set; } = string.Empty;
    public DateTime ValidatedAtUtc { get; set; } = DateTime.UtcNow;
    public bool IsMatch => Status == LlmValidationStatus.Accepted;
}
