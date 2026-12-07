using Stratus.Sift.Core.Enums;

namespace Stratus.Sift.Core.Models;

/// <summary>A local scan result. Matched values remain visible for authorised testing.</summary>
public sealed class ScanFinding
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string RuleName { get; set; } = string.Empty;
    public string PolicyName { get; set; } = string.Empty;
    public string ClassifierName { get; set; } = string.Empty;
    public string? ClassifierDescription { get; set; }
    public string ResourcePath { get; set; } = string.Empty;
    public RuleTarget? MetadataTarget { get; set; }
    public string? MetadataValue { get; set; }
    public Severity Severity { get; set; }
    public double Confidence { get; set; } = 1;
    public ConfidenceLevel ConfidenceLevel { get; set; } = ConfidenceLevel.Medium;
    public string RedactedValue { get; set; } = string.Empty;
    public string ValueHash { get; set; } = string.Empty;
    public DateTime DetectedAt { get; set; } = DateTime.UtcNow;
    public int InstanceCount { get; set; } = 1;
    public bool IsReportOnly { get; set; }
    public string Exposure { get; set; } = "Unknown";
    public string Owner { get; set; } = "Unknown";
    public DateTimeOffset? LastEditedAtUtc { get; set; }
    public string Snippet { get; set; } = string.Empty;
    /// <summary>Offset of the matched value in the normalized display snippet, when known.</summary>
    public int? SnippetMatchStart { get; set; }
    public List<AclEntry> AclEntries { get; set; } = [];
    public string EvidenceJson { get; set; } = string.Empty;
    public string LlmValidationCandidate { get; set; } = string.Empty;
    public string LlmValidationContext { get; set; } = string.Empty;
    public string LlmPromptVersion { get; set; } = string.Empty;
    public string LlmDeterministicValidator { get; set; } = string.Empty;
    public LlmValidationStatus? LlmValidationStatus { get; set; }
    public string LlmValidationModel { get; set; } = string.Empty;
    public string LlmValidationReason { get; set; } = string.Empty;
    public string LlmValidationEvidenceSummary { get; set; } = string.Empty;
    public bool? LlmIsSensitive { get; set; }
    public string LlmSensitivityReason { get; set; } = string.Empty;
    public bool? LlmFilterMatched { get; set; }
    public string? LlmFilterReason { get; set; }
    public DateTime? LlmValidatedAt { get; set; }
}
