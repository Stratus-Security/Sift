using System.Text.Json.Serialization;

namespace Stratus.Sift.Core.Enums;

/// <summary>
/// Defines which part of the item to check for a match.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<RuleTarget>))]
public enum RuleTarget
{
    /// <summary>
    /// Checks the item text.
    /// </summary>
    Content = 0,

    /// <summary>
    /// Checks the leaf filename (e.g., "id_rsa", "config.json").
    /// </summary>
    FileName = 1,

    /// <summary>
    /// Checks the file extension including the dot (e.g., ".log", ".mp4").
    /// </summary>
    FileExtension = 2,

    /// <summary>
    /// Checks individual directory names (e.g., "node_modules", ".git").
    /// </summary>
    DirectoryName = 3,

    /// <summary>
    /// Checks the full path.
    /// </summary>
    DirectoryPath = 4,

    /// <summary>
    /// Checks the share name in a UNC path (e.g., "IPC$", "C$").
    /// </summary>
    ShareName = 5
}
