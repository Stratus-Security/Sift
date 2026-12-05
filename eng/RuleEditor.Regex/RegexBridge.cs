using System.Runtime.InteropServices.JavaScript;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Stratus.Sift.RuleEditor;

[SupportedOSPlatform("browser")]
public static partial class RegexBridge
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);

    public static void Main() { }

    [JSExport]
    public static string Check(string json)
    {
        var request = JsonSerializer.Deserialize(json, RegexJsonContext.Default.RegexRequest)
            ?? throw new JsonException("Expected a regex request.");
        var results = request.Checks.Select(check => CheckRegex(check, request.Values)).ToArray();
        return JsonSerializer.Serialize(results, RegexJsonContext.Default.RegexResultArray);
    }

    private static RegexResult CheckRegex(RegexCheck check, string[]? values)
    {
        var options = RegexOptions.CultureInvariant | (check.CaseSensitive ? RegexOptions.None : RegexOptions.IgnoreCase);
        try
        {
            if (values is null)
            {
                _ = new Regex(check.Pattern, options, MatchTimeout);
                return new();
            }
            Regex regex;
            try
            {
                regex = new Regex(check.Pattern, options | RegexOptions.NonBacktracking, MatchTimeout);
            }
            catch (NotSupportedException)
            {
                regex = new Regex(check.Pattern, options, MatchTimeout);
            }
            return new(Matched: values.Any(regex.IsMatch));
        }
        catch (RegexParseException error)
        {
            return new(Error: error.Message, Offset: error.Offset);
        }
        catch (RegexMatchTimeoutException)
        {
            return new(TimedOut: true);
        }
    }
}

internal sealed record RegexCheck(string Pattern, bool CaseSensitive);
internal sealed record RegexRequest(RegexCheck[] Checks, string[]? Values);
internal sealed record RegexResult(bool Matched = false, string? Error = null, int? Offset = null, bool TimedOut = false);

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(RegexRequest))]
[JsonSerializable(typeof(RegexResult[]))]
internal partial class RegexJsonContext : JsonSerializerContext;
