#if SIFT_NATIVE_AOT
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.WebSockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Stratus.Sift.Connectors.Services;
using Stratus.Sift.Connectors.Slack;

namespace Stratus.Sift.Cli;

internal sealed class SlackBrowserSession : ISlackBrowserSession, IAsyncDisposable
{
    private const int MaximumApiAttempts = 8;
    private readonly Process _browser;
    private readonly SlackDevToolsSession _devTools;
    private readonly HttpClient _http;
    private readonly string _rootDirectory;
    private readonly SlackRateLimitGate _rateLimits = new();
    private readonly SlackRateLimitNoticeLimiter _rateLimitNotices = new();
    private readonly Uri _apiBaseUri;
    private string _token;

    private SlackBrowserSession(Process browser, SlackDevToolsSession devTools, HttpClient http, string rootDirectory,
        SlackBrowserCredential credential, string workspaceId, string workspaceName, string workspaceUrl)
    {
        _browser = browser;
        _devTools = devTools;
        _http = http;
        _rootDirectory = rootDirectory;
        _token = credential.Token;
        _apiBaseUri = credential.ApiBaseUri;
        WorkspaceId = workspaceId;
        WorkspaceName = workspaceName;
        WorkspaceUrl = workspaceUrl;
        CheckpointScope = CliResumeIdentity.Hash($"slack-browser\0{credential.Token}");
    }

    internal string WorkspaceId { get; }
    internal string WorkspaceName { get; }
    internal string WorkspaceUrl { get; }
    internal string CheckpointScope { get; }

    internal static async Task<SlackBrowserSession> OpenAsync(string browserChannel, string? workspaceUrl, bool insecure,
        CancellationToken cancellationToken)
    {
        var root = Path.Combine(Path.GetTempPath(), "StratusSift", "slack-live-browser", Guid.NewGuid().ToString("N"));
        var profile = Path.Combine(root, "browser-profile");
        Directory.CreateDirectory(profile);
        Process? browser = null;
        SlackDevToolsSession? devTools = null;
        HttpClient? http = null;
        try
        {
            var executable = FindBrowser(browserChannel);
            var start = new ProcessStartInfo(executable) { UseShellExecute = false };
            start.ArgumentList.Add("--remote-debugging-port=0");
            start.ArgumentList.Add("--user-data-dir=" + profile);
            start.ArgumentList.Add("--no-first-run");
            start.ArgumentList.Add("--no-default-browser-check");
            if (insecure) start.ArgumentList.Add("--ignore-certificate-errors");
            start.ArgumentList.Add("about:blank");
            browser = Process.Start(start) ?? throw new InvalidOperationException("Could not start the selected browser.");

            var portFile = Path.Combine(profile, "DevToolsActivePort");
            var deadline = Stopwatch.StartNew();
            while (!File.Exists(portFile))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (browser.HasExited) throw new InvalidOperationException("The browser closed before Slack sign-in started.");
                if (deadline.Elapsed > TimeSpan.FromSeconds(30))
                    throw new InvalidOperationException("The browser did not open its local debugging connection.");
                await Task.Delay(100, cancellationToken);
            }

            var port = int.Parse((await File.ReadAllLinesAsync(portFile, cancellationToken))[0],
                System.Globalization.CultureInfo.InvariantCulture);
            using var discovery = new HttpClient(new HttpClientHandler { UseProxy = false });
            using var targets = JsonDocument.Parse(await discovery.GetStringAsync($"http://127.0.0.1:{port}/json/list", cancellationToken));
            var page = targets.RootElement.EnumerateArray()
                .FirstOrDefault(target => target.GetProperty("type").GetString() == "page");
            if (page.ValueKind == JsonValueKind.Undefined)
                throw new InvalidOperationException("The browser did not create a page for Slack sign-in.");
            var debuggerUrl = page.GetProperty("webSocketDebuggerUrl").GetString()
                ?? throw new InvalidOperationException("The browser did not expose its debugging connection.");
            devTools = await SlackDevToolsSession.ConnectAsync(new Uri(debuggerUrl), cancellationToken);
            await devTools.SendAsync("Page.enable", cancellationToken: cancellationToken);
            await devTools.SendAsync("Network.enable", new JsonObject { ["maxPostDataSize"] = 65536 }, cancellationToken);
            var credentials = new TaskCompletionSource<SlackBrowserCredential>(TaskCreationOptions.RunContinuationsAsynchronously);
            var credentialLock = new object();
            SlackBrowserCredential? latestCredential = null;
            devTools.CredentialObserved += credential =>
            {
                lock (credentialLock) latestCredential = credential;
                credentials.TrySetResult(credential);
            };

            var loginUrl = string.IsNullOrWhiteSpace(workspaceUrl) ? "https://app.slack.com/client" : workspaceUrl.Trim();
            await devTools.SendAsync("Page.navigate", new JsonObject { ["url"] = loginUrl }, cancellationToken);
            Console.WriteLine();
            Console.WriteLine("An isolated Slack browser session has opened. Sign in, complete SSO/MFA, and wait until the workspace is fully loaded.");
            Console.WriteLine("When Slack is ready, return to this terminal and press Enter (or type 'cancel' and press Enter to stop).");
            var response = await Console.In.ReadLineAsync(cancellationToken);
            if (string.Equals(response?.Trim(), "cancel", StringComparison.OrdinalIgnoreCase))
                throw new SlackBrowserLoginCancelledException();

            if (!credentials.Task.IsCompleted)
                await devTools.SendAsync("Page.reload", cancellationToken: cancellationToken);
            SlackBrowserCredential credential;
            try
            {
                var firstCredential = await credentials.Task.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
                lock (credentialLock) credential = latestCredential ?? firstCredential;
            }
            catch (TimeoutException)
            {
                throw new InvalidOperationException("Slack was open, but no authenticated web-client API session was observed. Confirm the workspace finished loading and try again.");
            }

            var targetInfo = await devTools.SendAsync("Target.getTargetInfo", cancellationToken: cancellationToken);
            var pageUrl = targetInfo.GetProperty("targetInfo").GetProperty("url").GetString();
            var pageUri = Uri.TryCreate(pageUrl, UriKind.Absolute, out var parsed) ? parsed : null;
            var workspaceId = WorkspaceIdFromPage(pageUri) ?? credential.WorkspaceId ?? string.Empty;
            var resolvedUrl = WorkspaceUrlFromPage(workspaceUrl, workspaceId, pageUri);
            var workspaceName = WorkspaceNameFromUrl(resolvedUrl, workspaceId);

            var cookies = await devTools.SendAsync("Storage.getCookies", cancellationToken: cancellationToken);
            var jar = new CookieContainer();
            foreach (var item in cookies.GetProperty("cookies").EnumerateArray())
            {
                var domain = item.GetProperty("domain").GetString();
                if (domain is null || !(domain.Equals("slack.com", StringComparison.OrdinalIgnoreCase)
                    || domain.EndsWith(".slack.com", StringComparison.OrdinalIgnoreCase))) continue;
                jar.Add(new Cookie(item.GetProperty("name").GetString()!, item.GetProperty("value").GetString()!,
                    item.GetProperty("path").GetString() ?? "/", domain));
            }
            http = new HttpClient(new HttpClientHandler
            {
                CookieContainer = jar,
                AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = insecure
                    ? HttpClientHandler.DangerousAcceptAnyServerCertificateValidator : null
            }) { Timeout = Timeout.InfiniteTimeSpan };
            try
            {
                var version = await devTools.SendAsync("Browser.getVersion", cancellationToken: cancellationToken);
                if (version.TryGetProperty("userAgent", out var agent) && agent.GetString() is { } userAgent)
                    http.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", userAgent);
            }
            catch (InvalidOperationException) { }

            await devTools.SendAsync("Page.navigate", new JsonObject { ["url"] = "about:blank" }, cancellationToken);
            Console.WriteLine("Slack sign-in captured. The browser is idle while the scan runs.");
            return new SlackBrowserSession(browser, devTools, http, root, credential, workspaceId, workspaceName, resolvedUrl);
        }
        catch
        {
            http?.Dispose();
            if (devTools is not null) await devTools.DisposeAsync();
            if (browser is not null) CloseBrowser(browser);
            await DeleteDirectoryAsync(root);
            throw;
        }
    }

    public async Task<JsonDocument> CallAsync(string method, IReadOnlyDictionary<string, string?>? parameters,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < MaximumApiAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var rateLimitLease = await _rateLimits.EnterAsync(method, cancellationToken);
            var values = new Dictionary<string, string> { ["token"] = _token };
            if (parameters is not null)
            {
                foreach (var (key, value) in parameters)
                    if (!string.IsNullOrWhiteSpace(value)) values[key] = value;
            }
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_apiBaseUri, method))
            {
                Content = new FormUrlEncodedContent(values)
            };
            using var response = await _http.SendAsync(request, cancellationToken);
            if (response.StatusCode == HttpStatusCode.TooManyRequests && attempt < MaximumApiAttempts - 1)
            {
                var observation = _rateLimits.ReportRateLimit(method, RetryAfter(response), attempt);
                if (_rateLimitNotices.ShouldReport(method))
                    Console.WriteLine($"Slack rate limiting detected for '{method}'. Pausing for {observation.RetryDelay.TotalSeconds:N0}s.");
                continue;
            }
            if (Transient(response.StatusCode) && attempt < MaximumApiAttempts - 1)
            {
                await Task.Delay(SlackRateLimitGate.GetTransientRetryDelay(attempt), cancellationToken);
                continue;
            }
            if (!response.IsSuccessStatusCode)
                throw new HttpRequestException($"Slack browser API call '{method}' failed with HTTP {(int)response.StatusCode}.", null, response.StatusCode);
            await using var body = await response.Content.ReadAsStreamAsync(cancellationToken);
            var document = await JsonDocument.ParseAsync(body, cancellationToken: cancellationToken);
            if (!document.RootElement.TryGetProperty("ok", out var ok) || !ok.GetBoolean())
            {
                var error = SlackBrowserConnector.GetString(document.RootElement, "error") ?? "unknown_error";
                var retryAfter = SlackRateLimitGate.GetRetryAfter(document.RootElement);
                document.Dispose();
                if (error.Equals("ratelimited", StringComparison.OrdinalIgnoreCase) && attempt < MaximumApiAttempts - 1)
                {
                    _rateLimits.ReportRateLimit(method, retryAfter, attempt);
                    continue;
                }
                throw new InvalidOperationException($"Slack browser API call '{method}' failed: {error}.");
            }
            _rateLimits.ReportSuccess(method);
            return document;
        }
        throw new InvalidOperationException($"Slack browser API call '{method}' exhausted its retry loop.");
    }

    public async Task<Stream> DownloadAsync(Uri uri, long? rangeStart, long? rangeEnd, CancellationToken cancellationToken)
    {
        if (!IsSlackUri(uri)) throw new RemoteContentUnavailableException("Slack attachment URL was outside the slack.com domain.", false);
        for (var attempt = 0; attempt < MaximumApiAttempts; attempt++)
        {
            using var rateLimitLease = await _rateLimits.EnterAsync("files.download", cancellationToken);
            using var response = await SendDownloadAsync(uri, rangeStart, rangeEnd, cancellationToken);
            if (response.StatusCode == HttpStatusCode.TooManyRequests && attempt < MaximumApiAttempts - 1)
            {
                _rateLimits.ReportRateLimit("files.download", RetryAfter(response), attempt);
                continue;
            }
            if (Transient(response.StatusCode) && attempt < MaximumApiAttempts - 1)
            {
                await Task.Delay(SlackRateLimitGate.GetTransientRetryDelay(attempt), cancellationToken);
                continue;
            }
            if (!response.IsSuccessStatusCode)
                throw new RemoteContentUnavailableException($"Slack attachment download failed with HTTP {(int)response.StatusCode}.",
                    Transient(response.StatusCode) || response.StatusCode == HttpStatusCode.TooManyRequests, (int)response.StatusCode);
            _rateLimits.ReportSuccess("files.download");
            return new MemoryStream(await response.Content.ReadAsByteArrayAsync(cancellationToken), writable: false);
        }
        throw new RemoteContentUnavailableException("Slack attachment download remained rate limited after retries.", true, 429);
    }

    private async Task<HttpResponseMessage> SendDownloadAsync(Uri uri, long? rangeStart, long? rangeEnd,
        CancellationToken cancellationToken)
    {
        var current = uri;
        for (var redirects = 0; redirects <= 5; redirects++)
        {
            if (current.Scheme != Uri.UriSchemeHttps)
                throw new RemoteContentUnavailableException("Slack attachment redirected outside HTTPS.", false);
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            if (IsSlackUri(current))
                request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", _token);
            if (rangeStart.HasValue && rangeEnd.HasValue)
                request.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(rangeStart, rangeEnd);
            var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Redirect
                or HttpStatusCode.RedirectMethod or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect
                && response.Headers.Location is { } location)
            {
                current = new Uri(current, location);
                response.Dispose();
                continue;
            }
            return response;
        }
        throw new RemoteContentUnavailableException("Slack attachment redirected too many times.", false);
    }

    public async ValueTask DisposeAsync()
    {
        _token = string.Empty;
        _http.Dispose();
        await _devTools.DisposeAsync();
        CloseBrowser(_browser);
        await DeleteDirectoryAsync(_rootDirectory);
    }

    private static bool Transient(HttpStatusCode code) => code is HttpStatusCode.RequestTimeout or HttpStatusCode.InternalServerError
        or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    private static TimeSpan? RetryAfter(HttpResponseMessage response)
        => response.Headers.RetryAfter?.Delta
            ?? (response.Headers.RetryAfter?.Date is { } date ? date - DateTimeOffset.UtcNow : null);

    private static bool IsSlackUri(Uri uri) => uri.Scheme == Uri.UriSchemeHttps
        && (uri.Host.Equals("slack.com", StringComparison.OrdinalIgnoreCase)
            || uri.Host.EndsWith(".slack.com", StringComparison.OrdinalIgnoreCase));

    private static string FindBrowser(string channel)
    {
        var names = channel.Equals("msedge", StringComparison.OrdinalIgnoreCase)
            ? new[] { "msedge.exe", "msedge", "microsoft-edge", "microsoft-edge-stable" }
            : new[] { "chrome.exe", "chrome", "google-chrome", "google-chrome-stable", "chromium" };
        var candidates = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            foreach (var root in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                         Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                         Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) })
            {
                candidates.Add(channel.Equals("msedge", StringComparison.OrdinalIgnoreCase)
                    ? Path.Combine(root, "Microsoft", "Edge", "Application", "msedge.exe")
                    : Path.Combine(root, "Google", "Chrome", "Application", "chrome.exe"));
            }
        }
        else if (OperatingSystem.IsMacOS())
        {
            candidates.Add(channel.Equals("msedge", StringComparison.OrdinalIgnoreCase)
                ? "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"
                : "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
        }
        foreach (var directory in (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator))
            foreach (var name in names) candidates.Add(Path.Combine(directory, name));
        var selected = candidates.FirstOrDefault(File.Exists);
        return selected ?? throw new FileNotFoundException($"Could not find {channel}. Install Edge or Chrome, or choose the installed one with --browser-channel.");
    }

    private static string? WorkspaceIdFromPage(Uri? page)
    {
        if (page is null) return null;
        var parts = page.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var index = Array.FindIndex(parts, part => part.Equals("client", StringComparison.OrdinalIgnoreCase));
        return index >= 0 && index + 1 < parts.Length && parts[index + 1].StartsWith('T') ? parts[index + 1] : null;
    }

    private static string WorkspaceUrlFromPage(string? configured, string workspaceId, Uri? page)
    {
        if (Uri.TryCreate(configured, UriKind.Absolute, out var uri)) return uri.GetLeftPart(UriPartial.Authority);
        if (page is not null && !page.Host.Equals("app.slack.com", StringComparison.OrdinalIgnoreCase))
            return page.GetLeftPart(UriPartial.Authority);
        return string.IsNullOrWhiteSpace(workspaceId) ? "https://app.slack.com" : $"https://app.slack.com/client/{Uri.EscapeDataString(workspaceId)}";
    }

    private static string WorkspaceNameFromUrl(string url, string workspaceId)
    {
        var host = new Uri(url).Host;
        return host.EndsWith(".slack.com", StringComparison.OrdinalIgnoreCase) && !host.Equals("app.slack.com", StringComparison.OrdinalIgnoreCase)
            ? host[..^".slack.com".Length] : string.IsNullOrWhiteSpace(workspaceId) ? "Slack" : workspaceId;
    }

    private static void CloseBrowser(Process browser)
    {
        try
        {
            if (!browser.HasExited)
            {
                browser.Kill(entireProcessTree: true);
                browser.WaitForExit(5000);
            }
        }
        catch (InvalidOperationException) { }
        finally { browser.Dispose(); }
    }

    private static async Task DeleteDirectoryAsync(string root)
    {
        var allowed = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "StratusSift", "slack-live-browser"))
            .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var resolved = Path.GetFullPath(root);
        if (!resolved.StartsWith(allowed, StringComparison.OrdinalIgnoreCase)) return;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (Directory.Exists(resolved)) Directory.Delete(resolved, recursive: true);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < 2)
            { await Task.Delay(200 * (attempt + 1)); }
        }
    }
}

internal sealed class SlackDevToolsSession : IAsyncDisposable
{
    private readonly ClientWebSocket _socket = new();
    private readonly SemaphoreSlim _sendGate = new(1, 1);
    private readonly ConcurrentDictionary<int, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly CancellationTokenSource _closed = new();
    private int _nextId;
    private Task? _reader;

    internal event Action<SlackBrowserCredential>? CredentialObserved;

    internal static async Task<SlackDevToolsSession> ConnectAsync(Uri url, CancellationToken cancellationToken)
    {
        var session = new SlackDevToolsSession();
        try
        {
            await session._socket.ConnectAsync(url, cancellationToken);
            session._reader = session.ReadAsync();
            return session;
        }
        catch
        {
            session._socket.Dispose();
            session._sendGate.Dispose();
            session._closed.Dispose();
            throw;
        }
    }

    internal async Task<JsonElement> SendAsync(string method, JsonObject? parameters = null, CancellationToken cancellationToken = default)
    {
        var id = Interlocked.Increment(ref _nextId);
        var completion = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = completion;
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new SlackDevToolsCommand(id, method, parameters),
            SlackDevToolsJsonContext.Default.SlackDevToolsCommand);
        try
        {
            await _sendGate.WaitAsync(cancellationToken);
            try { await _socket.SendAsync(bytes, WebSocketMessageType.Text, true, cancellationToken); }
            finally { _sendGate.Release(); }
            return await completion.Task.WaitAsync(cancellationToken);
        }
        finally { _pending.TryRemove(id, out _); }
    }

    private async Task ReadAsync()
    {
        try
        {
            var buffer = new byte[16 * 1024];
            while (!_closed.IsCancellationRequested)
            {
                using var data = new MemoryStream();
                ValueWebSocketReceiveResult received;
                do
                {
                    received = await _socket.ReceiveAsync(buffer.AsMemory(), _closed.Token);
                    if (received.MessageType == WebSocketMessageType.Close) throw new IOException("The browser debugging connection closed.");
                    data.Write(buffer, 0, received.Count);
                } while (!received.EndOfMessage);
                using var message = JsonDocument.Parse(data.GetBuffer().AsMemory(0, (int)data.Length));
                var root = message.RootElement;
                if (root.TryGetProperty("id", out var responseId) && _pending.TryRemove(responseId.GetInt32(), out var completion))
                {
                    if (root.TryGetProperty("error", out var error)) completion.TrySetException(new InvalidOperationException(error.ToString()));
                    else completion.TrySetResult(root.GetProperty("result").Clone());
                }
                else if (root.TryGetProperty("method", out var eventName)
                    && eventName.GetString() == "Network.requestWillBeSent")
                {
                    var details = root.GetProperty("params");
                    var request = details.GetProperty("request");
                    var url = request.GetProperty("url").GetString() ?? string.Empty;
                    if (!url.Contains("/api/", StringComparison.OrdinalIgnoreCase)) continue;
                    var postData = request.TryGetProperty("postData", out var body) ? body.GetString() : null;
                    var requestId = details.GetProperty("requestId").GetString();
                    if (SlackBrowserCredential.TryExtract(url, postData, out var credential)) CredentialObserved?.Invoke(credential);
                    else if (requestId is not null && postData is null)
                        _ = FetchPostDataAsync(url, requestId);
                }
            }
        }
        catch (OperationCanceledException) when (_closed.IsCancellationRequested) { }
        catch (Exception ex)
        {
            foreach (var completion in _pending.Values) completion.TrySetException(ex);
        }
    }

    private async Task FetchPostDataAsync(string url, string requestId)
    {
        try
        {
            var result = await SendAsync("Network.getRequestPostData", new JsonObject { ["requestId"] = requestId }, _closed.Token);
            if (SlackBrowserCredential.TryExtract(url, result.GetProperty("postData").GetString(), out var credential))
                CredentialObserved?.Invoke(credential);
        }
        catch (Exception) { }
    }

    public async ValueTask DisposeAsync()
    {
        _closed.Cancel();
        _socket.Dispose();
        if (_reader is not null) await _reader;
        _sendGate.Dispose();
        _closed.Dispose();
    }
}

[System.Text.Json.Serialization.JsonSerializable(typeof(SlackDevToolsCommand))]
internal sealed partial class SlackDevToolsJsonContext : System.Text.Json.Serialization.JsonSerializerContext;

internal sealed record SlackDevToolsCommand(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("method")] string Method,
    [property: JsonPropertyName("params"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] JsonObject? Params);
#endif
