using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Stratus.Sift.Cli;

namespace Stratus.Sift.Cli.Tests;

public sealed class CliHttpsCertificateTests
{
    [Fact]
    public async Task Atlassian_RequiresTrustedCertificateUnlessInsecureIsSpecified()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using var selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        // Schannel needs a private key it can acquire from the user's key store.
        using var certificate = X509CertificateLoader.LoadPkcs12(selfSigned.Export(X509ContentType.Pkcs12), null);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var server = ServeAsync(listener, certificate, timeout.Token);
        var outputPath = Path.Combine(Path.GetTempPath(), $"sift-tls-{Guid.NewGuid():N}.log");

        string[] args = ["atlassian", "--url", $"https://127.0.0.1:{port}",
            "--email", "test@stratus.security", "--token", "fixture-token", "--enum-only", "--no-banner"];
        try
        {
            Assert.Equal(CliExitCodes.Failed, await Program.RunAsync([.. args, "--output", outputPath], timeout.Token));
            var output = await File.ReadAllTextAsync(outputPath, timeout.Token);
            Assert.Contains("HTTPS TLS handshake failed", output);
            Assert.Contains("issuing CA", output);
            Assert.Equal(CliExitCodes.Success, await Program.RunAsync([.. args, "--insecure"], timeout.Token));
            Assert.Equal(CliExitCodes.Failed, await Program.RunAsync(args, timeout.Token));
        }
        finally
        {
            File.Delete(outputPath);
            await timeout.CancelAsync();
            await server;
        }
    }

    private static async Task ServeAsync(TcpListener listener, X509Certificate2 certificate, CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                using var client = await listener.AcceptTcpClientAsync(cancellationToken);
                using var tls = new SslStream(client.GetStream());
                try
                {
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = certificate
                    }, cancellationToken);
                    using var reader = new StreamReader(tls, Encoding.ASCII, leaveOpen: true);
                    var requestLine = await reader.ReadLineAsync(cancellationToken);
                    if (requestLine == null) continue;
                    while (await reader.ReadLineAsync(cancellationToken) is { Length: > 0 }) { }

                    var body = requestLine.Split(' ')[1].Split('?')[0] switch
                    {
                        "/rest/api/3/field" => "[]",
                        "/rest/api/3/project/search" => """{"values":[]}""",
                        "/wiki/api/v2/spaces" => """{"results":[]}""",
                        _ => "{}"
                    };
                    var reply = $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}";
                    await tls.WriteAsync(Encoding.ASCII.GetBytes(reply), cancellationToken);
                }
                catch (Exception ex) when (ex is AuthenticationException or IOException)
                {
                    // A validating client rejects the self-signed certificate and closes its connection.
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
    }
}
