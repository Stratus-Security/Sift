using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Novell.Directory.Ldap;
using Novell.Directory.Ldap.Controls;

namespace Stratus.Sift.Cli;

internal static class PortableLdapDiscovery
{
    internal static async Task<IReadOnlyList<string>> EnumerateComputersAsync(
        string connectionTarget,
        string certificateHostName,
        CliWindowsCredential credential,
        bool skipCertificateValidation,
        Action<int>? onComputersFound,
        CancellationToken cancellationToken)
    {
        using var connection = await ConnectAsync(connectionTarget, certificateHostName, LdapConnection.DefaultSslPort,
            skipCertificateValidation, cancellationToken).ConfigureAwait(false);
        var principal = credential.UserName.Contains('@', StringComparison.Ordinal)
            ? credential.UserName
            : $"{credential.UserName}@{credential.Domain}";
        await connection.BindAsync(principal, credential.Password!, cancellationToken).ConfigureAwait(false);

        var root = await connection.SearchAsync(string.Empty, Novell.Directory.Ldap.LdapConnection.ScopeBase,
            "(objectClass=*)", ["defaultNamingContext"], false, cancellationToken).ConfigureAwait(false);
        var namingContext = string.Empty;
        while (await root.HasMoreAsync(cancellationToken).ConfigureAwait(false))
        {
            namingContext = (await root.NextAsync(cancellationToken).ConfigureAwait(false))
                .GetStringValueOrDefault("defaultNamingContext", string.Empty);
        }
        if (string.IsNullOrWhiteSpace(namingContext))
        {
            throw new InvalidOperationException("The LDAP server did not return a default naming context.");
        }

        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenCookies = new HashSet<string>(StringComparer.Ordinal);
        byte[] cookie = [];
        for (var pageNumber = 1; pageNumber <= ActiveDirectoryComputerSearchPolicy.MaxPageCount; pageNumber++)
        {
            var constraints = connection.SearchConstraints;
            constraints.ReferralFollowing = false;
            constraints.SetControls(new SimplePagedResultsControl(ActiveDirectoryComputerSearchPolicy.PageSize, cookie));
            var results = await connection.SearchAsync(namingContext, Novell.Directory.Ldap.LdapConnection.ScopeSub,
                ActiveDirectoryLdapDiscovery.EnabledComputerFilter, ["dNSHostName", "name"], false,
                constraints, cancellationToken).ConfigureAwait(false);
            while (await results.HasMoreAsync(cancellationToken).ConfigureAwait(false))
            {
                LdapEntry entry;
                try
                {
                    entry = await results.NextAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (LdapReferralException)
                {
                    // AD emits continuation references for other naming contexts.
                    continue;
                }
                var dnsHostName = entry.GetStringValueOrDefault("dNSHostName", string.Empty);
                ActiveDirectoryComputerSearchPolicy.AddHost(
                    hosts, dnsHostName,
                    string.IsNullOrWhiteSpace(dnsHostName) ? entry.GetStringValueOrDefault("name", string.Empty) : null);
            }
            onComputersFound?.Invoke(hosts.Count);
            cookie = results.ResponseControls?.OfType<SimplePagedResultsControl>().FirstOrDefault()?.Cookie ?? [];
            if (!ActiveDirectoryComputerSearchPolicy.HasMorePages(cookie, seenCookies))
            {
                return ActiveDirectoryComputerSearchPolicy.OrderHosts(hosts);
            }
        }
        throw ActiveDirectoryComputerSearchPolicy.PageLimitExceeded();
    }

    internal static async Task<LdapConnection> ConnectAsync(
        string connectionTarget,
        string certificateHostName,
        int port,
        bool skipCertificateValidation,
        CancellationToken cancellationToken)
    {
        string? certificateFailure = null;
        var options = new LdapConnectionOptions()
            .UseSsl()
            .ConfigureRemoteCertificateValidationCallback((_, certificate, chain, policyErrors) =>
            {
                if (skipCertificateValidation) return true;

                var errors = GetControllerCertificateErrors(certificate, certificateHostName, policyErrors);
                if (errors == SslPolicyErrors.None) return true;

                certificateFailure = errors.ToString();
                if ((errors & SslPolicyErrors.RemoteCertificateChainErrors) != 0 && chain?.ChainStatus is { Length: > 0 } statuses)
                {
                    certificateFailure += $": {string.Join(", ", statuses.Select(status => status.Status))}";
                }
                return false;
            });
        var connection = new LdapConnection(options);
        try
        {
            await connection.ConnectAsync(connectionTarget, port, cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch (Exception ex)
        {
            connection.Dispose();
            if (ex is OperationCanceledException) throw;

            var controller = $"domain controller '{certificateHostName}' on TCP/{port}";
            if (certificateFailure is not null)
            {
                throw new LdapsConnectionException(
                    $"LDAPS certificate validation failed for {controller} ({certificateFailure}). " +
                    "Use --domain-controller with the controller FQDN on the certificate, verify the certificate is current, " +
                    "and ensure its issuing CA is trusted by the Linux system running Sift. " +
                    "For a temporary bypass, retry with --insecure to skip server identity verification.", ex);
            }

            var cause = ex.GetBaseException();
            var message = $"Could not establish an LDAPS connection to {controller}. {cause.Message} " +
                          "Check that the endpoint accepts LDAPS on this port and supports the client's TLS settings.";
            if ((ex is AuthenticationException || cause is IOException)
                && IPAddress.TryParse(connectionTarget, out _) && !IPAddress.TryParse(certificateHostName, out _))
            {
                message += $" Sift connected by IP ({connectionTarget}). If your LDAPS proxy requires a TLS server name (SNI), " +
                           "use a system-resolvable FQDN with --domain-controller and omit --dns-server.";
            }
            throw new LdapsConnectionException(message, ex);
        }
    }

    internal static SslPolicyErrors GetControllerCertificateErrors(X509Certificate? certificate, string hostName, SslPolicyErrors errors)
    {
        if (certificate is null)
        {
            return errors | SslPolicyErrors.RemoteCertificateNotAvailable;
        }

        // The socket can connect to an IP from custom DNS while the certificate identifies the controller by name.
        using var parsed = new X509Certificate2(certificate);
        return parsed.MatchesHostname(hostName)
            ? errors & ~SslPolicyErrors.RemoteCertificateNameMismatch
            : errors | SslPolicyErrors.RemoteCertificateNameMismatch;
    }
}

internal sealed class LdapsConnectionException(string message, Exception innerException) : IOException(message, innerException);
