using Azure.Core.Pipeline;
using System.CommandLine;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Stratus.Sift.Connectors.Interfaces;
using Stratus.Sift.Connectors.Services;
using Stratus.Sift.Connectors.SharePoint;
using Stratus.Sift.FileSystem;
using Stratus.Sift.Scanner.Interfaces;
using Stratus.Sift.Scanner.Services;

namespace Stratus.Sift.Cli;

public class Program
{
    public static Task<int> Main(string[] args)
    {
        return RunAsync(args);
    }

    public static async Task<int> RunAsync(string[] args, CancellationToken cancellationToken = default)
    {
        if (args.Length > 0 && args[0].Equals("--sift-internal-ldap", StringComparison.Ordinal))
        {
            return await ActiveDirectoryLdapDiscovery.RunLdapChildCommandAsync(args, cancellationToken);
        }
        var rootCommand = BuildRootCommand();
        var result = rootCommand.Parse(args);
        try
        {
            return await result.InvokeAsync(new InvocationConfiguration(), cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return CliExitCodes.Cancelled;
        }
    }

    internal static RootCommand BuildRootCommand()
    {
        return CliCommandFactory.BuildRootCommand();
    }

    internal static IHost CreateHost() => CreateHost(insecure: false);

    internal static IHost CreateHost(bool insecure)
    {
        var builder = Host.CreateApplicationBuilder();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);

        builder.Services.AddSingleton<CliCheckpointStore>();
        builder.Services.AddSingleton<CliResumeStore>();
        builder.Services.AddSingleton<StandardFileSystemEnumerator>();
        builder.Services.AddSingleton<FileScanner>();
        builder.Services.AddSingleton<IScanner>(sp => sp.GetRequiredService<FileScanner>());
        builder.Services.AddTransient<ContentExtractor>();
        builder.Services.AddSingleton<RemoteDriveScanner>();
        builder.Services.AddSingleton<ThrottleNotificationHub>();
        builder.Services.AddSingleton<CliDnsResolver>();
        builder.Services.AddSingleton<DomainControllerLocator>();
        builder.Services.AddSingleton(provider => new ActiveDirectoryLdapDiscovery(
            provider.GetRequiredService<CliDnsResolver>(),
            provider.GetRequiredService<DomainControllerLocator>(),
            skipLdapsCertificateValidation: insecure));
        builder.Services.AddSingleton<SmbDiscoveryService>();
        builder.Services.AddSingleton<SmbKerberosService>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.LuhnValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.HerokuValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.BasicAuthValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.JwtValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.SqlConnectionStringValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.MongoConnectionStringValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.PostgresConnectionStringValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.AzureSasValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.TwilioValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.SlackTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.StripeSecretKeyValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.OpenAiApiKeyValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.GitHubPatValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.GitLabPatValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.NpmAccessTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.SendGridApiKeyValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.TelegramBotTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.MailchimpApiKeyValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.AzureDevOpsPatValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.AwsSessionTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.GitLabOperationalTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.PyPiApiTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.DockerAccessTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.DockerConfigAuthValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.VaultTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.TerraformTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.CredentialedServiceUriValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.BearerTokenValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.IbanValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.AustralianTfnValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.AustralianMedicareValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.ContextualIdentifierValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.EnvironmentSecretAssignmentValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.PowerShellCredentialUsageValidator>();
        builder.Services.AddSingleton<IValidator, Stratus.Sift.Scanner.Validators.CommandCredentialUsageValidator>();
        builder.Services.AddSingleton<ValidatorFactory>();

        builder.Services.AddHttpClient();
        builder.Services.AddHttpClient(CliLlmValidationSupport.HttpClientName, client => client.Timeout = Timeout.InfiniteTimeSpan);

        if (insecure)
        {
            ConfigureInsecureHttps(builder.Services);
        }
        else
        {
            builder.Services.AddTransient<IConnector, SharePointConnector>();
        }
        builder.Services.AddTransient<IConnector, Stratus.Sift.Connectors.Slack.SlackConnector>();
        builder.Services.AddTransient<IConnector, Stratus.Sift.Connectors.Atlassian.AtlassianConnector>();

        return builder.Build();
    }

    private static void ConfigureInsecureHttps(IServiceCollection services)
    {
        const string microsoft365 = "Microsoft365";
        const string microsoft365NoRedirects = "Microsoft365NoRedirects";
        const string entra = "Entra";

        services.ConfigureHttpClientDefaults(client =>
            client.ConfigurePrimaryHttpMessageHandler(() => CreateInsecureHttpsHandler()));
        services.AddHttpClient(microsoft365);
        services.AddHttpClient(microsoft365NoRedirects)
            .ConfigurePrimaryHttpMessageHandler(() => CreateInsecureHttpsHandler(allowAutoRedirect: false));
        services.AddHttpClient(entra, client => client.Timeout = Timeout.InfiniteTimeSpan)
            .ConfigurePrimaryHttpMessageHandler(() => CreateInsecureHttpsHandler(allowAutoRedirect: false, useCookies: false));
        services.AddSingleton(provider =>
            new HttpClientTransport(provider.GetRequiredService<IHttpClientFactory>().CreateClient(entra)));
        services.AddTransient<IConnector>(provider =>
        {
            var handlers = provider.GetRequiredService<IHttpMessageHandlerFactory>();
            return new SharePointConnector(
                provider.GetRequiredService<ILogger<SharePointConnector>>(),
                provider.GetRequiredService<ThrottleNotificationHub>(),
                allowAutoRedirect => handlers.CreateHandler(allowAutoRedirect ? microsoft365 : microsoft365NoRedirects),
                provider.GetRequiredService<HttpClientTransport>());
        });
    }

    private static HttpClientHandler CreateInsecureHttpsHandler(bool allowAutoRedirect = true, bool useCookies = true)
    {
        return new HttpClientHandler
        {
            AllowAutoRedirect = allowAutoRedirect,
            UseCookies = useCookies,
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
    }
}

internal static class CliExitCodes
{
    internal const int Success = 0;
    internal const int Failed = 2;
    internal const int Partial = 3;
    internal const int Cancelled = 130;
}
