// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Jwt.ExternalKeys;
using Abblix.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Jwt.Azure.UnitTests;

public class AddAzureCustodianTests
{
    private static void AddCustodian(IServiceCollection services)
    {
        // The placement call composes onto the in-process crypto backends, so they are registered first.
        services.AddLogging();
        services.AddJsonWebTokens();

        services.AddAzureCustodian(options => options.KeyVaultUri = new Uri("https://contoso.vault.azure.net/"));
    }

    [Fact]
    public void RegistersTheVaultClientAsTheCustodian()
    {
        var services = new ServiceCollection();
        AddCustodian(services);

        // No clock of the test's own: the registration supplies the one the custodian needs
        services.AddOptions();

        Assert.Contains(services, d => d.ServiceType == typeof(IKeyCustodian));

        using var provider = services.BuildServiceProvider();
        Assert.IsType<KeyVaultClient>(provider.GetRequiredService<IKeyCustodian>());
    }

    [Fact]
    public void AddAzureCustodian_FailsValidation_WhenKeyVaultUriIsMissing()
    {
        var services = new ServiceCollection();
        services.AddJsonWebTokens();
        services.AddAzureCustodian(_ => { });
        services.AddOptions();
        services.AddSingleton(TimeProvider.System);

        using var provider = services.BuildServiceProvider();

        // The options binder builds by reflection, past required, so an unset URI arrives null. No host is
        // started here, so the check fires on first .Value access rather than through ValidateOnStart.
        var error = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<AzureKeyVaultOptions>>().Value);

        Assert.Contains("KeyVaultUri", error.Message);
    }

    [Fact]
    public void PersistRingToAzureBlob_FailsValidation_WhenServiceUriIsMissing()
    {
        var services = new ServiceCollection();
        services.AddJsonWebTokens();
        services.AddAzureCustodian(options => options.KeyVaultUri = new Uri("https://contoso.vault.azure.net/"));

        services
            .AddKeyRing(new MintedKeys { KeyEncryptionKeyName = "oidc-kek" })

            // The endpoint the host forgot: Container is set, ServiceUri is left to arrive null.
            .PersistRingToAzureBlob(blob => blob.Container = "oidc-keyring");
        services.AddOptions();
        services.AddSingleton(TimeProvider.System);

        using var provider = services.BuildServiceProvider();

        var error = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<AzureBlobKeyRingOptions>>().Value);

        Assert.Contains("ServiceUri", error.Message);
    }

    // Asserted on the handler chain: the store's credential does not travel over this client, so driving a
    // real load would reach for a token over the network.
    [Fact]
    public void HostConfiguration_ByPublishedName_ReachesTheRingClient()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddAzureCustodian(options => options.KeyVaultUri = new Uri("https://contoso.vault.azure.net/"));
        services
            .AddKeyRing(new MintedKeys { KeyEncryptionKeyName = "oidc-kek" })
            .PersistRingToAzureBlob(blob => blob.ServiceUri = new Uri("https://contoso.blob.core.windows.net"));
        services.AddOptions();
        services.AddSingleton(TimeProvider.System);

        // What a host writes to add a resilience pipeline, with a handler standing in for one.
        services.AddHttpClient(AzureKeyRingTransport.HttpClientName)
            .AddHttpMessageHandler(() => new HostHandler());

        using var provider = services.BuildServiceProvider();
        using var handler = provider.GetRequiredService<IHttpMessageHandlerFactory>()
            .CreateHandler(AzureKeyRingTransport.HttpClientName);

        Assert.Contains(Chain(handler), link => link is HostHandler);
    }

    [Theory]
    [InlineData(AzureKeyVaultTransport.HttpClientName)]
    [InlineData(AzureKeyRingTransport.HttpClientName)]
    public async Task OneHostCall_MakesEveryClientOfThisPackageResilient(string clientName)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();

        services.ConfigureHttpClientDefaults(builder => builder.AddResilienceOfATypicalHost());

        services.AddAzureCustodian(options => options.KeyVaultUri = new Uri("https://contoso.vault.azure.net/"));
        services
            .AddKeyRing(new MintedKeys { KeyEncryptionKeyName = "oidc-kek" })
            .PersistRingToAzureBlob(blob => blob.ServiceUri = new Uri("https://contoso.blob.core.windows.net"));
        services.AddOptions();
        services.AddSingleton(TimeProvider.System);

        var origin = new FlakyOriginHandler(failuresBeforeSuccess: 2);
        services.AddHttpClient(clientName).ConfigurePrimaryHttpMessageHandler(() => origin);

        await using var provider = services.BuildServiceProvider();
        using var handler = provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler(clientName);
        using var httpClient = new HttpClient(handler, disposeHandler: false);

        var response = await httpClient.GetAsync(
            new Uri("https://origin.test/"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(3, origin.Requests);
    }

    private static IEnumerable<HttpMessageHandler> Chain(HttpMessageHandler handler)
    {
        for (var current = handler; current is not null;)
        {
            yield return current;
            current = current is DelegatingHandler delegating ? delegating.InnerHandler : null;
        }
    }

    private sealed class HostHandler : DelegatingHandler;
}
