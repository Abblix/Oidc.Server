// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Jwt.Vault.UnitTests;

// A bad authentication section is refused at startup, naming the option, not at the first login, where a
// retry loop would chew on it forever.
public sealed class AuthenticationOptionsValidationTests
{
    private static VaultTransitOptions Resolve(Action<VaultTransitOptions> configure)
    {
        var services = new ServiceCollection();
        services.AddVaultCustodian(configure);
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<VaultTransitOptions>>().Value;
    }

    [Fact]
    public void AbsentSection_IsValid_TokenOnlyHostsKeepStarting()
    {
        var options = Resolve(vault => vault.Token = "s.host");

        Assert.Null(options.Authentication);
    }

    [Fact]
    public void ARelativeAddress_IsRefused()
    {
        var exception = Assert.Throws<OptionsValidationException>(() => Resolve(vault =>
        {
            vault.Token = "s.host";
            vault.Address = new Uri("/vault", UriKind.Relative);
        }));

        Assert.Contains(nameof(VaultTransitOptions.Address), exception.Message);
    }

    [Fact]
    public void EmptySection_IsRefused()
    {
        var exception = Assert.Throws<OptionsValidationException>(
            () => Resolve(vault => vault.Authentication = new VaultAuthenticationOptions()));

        Assert.Contains(nameof(VaultAuthenticationOptions.Kubernetes), exception.Message);
    }

    [Fact]
    public void BothMethods_AreRefused()
    {
        var exception = Assert.Throws<OptionsValidationException>(() => Resolve(vault =>
            vault.Authentication = new VaultAuthenticationOptions
            {
                Kubernetes = new KubernetesAuthenticationOptions { Role = "signer" },
                AppRole = new AppRoleAuthenticationOptions { RoleId = "r", SecretId = "s" },
            }));

        Assert.Contains("exactly one", exception.Message);
    }

    [Fact]
    public void Kubernetes_WithoutARole_IsRefused()
    {
        var exception = Assert.Throws<OptionsValidationException>(() => Resolve(vault =>
            vault.Authentication = new VaultAuthenticationOptions
            {
                Kubernetes = new KubernetesAuthenticationOptions(),
            }));

        Assert.Contains(nameof(KubernetesAuthenticationOptions.Role), exception.Message);
    }

    [Fact]
    public void AppRole_WithoutASecret_IsRefused()
    {
        var exception = Assert.Throws<OptionsValidationException>(() => Resolve(vault =>
            vault.Authentication = new VaultAuthenticationOptions
            {
                AppRole = new AppRoleAuthenticationOptions { RoleId = "r" },
            }));

        Assert.Contains(nameof(AppRoleAuthenticationOptions.SecretId), exception.Message);
    }

    [Fact]
    public void CompleteKubernetes_IsValid()
    {
        var options = Resolve(vault =>
            vault.Authentication = new VaultAuthenticationOptions
            {
                Kubernetes = new KubernetesAuthenticationOptions { Role = "signer" },
            });

        Assert.NotNull(options.Authentication?.Kubernetes);
    }

    // Pins a fact of Microsoft.Extensions.Configuration: were absent sections materialized, every token-only
    // host would start failing validation.
    [Theory]
    [InlineData(null, null, false)]
    [InlineData("Vault:Authentication", "", false)]
    [InlineData("Vault:Authentication:Kubernetes:Role", "signer", true)]
    public void Binder_CreatesTheSection_OnlyWhenItHasContent(string? key, string? value, bool expectCreated)
    {
        var values = new Dictionary<string, string?>();
        if (key is not null)
            values[key] = value;
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();

        var options = new VaultTransitOptions();
        configuration.GetSection("Vault").Bind(options);

        Assert.Equal(expectCreated, options.Authentication is not null);
    }

    // Refresh-on-use needs no hosted service, so the package works under a bare ServiceProvider too.
    [Fact]
    public void BothRegistrations_WireOneTokenSource_AndNoHostedService()
    {
        var services = new ServiceCollection();
        services.AddJsonWebTokens();
        services
            .AddVaultCustodian(vault => vault.Token = "s.host")
            .UseKeysInProcess(new MintedKeys { KeyEncryptionKeyName = "kek" })
            .PersistRingToVaultKeyValue();

        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(TokenSource));

        // Scoped to this package's assembly: the ring placement legitimately registers its own
        // refresh service, which belongs to Abblix.Jwt and is not this package's concern.
        Assert.DoesNotContain(
            services,
            descriptor => descriptor.ServiceType.Name == nameof(Microsoft.Extensions.Hosting.IHostedService) &&
                          descriptor.ImplementationType?.Assembly == typeof(TokenSource).Assembly);
    }
}
