// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.SecurityEvents;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Moq;


namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

public partial class MultiTenancyRegistrationTests
{
    private static TenantDefinition TenantSigning(string id) => new()
    {
        Id = id,
        Issuer = new Uri("https://auth.example.com/tenants/" + id),
        SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)],
    };

    private static ServiceProvider SigningEvents(
        Action<SecurityEventsOptions>? configure,
        Action<IServiceCollection>? arrange = null,
        Func<string, TenantDefinition>? tenant = null)
    {
        tenant ??= TenantSigning;
        var services = new ServiceCollection();
        services.AddOptions<OidcOptions>();
        services.AddAuthServiceJwt();
        services.AddSecurityEvents(configure);
        arrange?.Invoke(services);
        services.AddServerStorage().ServeTenants(options =>
        {
            options.Tenants.Add(tenant("acme"));
            options.Tenants.Add(tenant("globex"));
        });
        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
    }

    private static void UseTenantSigner(IServiceCollection services)
        => services.Replace(ServiceDescriptor.Singleton<ISecurityEventTokenSigner, TenantSecurityEventTokenSigner>());

    // One signing key would sign every tenant's events alike.
    [Fact]
    public async Task ASigningKeyForTheWholeServer_IsRefusedAtStartup()
    {
        using var provider = SigningEvents(options =>
            options.SigningKeySource =
                _ => Task.FromResult<JsonWebKey>(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)));

        Assert.Contains(
            nameof(SecurityEventsOptions.SigningKeySource),
            await HostStartup.RefusalAsync(provider),
            StringComparison.Ordinal);
    }

    // A host's own signer signs every tenant's events alike.
    [Fact]
    public async Task AHostsOwnSigner_IsRefusedAtStartup()
    {
        using var provider = SigningEvents(null, services =>
            services.Replace(ServiceDescriptor.Singleton(Mock.Of<ISecurityEventTokenSigner>())));

        Assert.Contains(nameof(TenantSecurityEventTokenSigner), await HostStartup.RefusalAsync(provider), StringComparison.Ordinal);
    }

    // A scoped signer fails to resolve from the root under scope validation, which must not pass it.
    [Fact]
    public async Task AHostsOwnSignerForEachRequest_IsRefusedAtStartup()
    {
        using var provider = SigningEvents(null, services =>
            services.Replace(ServiceDescriptor.Scoped(_ => Mock.Of<ISecurityEventTokenSigner>())));

        Assert.Contains(nameof(TenantSecurityEventTokenSigner), await HostStartup.RefusalAsync(provider), StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheTenantsSigner_SkipsAKeyOfAnAlgorithmNotAllowed()
    {
        using var provider = SigningEvents(null, UseTenantSigner, id => new TenantDefinition
        {
            Id = id,
            Issuer = new Uri("https://auth.example.com/tenants/" + id),
            SigningKeys =
            [
                JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256),
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256),
            ],
        });
        var acme = provider.GetRequiredService<IOptions<OidcOptions>>().Value.Tenants
            .Single(tenant => tenant.Id == "acme");
        EnterTenant(provider, acme);

        var signed = await provider.GetRequiredService<ISecurityEventTokenSigner>()
            .SignAsync(new SecurityEventToken(new JsonWebToken()), TestContext.Current.CancellationToken);

        var header = JsonNode.Parse(Base64Url.DecodeFromChars(signed.Split('.')[0]))!;
        Assert.Equal(acme.SigningKeys.Last().KeyId, header[JwtClaimTypes.KeyId]?.GetValue<string>());
    }

    // A receiver signs nothing, and the tenants' signer signs per tenant.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AReceiver_OrTheTenantsSigner_Starts(bool tenantSigner)
    {
        using var provider = SigningEvents(null, tenantSigner ? UseTenantSigner : null);

        Assert.Null(await Record.ExceptionAsync(() => HostStartup.StartingAsync(provider)));
    }

    // With no signer there is nothing to sign every tenant's events alike.
    [Fact]
    public async Task ASigningKeyWithoutASigner_Starts()
    {
        using var provider = SigningEvents(
            options => options.SigningKeySource =
                _ => Task.FromResult<JsonWebKey>(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)),
            services => services.RemoveAll<ISecurityEventTokenSigner>());

        Assert.Null(await Record.ExceptionAsync(() => HostStartup.StartingAsync(provider)));
    }

    [Fact]
    public async Task TheTenantsSigner_SignsWithTheKeyOfTheTenantServingTheRequest()
    {
        using var provider = SigningEvents(null, UseTenantSigner);
        var signer = provider.GetRequiredService<ISecurityEventTokenSigner>();
        var tenants = provider.GetRequiredService<IOptions<OidcOptions>>().Value.Tenants;

        async Task<string?> KeyIdAtAsync(TenantDefinition tenant)
        {
            EnterTenant(provider, tenant);
            var signed = await signer.SignAsync(
                new SecurityEventToken(new JsonWebToken()),
                TestContext.Current.CancellationToken);
            var header = JsonNode.Parse(Base64Url.DecodeFromChars(signed.Split('.')[0]))!;
            return header[JwtClaimTypes.KeyId]?.GetValue<string>();
        }

        var acme = tenants.Single(tenant => tenant.Id == "acme");
        var globex = tenants.Single(tenant => tenant.Id == "globex");
        Assert.Equal(acme.SigningKeys.Single().KeyId, await KeyIdAtAsync(acme));
        Assert.Equal(globex.SigningKeys.Single().KeyId, await KeyIdAtAsync(globex));
    }

    // FAPI 1.0 Part 2 section 8.6: "For JWS, both clients and authorization servers shall use PS256 or ES256
    // algorithms"; FAPI 2.0 section 5.4.1 limits them too.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.PS256)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.PS256)]
    [InlineData(ClientSecurityProfile.None, SigningAlgorithms.RS256)]
    public async Task TheTenantsSigner_SignsWithAnAlgorithmTheTenantsProfilePermits(
        ClientSecurityProfile profile,
        string expected)
    {
        using var provider = SigningUnder(
            profile,
            [SigningAlgorithms.RS256, SigningAlgorithms.PS256],
            SigningAlgorithms.RS256,
            SigningAlgorithms.PS256);
        var acme = Entered(provider);

        var signed = await provider.GetRequiredService<ISecurityEventTokenSigner>()
            .SignAsync(new SecurityEventToken(new JsonWebToken()), TestContext.Current.CancellationToken);

        var header = JsonNode.Parse(Base64Url.DecodeFromChars(signed.Split('.')[0]))!;
        Assert.Equal(expected, header[JwtClaimTypes.Algorithm]?.GetValue<string>());
        Assert.Equal(
            acme.SigningKeys.Single(key => key.Algorithm == expected).KeyId,
            header[JwtClaimTypes.KeyId]?.GetValue<string>());
    }

    // An unset allowlist stands for RS256, which no FAPI profile permits.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.PS256)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.ES256)]
    [InlineData(ClientSecurityProfile.None, SigningAlgorithms.RS256)]
    public async Task WithNoAllowlistSet_TheTenantsSigner_SignsWithWhatTheTenantsProfilePermits(
        ClientSecurityProfile profile,
        string expected)
    {
        using var provider = SigningUnder(
            profile,
            null,
            SigningAlgorithms.RS256,
            expected == SigningAlgorithms.RS256 ? SigningAlgorithms.PS256 : expected);

        var signed = await provider.GetRequiredService<ISecurityEventTokenSigner>()
            .SignAsync(new SecurityEventToken(new JsonWebToken()), TestContext.Current.CancellationToken);

        var header = JsonNode.Parse(Base64Url.DecodeFromChars(signed.Split('.')[0]))!;
        Assert.Equal(expected, header[JwtClaimTypes.Algorithm]?.GetValue<string>());
    }

    // A key taken from a certificate declares no algorithm.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.PS256)]
    [InlineData(ClientSecurityProfile.None, SigningAlgorithms.RS256)]
    public async Task AKeyDeclaringNoAlgorithm_SignsWithOneItsMaterialPerforms(
        ClientSecurityProfile profile,
        string expected)
    {
        using var provider = SigningUnder(profile, null, (string?)null);

        var signed = await provider.GetRequiredService<ISecurityEventTokenSigner>()
            .SignAsync(new SecurityEventToken(new JsonWebToken()), TestContext.Current.CancellationToken);

        var header = JsonNode.Parse(Base64Url.DecodeFromChars(signed.Split('.')[0]))!;
        Assert.Equal(expected, header[JwtClaimTypes.Algorithm]?.GetValue<string>());
    }

    // Nothing signed with RS256 may leave a FAPI tenant, even where that leaves it unable to sign.
    [Theory]
    [InlineData(new[] { SigningAlgorithms.RS256 }, SigningAlgorithms.PS256)]
    [InlineData(new[] { SigningAlgorithms.RS256, SigningAlgorithms.PS256 }, SigningAlgorithms.RS256)]
    [InlineData(new[] { SigningAlgorithms.RS256, SigningAlgorithms.ES256 }, SigningAlgorithms.PS256)]
    [InlineData(null, SigningAlgorithms.RS256)]
    public async Task AtAFapiTenant_TheTenantsSigner_RefusesWithoutAPermittedAlgorithm(
        string[]? allowed,
        string keyAlgorithm)
    {
        using var provider = SigningUnder(
            ClientSecurityProfile.Fapi2,
            allowed,
            SigningAlgorithms.RS256,
            keyAlgorithm);

        await Assert.ThrowsAsync<InvalidOperationException>(() => provider
            .GetRequiredService<ISecurityEventTokenSigner>()
            .SignAsync(new SecurityEventToken(new JsonWebToken()), TestContext.Current.CancellationToken));
    }

    // A null allowlist sets none; the keys are given to acme in the order listed.
    private static ServiceProvider SigningUnder(
        ClientSecurityProfile profile,
        string[]? allowed,
        params string?[] keyAlgorithms)
    {
        var provider = SigningEvents(
            options =>
            {
                if (allowed is not null)
                    options.AllowedSigningAlgorithms = allowed;
            },
            UseTenantSigner,
            id => new TenantDefinition
            {
                Id = id,
                Issuer = new Uri("https://auth.example.com/tenants/" + id),
                DefaultSecurityProfile = profile,
                SigningKeys =
                [
                    .. keyAlgorithms.Select<string?, JsonWebKey>(algorithm => algorithm == SigningAlgorithms.ES256
                        ? JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, algorithm)
                        : JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, algorithm)),
                ],
            });
        var acme = provider.GetRequiredService<IOptions<OidcOptions>>().Value.Tenants
            .Single(tenant => tenant.Id == "acme");
        EnterTenant(provider, acme);
        return provider;
    }
}
