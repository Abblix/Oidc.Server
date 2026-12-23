// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

/// <summary>
/// RFC 8705 section 2.1: <c>tls_client_auth</c> relies on a validated certificate chain, built against the
/// authorities the host lists.
/// </summary>
public class TlsClientAuthChainTests
{
    private const string ClientId = "pki-client";
    private const string SubjectDn = "CN=pki-client, O=Example Corp, C=US";

    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create();
    private static readonly TestCertificateAuthority OtherAuthority = TestCertificateAuthority.Create("CN=Other Root CA");
    private static readonly TestCertificateAuthority Layered = TestCertificateAuthority.CreateWithIntermediate();

    private readonly CapturingLogger _logger = new();

    private TlsMetadataClientAuthenticator Trusting(params string[] authorities)
    {
        var clients = new Mock<IClientInfoProvider>();
        clients.Setup(provider => provider.TryFindClientAsync(ClientId)).ReturnsAsync(new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions { SubjectDn = SubjectDn },
        });

        return new TlsMetadataClientAuthenticator(
            _logger,
            clients.Object,
            Options.Create(new OidcOptions { TlsClientAuthCertificateAuthorities = authorities }),
            TimeProvider.System);
    }

    private static Task<ClientInfo?> AuthenticateAsync(
        TlsMetadataClientAuthenticator authenticator, X509Certificate2 certificate)
        => authenticator.TryAuthenticateClientAsync(
            new ClientRequest { ClientId = ClientId, ClientCertificate = certificate });

    private async Task AssertRefusedAsync(TlsMetadataClientAuthenticator authenticator, X509Certificate2 certificate)
    {
        Assert.Null(await AuthenticateAsync(authenticator, certificate));

        var (level, eventId, message) = Assert.Single(_logger.Entries);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Equal(LogEvents.ClientAuth.TlsMetadataClientAuthenticator.ChainNotValidated, eventId);
        Assert.Contains(ClientId, message);
        Assert.Contains(nameof(OidcOptions.TlsClientAuthCertificateAuthorities), message);
    }

    [Fact]
    public async Task CertificateOfAListedAuthority_Authenticates()
    {
        using var certificate = Authority.Issue(SubjectDn);

        var client = await AuthenticateAsync(Trusting(Authority.RootEncoded), certificate);

        Assert.Equal(ClientId, client?.ClientId);
    }

    [Fact]
    public async Task SelfSignedCertificate_IsRefused()
    {
        using var certificate = TestCertificateAuthority.SelfSigned(SubjectDn);

        await AssertRefusedAsync(Trusting(Authority.RootEncoded), certificate);
    }

    [Fact]
    public async Task CertificateOfAnAuthorityNotListed_IsRefused()
    {
        using var certificate = OtherAuthority.Issue(SubjectDn);

        await AssertRefusedAsync(Trusting(Authority.RootEncoded), certificate);
    }

    [Fact]
    public async Task HostListingNoAuthority_RefusesEveryCertificate()
    {
        using var certificate = Authority.Issue(SubjectDn);

        await AssertRefusedAsync(Trusting(), certificate);
    }

    // Only the client's own certificate reaches the server, so an intermediate is listed beside its root
    [Fact]
    public async Task CertificateUnderAnIntermediateListedWithItsRoot_Authenticates()
    {
        using var certificate = Layered.Issue(SubjectDn);

        Assert.NotNull(await AuthenticateAsync(
            Trusting(Layered.RootEncoded, Layered.IntermediateEncoded), certificate));
    }

    [Fact]
    public async Task CertificateUnderAnIntermediateNotListed_IsRefused()
    {
        using var certificate = Layered.Issue(SubjectDn);

        await AssertRefusedAsync(Trusting(Layered.RootEncoded), certificate);
    }

    // The chain engine can find an intermediate elsewhere, as in a host certificate store
    [Fact]
    public void AnIntermediateFoundBesideTheList_DoesNotCarryTheChain()
    {
        using var certificate = Layered.Issue(SubjectDn);
        using var intermediate = X509CertificateLoader.LoadCertificate(
            Convert.FromBase64String(Layered.IntermediateEncoded));
        var now = TimeProvider.System.GetUtcNow();

        Assert.NotNull(TlsClientAuthCertificateAuthorities.WhyNotChained(
            [Layered.RootEncoded], certificate, now, intermediate));
        Assert.Null(TlsClientAuthCertificateAuthorities.WhyNotChained(
            [Layered.RootEncoded, Layered.IntermediateEncoded], certificate, now, intermediate));
    }

    [Fact]
    public async Task ExpiredCertificate_IsRefused()
    {
        var now = TimeProvider.System.GetUtcNow();
        using var certificate = Authority.Issue(SubjectDn, notBefore: now.AddDays(-2), notAfter: now.AddDays(-1));

        await AssertRefusedAsync(Trusting(Authority.RootEncoded), certificate);
    }

    [Fact]
    public void ValidityPeriod_IsJudgedAtTheGivenTime()
    {
        var now = TimeProvider.System.GetUtcNow();
        using var certificate = Authority.Issue(SubjectDn, notBefore: now.AddDays(-2), notAfter: now.AddDays(-1));

        Assert.Null(TlsClientAuthCertificateAuthorities.WhyNotChained(
            [Authority.RootEncoded], certificate, now.AddDays(-1.5)));
        Assert.NotNull(TlsClientAuthCertificateAuthorities.WhyNotChained(
            [Authority.RootEncoded], certificate, now));
    }

    // RFC 5280 section 4.2.1.12: a key usage naming server authentication alone is not for a client
    [Fact]
    public async Task CertificateIssuedForServerAuthenticationOnly_IsRefused()
    {
        using var certificate = Authority.Issue(SubjectDn, serverOnly: true);

        await AssertRefusedAsync(Trusting(Authority.RootEncoded), certificate);
    }

    [Fact]
    public void AuthoritiesList_IsJudged()
    {
        using var leaf = Authority.Issue(SubjectDn);

        Assert.Empty(TlsClientAuthCertificateAuthorities.Refusals([]));
        Assert.Empty(TlsClientAuthCertificateAuthorities.Refusals([Authority.RootEncoded]));
        Assert.Empty(TlsClientAuthCertificateAuthorities.Refusals([Layered.RootEncoded, Layered.IntermediateEncoded]));
        Assert.Single(TlsClientAuthCertificateAuthorities.Refusals([Authority.RootEncoded, "not base64!"]));
        Assert.Single(TlsClientAuthCertificateAuthorities.Refusals(
            [Authority.RootEncoded, Convert.ToBase64String(leaf.RawData)]));
        Assert.Single(TlsClientAuthCertificateAuthorities.Refusals([Layered.IntermediateEncoded]));
    }

    [Fact]
    public void AnUnservableList_IsRefusedWhenTheOptionsAreRead()
    {
        var services = new ServiceCollection();
        services.AddOptions<OidcOptions>()
            .Configure(options => options.TlsClientAuthCertificateAuthorities = ["not base64!"]);
        services.AddClientAuthentication();
        using var provider = services.BuildServiceProvider();

        var refused = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<OidcOptions>>().Value);

        Assert.Contains(nameof(OidcOptions.TlsClientAuthCertificateAuthorities), refused.Message);
    }

    private sealed class CapturingLogger : ILogger<TlsMetadataClientAuthenticator>
    {
        public List<(LogLevel Level, int EventId, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
            => Entries.Add((logLevel, eventId.Id, formatter(state, exception)));
    }
}
