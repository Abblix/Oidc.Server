// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.JwtBearer;

/// <summary>
/// The signing keys of a trusted issuer come from the copy held, and past it when asked to refetch.
/// </summary>
public class JwtBearerIssuerProviderTests
{
    private const string Issuer = "https://trusted-issuer.example.com";
    private static readonly Uri JwksUri = new("https://trusted-issuer.example.com/jwks.json");

    [Theory]
    [InlineData(false, "held")]
    [InlineData(true, "published")]
    public async Task TheIssuersKeys_AreReadPastTheCopy_WhenAskedToRefetch(bool refetch, string expectedKeyId)
    {
        var fetcher = new Mock<ISecureHttpFetcher>(MockBehavior.Strict);
        fetcher.Setup(f => f.FetchAsync<JsonWebKeySet>(JwksUri)).ReturnsAsync(SetOf("held"));
        fetcher.Setup(f => f.FetchAsync<JsonWebKeySet>(JwksUri, true)).ReturnsAsync(SetOf("published"));
        var options = new OidcOptions
        {
            JwtBearer = new JwtBearerOptions
            {
                TrustedIssuers = [new TrustedIssuer { Issuer = Issuer, JwksUri = JwksUri }],
            },
        };
        var provider = new JwtBearerIssuerProvider(
            NullLogger<JwtBearerIssuerProvider>.Instance,
            Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == options),
            Mock.Of<IReplayCache>(),
            fetcher.Object,
            TimeProvider.System);

        var keys = refetch
            ? provider.GetSigningKeysAsync(Issuer, refetch: true)
            : provider.GetSigningKeysAsync(Issuer);

        Assert.Equal(expectedKeyId, Assert.Single(await keys.ToArrayAsync(TestContext.Current.CancellationToken)).KeyId);
    }

    private static JsonWebKeySet SetOf(string keyId)
        => new([new RsaJsonWebKey { KeyId = keyId, Usage = PublicKeyUsages.Signature }]);
}
