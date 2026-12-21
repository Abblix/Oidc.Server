// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Receiver.SecurityEvent;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// A missing or mistyped entry falls back to the well-known convention, likely not the transmitter's key set,
// so a signature stops verifying and reads as forgery rather than wiring.
public class JwksKeyResolutionOptionsExtensionsTests
{
    private const string Issuer = "https://transmitter.example.com";

    private static TransmitterConfiguration Document(Uri? jwksUri, string issuer = Issuer)
        => new() { Issuer = issuer, JwksUri = jwksUri };

    [Fact]
    public void TheAdvertisedPair_IsWhatResolutionUses()
    {
        var advertised = new Uri("https://transmitter.example.com/ssf/jwks");
        var options = new JwksKeyResolutionOptions();

        options.AddSharedSignalsJwksUri(Document(advertised));

        Assert.Equal(advertised, options.JwksUris[Issuer]);
    }

    // SSF 1.0 Section 7.1 does not make jwks_uri REQUIRED, yet without it signed SETs cannot be verified.
    // The message names the issuer because a receiver may hold several.
    [Fact]
    public void ADocumentWithoutAKeySet_IsRefused_AndNamesTheTransmitter()
    {
        var options = new JwksKeyResolutionOptions();

        var failure = Assert.Throws<InvalidOperationException>(
            () => options.AddSharedSignalsJwksUri(Document(jwksUri: null)));

        Assert.Contains(Issuer, failure.Message, StringComparison.Ordinal);
        Assert.Contains(TransmitterConfiguration.ParameterNames.JwksUri, failure.Message, StringComparison.Ordinal);

        // Refused means nothing was written: a half-recorded transmitter would resolve to the
        // convention on the next event and read exactly like one nobody configured.
        Assert.Empty(options.JwksUris);
    }

    [Fact]
    public void SeveralTransmitters_DoNotDisplaceEachOther()
    {
        const string other = "https://second.example.com";
        var ours = new Uri("https://transmitter.example.com/ssf/jwks");
        var theirs = new Uri("https://second.example.com/keys");

        var options = new JwksKeyResolutionOptions()
            .AddSharedSignalsJwksUri(Document(ours))
            .AddSharedSignalsJwksUri(Document(theirs, other));

        Assert.Equal(ours, options.JwksUris[Issuer]);
        Assert.Equal(theirs, options.JwksUris[other]);
    }

    // SSF 1.0 Section 7.1 requires identical issuers, but a document may carry a slash its tokens lack; a
    // missed lookup would silently fall back to the convention.
    [Fact]
    public void ATrailingSlashOnTheDocument_DoesNotHideTheEntry()
    {
        var advertised = new Uri("https://transmitter.example.com/ssf/jwks");
        var options = new JwksKeyResolutionOptions();

        options.AddSharedSignalsJwksUri(Document(advertised, Issuer + "/"));

        Assert.Equal(advertised, options.JwksUris[Issuer]);
    }
}
