// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using BackChannelAuthenticationRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;
using BackChannelAuthenticationStatus = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationStatus;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class BackChannelAuthenticationGrantHandlerTests
{
    /// <summary>The ways a host's replacement of a completed request can differ from the request as read.</summary>
    public static TheoryData<string> Replacements() => new("another end user", "a weaker authentication", "a narrower scope", "other resources");

    /// <summary>
    /// The tokens are issued from the grant as read, before the request is consumed, so a request a host replaced
    /// between the read and the consume - with another end user, a weaker authentication, a narrower scope or other
    /// resources, whether or not the request's own checks would refuse the replacement - is refused rather than
    /// answered with tokens for the grant the host no longer stores (OpenID Connect Core 1.0 section 3.1.2.2).
    /// </summary>
    [Theory]
    [MemberData(nameof(Replacements))]
    public async Task ARequestReplacedBeforeItIsConsumed_IsRefused(string replacement)
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };

        var readGrant = new AuthorizedGrant(
            new AuthSession("first-user", "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId, Scopes.Profile], null));
        var consumedGrant = replacement switch
        {
            "another end user" => readGrant with
            {
                AuthSession = new AuthSession("corrected-user", "session_456", _currentTime, "backchannel"),
            },
            "a weaker authentication" => readGrant with
            {
                AuthSession = readGrant.AuthSession with { AuthContextClassRef = "urn:example:acr:weak" },
            },
            "a narrower scope" => readGrant with { Context = readGrant.Context with { Scope = [Scopes.OpenId] } },
            "other resources" => readGrant with
            {
                Context = readGrant.Context with { Resources = [new Uri("https://narrowed.example.com")] },
            },
            _ => throw new ArgumentOutOfRangeException(nameof(replacement), replacement, null),
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(Authenticated(readGrant));
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(Authenticated(consumedGrant));

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { AuthenticationRequestId = AuthReqId },
            clientInfo,
            Mock.Of<IClientInfoProvider>(),
            TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    /// <summary>
    /// A host whose storage hands out the instance it holds replaces the grant on that instance, the one the token
    /// request read, so the grant the tokens were issued from is compared as it was when they were issued.
    /// </summary>
    [Fact]
    public async Task ARequestReplacedInPlaceBeforeItIsConsumed_IsRefused()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var readGrant = new AuthorizedGrant(
            new AuthSession("first-user", "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId, Scopes.Profile], null));
        var shared = Authenticated(readGrant);

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(shared);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(() =>
        {
            shared.AuthorizedGrant = readGrant with
            {
                AuthSession = new AuthSession("corrected-user", "session_456", _currentTime, "backchannel"),
            };
            return shared;
        });

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { AuthenticationRequestId = AuthReqId },
            clientInfo,
            Mock.Of<IClientInfoProvider>(),
            TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    private static BackChannelAuthenticationRequest Authenticated(AuthorizedGrant grant)
        => new(grant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
        };
}
