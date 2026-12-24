// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

/// <summary>
/// A client whose refresh token reuse is not followed for every token is served, and named in the log once.
/// </summary>
public class RefreshTokenReusePolicyCheckTests
{
    private static ClientInfo ReusingClient(string clientId, string authMethod, bool requireDPoP = false) => new(clientId)
    {
        TokenEndpointAuthMethod = authMethod,
        RequireDPoP = requireDPoP,
        RefreshToken = new RefreshTokenOptions { AllowReuse = true },
    };

    [Fact]
    public void ReuseOfAPublicClientWithoutDPoP_IsWarnedOfOnce()
    {
        var log = new RecordingLoggerFactory();
        var check = new RefreshTokenReusePolicyCheck(new Logger<RefreshTokenReusePolicyCheck>(log));
        var options = new OidcOptions
        {
            Clients =
            [
                ReusingClient("spa", ClientAuthenticationMethods.None),
                ReusingClient("bound-spa", ClientAuthenticationMethods.None, requireDPoP: true),
                ReusingClient("web", ClientAuthenticationMethods.ClientSecretBasic),
                new ClientInfo("rotating-spa") { TokenEndpointAuthMethod = ClientAuthenticationMethods.None },
            ],
        };

        Assert.True(check.Validate(null, options).Succeeded);
        Assert.True(check.Validate(null, options).Succeeded);

        var entry = Assert.Single(log.Entries);
        Assert.Equal(LogEvents.Tokens.RefreshTokenReusePolicyCheck.ReuseNotFollowed, entry.EventId.Id);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains("The client spa ", entry.Message);
    }

    [Fact]
    public void TheWarning_IsLoggedAgain_WhenTheSettingComesBack()
    {
        var log = new RecordingLoggerFactory();
        var check = new RefreshTokenReusePolicyCheck(new Logger<RefreshTokenReusePolicyCheck>(log));
        var reusing = ReusingClient("spa", ClientAuthenticationMethods.None);
        var rotating = reusing with { RefreshToken = new RefreshTokenOptions { AllowReuse = false } };

        check.Validate(null, new OidcOptions { Clients = [reusing] });
        check.Validate(null, new OidcOptions { Clients = [rotating] });
        check.Validate(null, new OidcOptions { Clients = [reusing] });

        Assert.Equal(2, log.Entries.Count);
    }

    [Fact]
    public void TheCheck_IsRegisteredWithTheClients()
        => Assert.Contains(
            new ServiceCollection().AddClientInformation(),
            service => service.ServiceType == typeof(IValidateOptions<OidcOptions>) &&
                       service.ImplementationType == typeof(RefreshTokenReusePolicyCheck));
}
