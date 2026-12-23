// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ImplicitFlow;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DependencyInjection;

/// <summary>
/// The access token service is a singleton, while a host may register its <see cref="IScopeClaimsProvider"/> with any
/// lifetime, so each token asks an instance taken from a scope of its own.
/// </summary>
public class AccessTokenServiceRegistrationTests
{
    [Fact]
    public async Task AHostsScopedScopeClaimsProvider_DecidesOnTheSessionEmail()
    {
        await using var provider = BuildHost(services => services
            .AddScoped<HostScopeClaims.Dependency>()
            .AddScoped<IScopeClaimsProvider, HostScopeClaims>());

        var accessTokens = provider.GetRequiredService<IAccessTokenService>();
        var session = new AuthSession("user", "session", DateTimeOffset.UtcNow, "local") { Email = "user@example.com" };

        var granted = await accessTokens.CreateAccessTokenAsync(
            session, new AuthorizationContext("client", [HostScopeClaims.EmailScope], null), new ClientInfo("client"));
        var notGranted = await accessTokens.CreateAccessTokenAsync(
            session, new AuthorizationContext("client", [Scopes.Email], null), new ClientInfo("client"));

        Assert.Equal("user@example.com", granted.Token.Payload.Email);
        Assert.Null(notGranted.Token.Payload.Email);
    }

    /// <summary>
    /// A provider that needs what the host's middleware put into the request's scope is not asked about a session with
    /// no address, so the grants that never carry one are served without it.
    /// </summary>
    [Fact]
    public async Task ASessionWithoutAnEmail_LeavesTheHostsProviderAlone()
    {
        var scopeClaims = new Mock<IScopeClaimsProvider>(MockBehavior.Strict);
        await using var provider = BuildHost(services => services.AddScoped(_ => scopeClaims.Object));

        var issued = await provider.GetRequiredService<IAccessTokenService>().CreateAccessTokenAsync(
            new AuthSession("user", "session", DateTimeOffset.UtcNow, "local"),
            new AuthorizationContext("client", [Scopes.OpenId], null),
            new ClientInfo("client"));

        Assert.Null(issued.Token.Payload.Email);
    }

    private static ServiceProvider BuildHost(Action<IServiceCollection> register)
    {
        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserInfoProvider>());
        services.AddSingleton(Mock.Of<IParameterValidator>());
        services.AddSingleton(Mock.Of<IRequestInfoProvider>());
        services.AddSingleton(Mock.Of<IAuthSessionService>());
        services.AddHttpContextAccessor();
        register(services);

        services.AddOidcCore(options =>
        {
            options.Issuer = TestConstants.DefaultIssuer.OriginalString;
            options.SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)];
        });
        services.EnableImplicitFlow();

        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });
    }

    /// <summary>A host's own reading of scopes: the email claim comes with a scope of the host's alone.</summary>
    private sealed class HostScopeClaims(HostScopeClaims.Dependency dependency) : IScopeClaimsProvider
    {
        public const string EmailScope = "contact";

        public IEnumerable<string> GetRequestedClaims(IEnumerable<string> scopes, IEnumerable<string>? requestedClaims)
        {
            foreach (var scope in scopes)
            {
                ObjectDisposedException.ThrowIf(dependency.IsDisposed, dependency);
                if (scope == EmailScope)
                    yield return IanaClaimTypes.Email;
            }
        }

        public IEnumerable<string> ScopesSupported => [EmailScope];
        public IEnumerable<string> ClaimsSupported => [IanaClaimTypes.Email];

        /// <summary>Disposed asynchronously alone, like a database context a host wraps.</summary>
        public sealed class Dependency : IAsyncDisposable
        {
            public bool IsDisposed { get; private set; }

            public ValueTask DisposeAsync()
            {
                IsDisposed = true;
                return ValueTask.CompletedTask;
            }
        }
    }
}
