// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Diagnostics.Metrics;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.Telemetry;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.Features.Telemetry;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Moq;
using Xunit;

using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

// A single-use credential is spent, and a reused code refused, by the token endpoint however the host registers its
// own ITokenRequestProcessor - before AddOidcServices or after it.
public class SingleUseSpendingTests
{
    private const string ClientId = "client-1";

    private static readonly TenantDefinition Tenant = SingleIssuer.Tenant;

    public enum Registered { BeforeAddOidcServices, AfterAddOidcServices }

    [Theory]
    [InlineData(Registered.BeforeAddOidcServices)]
    [InlineData(Registered.AfterAddOidcServices)]
    public async Task AnAuthorizationCodeRedeemedTwice_IsRefusedTheSecondTime(Registered hostProcessor)
    {
        var host = new HostProcessor();
        await using var provider = BuildProvider(host, hostProcessor);
        using var scope = provider.CreateScope();
        var codes = scope.ServiceProvider.GetRequiredService<IAuthorizationCodeService>();
        var grant = Grant();
        var code = await codes.GenerateAuthorizationCodeAsync(Tenant, grant, TimeSpan.FromMinutes(5));
        var handler = scope.ServiceProvider.GetRequiredService<ITokenHandler>();
        var request = new TokenRequest { GrantType = GrantTypes.AuthorizationCode, Code = code };
        var ct = TestContext.Current.CancellationToken;

        // Both requests pass validation before either finishes issuing, as two clients presenting the code at once do
        StubValidator.Hands(scope.ServiceProvider, new ValidTokenRequest(request, grant, new ClientInfo(ClientId), [], []));

        var first = await handler.HandleAsync(Tenant, request, new ClientRequest(), ct);
        var second = await handler.HandleAsync(Tenant, request, new ClientRequest(), ct);

        Assert.True(first.TryGetSuccess(out _));
        Assert.True(second.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    [Theory]
    [InlineData(Registered.BeforeAddOidcServices)]
    [InlineData(Registered.AfterAddOidcServices)]
    public async Task ACodeWhoseTokensWereIssued_IsRefusedAndWhatWasIssuedIsRevoked(Registered hostProcessor)
    {
        var host = new HostProcessor();
        await using var provider = BuildProvider(host, hostProcessor);
        using var scope = provider.CreateScope();
        var codes = scope.ServiceProvider.GetRequiredService<IAuthorizationCodeService>();
        var handler = scope.ServiceProvider.GetRequiredService<ITokenHandler>();
        var grant = Grant();
        var code = await codes.GenerateAuthorizationCodeAsync(Tenant, grant, TimeSpan.FromMinutes(5));
        var request = new TokenRequest { GrantType = GrantTypes.AuthorizationCode, Code = code };
        var ct = TestContext.Current.CancellationToken;

        StubValidator.Hands(scope.ServiceProvider, new ValidTokenRequest(request, grant, new ClientInfo(ClientId), [], []));
        Assert.True((await handler.HandleAsync(Tenant, request, new ClientRequest(), ct)).TryGetSuccess(out _));

        // What the first redemption wrote back is what a later request is handed by validation
        Assert.True((await codes.AuthorizeByCodeAsync(Tenant, code)).TryGetSuccess(out var written));
        Assert.NotNull(written.IssuedTokens);
        Assert.NotEmpty(written.IssuedTokens);
        StubValidator.Hands(scope.ServiceProvider, new ValidTokenRequest(request, written, new ClientInfo(ClientId), [], []));

        var calls = host.Calls;
        var reused = await handler.HandleAsync(Tenant, request, new ClientRequest(), ct);

        Assert.True(reused.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Equal(calls, host.Calls);
        Assert.Equal(
            JsonWebTokenStatus.Revoked,
            await scope.ServiceProvider.GetRequiredService<ITokenRegistry>().GetStatusAsync(Tenant, written.IssuedTokens[0].JwtId));
    }

    [Theory]
    [InlineData(Registered.BeforeAddOidcServices)]
    [InlineData(Registered.AfterAddOidcServices)]
    public async Task ACredentialSpentOnce_IsRefusedTheSecondTime(Registered hostProcessor)
    {
        var host = new HostProcessor();
        await using var provider = BuildProvider(host, hostProcessor);
        using var scope = provider.CreateScope();
        var handler = scope.ServiceProvider.GetRequiredService<ITokenHandler>();
        var redemption = new OneShotRedemption();
        var request = new TokenRequest { GrantType = GrantTypes.DeviceAuthorization, DeviceCode = "device-code" };
        var grant = Grant() with { Redemption = redemption };
        var ct = TestContext.Current.CancellationToken;

        StubValidator.Hands(scope.ServiceProvider, new ValidTokenRequest(request, grant, new ClientInfo(ClientId), [], []));

        var first = await handler.HandleAsync(Tenant, request, new ClientRequest(), ct);
        var second = await handler.HandleAsync(Tenant, request, new ClientRequest(), ct);

        Assert.True(first.TryGetSuccess(out _));
        Assert.True(second.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Equal(2, redemption.Spends);
    }

    // The tokens of a request refused at the spend were never handed over, so they are neither counted nor recorded
    [Theory]
    [InlineData(Registered.BeforeAddOidcServices)]
    [InlineData(Registered.AfterAddOidcServices)]
    public async Task ARedemptionRefusedAtTheSpend_IsNotCountedAsIssuedTokens(Registered hostProcessor)
    {
        var host = new HostProcessor();
        await using var provider = BuildProvider(host, hostProcessor);
        using var scope = provider.CreateScope();
        using var measured = new MeasurementRecorder(provider.GetRequiredService<IMeterFactory>());
        var handler = scope.ServiceProvider.GetRequiredService<ITokenHandler>();
        var request = new TokenRequest { GrantType = GrantTypes.DeviceAuthorization, DeviceCode = "device-code" };
        var grant = Grant() with { Redemption = new OneShotRedemption() };
        var ct = TestContext.Current.CancellationToken;

        StubValidator.Hands(scope.ServiceProvider, new ValidTokenRequest(request, grant, new ClientInfo(ClientId), [], []));

        Assert.True((await handler.HandleAsync(Tenant, request, new ClientRequest(), ct)).TryGetSuccess(out _));
        Assert.True((await handler.HandleAsync(Tenant, request, new ClientRequest(), ct)).TryGetFailure(out _));

        Assert.Single(measured.Of(OidcMetrics.TokensIssued));
    }

    // The push path hands its request to the processor itself, not through the token endpoint
    [Theory]
    [InlineData(Registered.BeforeAddOidcServices)]
    [InlineData(Registered.AfterAddOidcServices)]
    public async Task APushDelivery_SpendsWhatItRedeems(Registered hostProcessor)
    {
        var host = new HostProcessor();
        var redemption = new OneShotRedemption();
        var endpoint = new Uri("https://client.example.com/ciba/notify");
        var request = new StoredRequest(Grant() with { Redemption = redemption }, DateTimeOffset.UnixEpoch.AddYears(130))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = endpoint,
            ClientNotificationToken = "notification-token",
        };

        var storage = new Mock<IBackChannelRequestStorage>();
        storage.Setup(s => s.TryGetAsync(It.IsAny<TenantDefinition>(), "auth-req-id")).ReturnsAsync(request);
        storage.Setup(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), "auth-req-id")).ReturnsAsync(request);
        var notifications = new Mock<INotificationDeliveryService>();
        notifications
            .Setup(s => s.SendAsync(endpoint, "notification-token", It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Push))
            .ReturnsAsync(true);

        await using var provider = BuildProvider(host, hostProcessor, services =>
        {
            services.AddSingleton(storage.Object);
            services.AddSingleton(notifications.Object);
        });
        using var scope = provider.CreateScope();
        var handler = scope.ServiceProvider.GetRequiredKeyedService<AuthenticationCompletionHandler>(
            BackchannelTokenDeliveryModes.Push);
        var client = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push };

        await handler.CompleteAuthenticationAsync(Tenant, "auth-req-id", request, client, TimeSpan.FromMinutes(5));

        Assert.Equal(1, host.Calls);
        Assert.Equal(1, redemption.Spends);
        notifications.Verify(
            s => s.SendAsync(endpoint, "notification-token", It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Push),
            Times.Once);
    }

    // A request the processor refuses leaves the credential for the corrected one
    [Theory]
    [InlineData(Registered.BeforeAddOidcServices)]
    [InlineData(Registered.AfterAddOidcServices)]
    public async Task ARefusedRequest_LeavesTheCredentialUnspent(Registered hostProcessor)
    {
        var host = new HostProcessor { Refuse = true };
        await using var provider = BuildProvider(host, hostProcessor);
        using var scope = provider.CreateScope();
        var handler = scope.ServiceProvider.GetRequiredService<ITokenHandler>();
        var redemption = new OneShotRedemption();
        var request = new TokenRequest { GrantType = GrantTypes.DeviceAuthorization, DeviceCode = "device-code" };
        var grant = Grant() with { Redemption = redemption };

        StubValidator.Hands(scope.ServiceProvider, new ValidTokenRequest(request, grant, new ClientInfo(ClientId), [], []));

        var refused = await handler.HandleAsync(Tenant, request, new ClientRequest(), TestContext.Current.CancellationToken);

        Assert.True(refused.TryGetFailure(out _));
        Assert.Equal(0, redemption.Spends);
    }

    private static AuthorizedGrant Grant() => new(
        new AuthSession("subject", "session-1", DateTimeOffset.UnixEpoch, "idp"),
        new AuthorizationContext(ClientId, [Scopes.OpenId], null));

    private static ServiceProvider BuildProvider(
        HostProcessor host, Registered registered, Action<IServiceCollection>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserCredentialsAuthenticator>());
        services.AddSingleton(Mock.Of<IUserInfoProvider>());
        services.AddSingleton<StubValidator>();
        configure?.Invoke(services);

        // The CIBA grant handler is composed by AddOidcServices, so it is registered first
        services.AddBackChannelAuthentication();

        if (registered == Registered.BeforeAddOidcServices)
            services.AddScoped<ITokenRequestProcessor>(_ => host);

        services.AddOidcServices(options =>
        {
            options.Tenants.Add(new TenantDefinition
            {
                Id = TestIssuer.TenantId,
                Issuer = TestConstants.DefaultIssuer,
                SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)],
            });
            options.RequireInitialAccessToken = false;
        });

        if (registered == Registered.AfterAddOidcServices)
            services.AddScoped<ITokenRequestProcessor>(_ => host);

        // The validation stage is not what is measured: it hands over the request the test names
        services.RemoveAll<ITokenRequestValidator>();
        services.AddScoped<ITokenRequestValidator>(sp => sp.GetRequiredService<StubValidator>());

        return services.BuildServiceProvider();
    }

    private sealed class StubValidator : ITokenRequestValidator
    {
        private ValidTokenRequest? _request;

        public static void Hands(IServiceProvider provider, ValidTokenRequest request)
            => provider.GetRequiredService<StubValidator>()._request = request;

        public Task<Result<ValidTokenRequest, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            TokenRequest tokenRequest,
            ClientRequest clientRequest,
            CancellationToken cancellationToken)
            => Task.FromResult<Result<ValidTokenRequest, OidcError>>(_request!);
    }

    private sealed class HostProcessor : ITokenRequestProcessor
    {
        public bool Refuse { get; init; }

        public int Calls { get; private set; }

        public Task<Result<TokenIssued, OidcError>> ProcessAsync(TenantDefinition tenant, ValidTokenRequest request)
        {
            Calls++;
            if (Refuse)
                return Task.FromResult<Result<TokenIssued, OidcError>>(new OidcError(ErrorCodes.InvalidScope, "refused"));

            var token = new JsonWebToken
            {
                Payload =
                {
                    JwtId = Guid.NewGuid().ToString("N"),
                    ExpiresAt = DateTimeOffset.UnixEpoch.AddYears(130),
                },
            };

            return Task.FromResult<Result<TokenIssued, OidcError>>(new TokenIssued(
                new EncodedJsonWebToken(token, "access_token_jwt"),
                TokenTypes.Bearer,
                TimeSpan.FromMinutes(5),
                new Uri(TokenExchangeTokenTypes.AccessToken)));
        }
    }

    private sealed class OneShotRedemption : ISingleUseRedemption
    {
        public int Spends { get; private set; }

        public Task<OidcError?> SpendAsync(TenantDefinition tenant, ClientInfo clientInfo)
            => Task.FromResult(++Spends == 1 ? null : new OidcError(ErrorCodes.InvalidGrant, "already spent"));
    }
}
