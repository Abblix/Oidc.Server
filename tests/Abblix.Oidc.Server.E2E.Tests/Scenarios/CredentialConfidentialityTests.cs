// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using CibaResponse = Abblix.Oidc.Server.Model.BackChannelAuthenticationSuccess.Parameters;
using DeviceResponse = Abblix.Oidc.Server.Model.DeviceAuthorizationResponse.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A flow driven to its tokens names nothing in the store after a credential it handed out, and writes none to the log.
/// </summary>
public class CredentialConfidentialityTests(TestFactory factory) : TestBase(factory)
{
    private const string EndUser = "e2e-subject";
    private const string ClientId = "e2e-confidentiality";

    private readonly KeyRecordingCache _cache = new();
    private readonly RecordingLoggerProvider _log = new();

    [Fact]
    public async Task The_authorization_code_flow_keeps_its_code_out_of_key_names()
    {
        await using var host = CreateHost();
        AssertNotNamed(await RedeemAuthorizationCodeAsync(host));
    }

    [Fact]
    public async Task The_device_flow_keeps_its_codes_out_of_key_names()
    {
        await using var host = CreateHost();
        AssertNotNamed(await RedeemDeviceCodeAsync(host));
    }

    [Fact]
    public async Task The_backchannel_flow_keeps_its_request_identifier_out_of_key_names()
    {
        await using var host = CreateHost();
        AssertNotNamed(await RedeemAuthenticationRequestAsync(host));
    }

    [Fact]
    public async Task The_authorization_code_flow_keeps_its_code_out_of_the_log()
    {
        await using var host = CreateHost();
        AssertNotLogged(await RedeemAuthorizationCodeAsync(host));
    }

    [Fact]
    public async Task The_device_flow_keeps_its_codes_out_of_the_log()
    {
        await using var host = CreateHost();
        AssertNotLogged(await RedeemDeviceCodeAsync(host));
    }

    [Fact]
    public async Task The_backchannel_flow_keeps_its_request_identifier_out_of_the_log()
    {
        await using var host = CreateHost();
        AssertNotLogged(await RedeemAuthenticationRequestAsync(host));
    }

    // The registered source holds the key of the deployment, so it alone lets the records of one flow be matched
    [Fact]
    public async Task The_backchannel_flow_names_its_request_alike_in_every_component()
    {
        await using var host = CreateHost();
        var credentials = await RedeemAuthenticationRequestAsync(host);

        var requestId = Fingerprint(host, credentials[0]);
        AssertLogged(typeof(PollModeCompletionHandler), requestId);
        AssertLogged(typeof(InMemoryLongPollingService), requestId);
    }

    [Fact]
    public async Task The_device_flow_names_its_user_code_by_the_registered_fingerprint()
    {
        await using var host = CreateHost();
        var credentials = await RedeemDeviceCodeAsync(host);

        AssertLogged(typeof(UserCodeRateLimiter), Fingerprint(host, credentials[1]));
    }

    private static string Fingerprint(WebApplicationFactory<Program> host, string credential)
        => host.Services.GetRequiredService<CredentialFingerprints>().Of(credential).ToString();

    private void AssertLogged(Type component, string fingerprint)
        => Assert.Contains(_log.Records, record => record.StartsWith(component.FullName!, StringComparison.Ordinal) &&
                                                   record.Contains(fingerprint, StringComparison.Ordinal));

    private void AssertNotLogged(string[] credentials)
    {
        Assert.NotEmpty(_log.Records);
        Assert.All(credentials, credential => Assert.DoesNotContain(
            _log.Records, record => record.Contains(credential, StringComparison.OrdinalIgnoreCase)));
    }

    private void AssertNotNamed(string[] credentials)
    {
        Assert.NotEmpty(_cache.Keys);
        Assert.All(credentials, credential => Assert.DoesNotContain(
            _cache.Keys, key => key.Contains(credential, StringComparison.OrdinalIgnoreCase)));
    }

    private static async Task<string[]> RedeemAuthorizationCodeAsync(WebApplicationFactory<Program> host)
    {
        var (client, discovery) = await EndpointsAsync(host);
        var (verifier, challenge) = GeneratePkcePair();

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new()
        {
            [AuthorizationRequest.Parameters.ClientId] = ClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });

        await AssertIssuedAsync(client, discovery, GrantTypes.AuthorizationCode, new()
        {
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        });

        return [code];
    }

    private static async Task<string[]> RedeemDeviceCodeAsync(WebApplicationFactory<Program> host)
    {
        var (client, discovery) = await EndpointsAsync(host);

        var (_, started) = await PostAsync(client, discovery.DeviceAuthorizationEndpoint!, new()
        {
            [TokenRequest.Parameters.Scope] = Scopes.OpenId,
        });
        var deviceCode = started[DeviceResponse.DeviceCode]!.GetValue<string>();
        var userCode = started[DeviceResponse.UserCode]!.GetValue<string>();
        var poll = new Dictionary<string, string> { [TokenRequest.Parameters.DeviceCode] = deviceCode };

        await AssertPendingAsync(client, discovery, GrantTypes.DeviceAuthorization, poll);

        await using (var scope = host.Services.CreateAsyncScope())
        {
            var verification = scope.ServiceProvider.GetRequiredService<IUserCodeVerificationService>();
            Assert.IsType<ValidUserCode>(await verification.VerifyAsync(userCode));
            Assert.True(await verification.ApproveAsync(
                userCode, new AuthorizedGrant(Session(), new AuthorizationContext(ClientId, [Scopes.OpenId], null))));
        }

        await AssertIssuedAsync(client, discovery, GrantTypes.DeviceAuthorization, poll);

        return [deviceCode, userCode];
    }

    private static async Task<string[]> RedeemAuthenticationRequestAsync(WebApplicationFactory<Program> host)
    {
        var (client, discovery) = await EndpointsAsync(host);

        var (_, started) = await PostAsync(client, discovery.BackChannelAuthenticationEndpoint!, new()
        {
            [CibaParameters.Scope] = Scopes.OpenId,
            [CibaParameters.LoginHint] = EndUser,
        });
        var requestId = started[CibaResponse.AuthenticationRequestId]!.GetValue<string>();
        var poll = new Dictionary<string, string> { [TokenRequest.Parameters.AuthenticationRequestId] = requestId };

        await AssertPendingAsync(client, discovery, GrantTypes.Ciba, poll);

        await using (var scope = host.Services.CreateAsyncScope())
        {
            var stored = await scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>()
                .TryGetAsync(requestId);
            Assert.NotNull(stored);
            stored.Status = BackChannelAuthenticationStatus.Authenticated;
            await scope.ServiceProvider.GetRequiredService<IAuthenticationCompletionHandler>()
                .CompleteAsync(requestId, stored, TimeSpan.FromMinutes(5));
        }

        await AssertIssuedAsync(client, discovery, GrantTypes.Ciba, poll);

        return [requestId];
    }

    private static async Task AssertPendingAsync(
        HttpClient client, DiscoveryDocument discovery, string grantType, Dictionary<string, string> form)
    {
        form[TokenRequest.Parameters.GrantType] = grantType;
        var (_, body) = await PostAsync(client, discovery.TokenEndpoint, form);
        Assert.Equal(ErrorCodes.AuthorizationPending, body[ResponseParameters.Error]?.GetValue<string>());
    }

    private static async Task AssertIssuedAsync(
        HttpClient client, DiscoveryDocument discovery, string grantType, Dictionary<string, string> form)
    {
        form[TokenRequest.Parameters.GrantType] = grantType;
        var (status, body) = await PostAsync(client, discovery.TokenEndpoint, form);
        Assert.True(status == HttpStatusCode.OK, $"{(int)status} {body}");
        Assert.NotNull(body[ResponseParameters.AccessToken]);
    }

    private static async Task<(HttpStatusCode Status, JsonObject Body)> PostAsync(
        HttpClient client, Uri endpoint, Dictionary<string, string> form)
    {
        form[ClientRequest.Parameters.ClientId] = ClientId;
        form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;

        using var response = await FormPostHelpers.PostFormAsync(client, endpoint, form);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return (response.StatusCode, JsonNode.Parse(body)!.AsObject());
    }

    private static AuthSession Session()
        => new(EndUser, Guid.NewGuid().ToString("N"), TimeProvider.System.GetUtcNow(), "e2e-test");

    private static async Task<(HttpClient Client, DiscoveryDocument Discovery)> EndpointsAsync(
        WebApplicationFactory<Program> host)
    {
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        return (client, await FetchDiscoveryAsync(client));
    }

    private WebApplicationFactory<Program> CreateHost()
    {
        var client = new ClientInfo(ClientId)
        {
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(TestConstants.ConfidentialClientSecret)),
                },
            ],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization, GrantTypes.Ciba],
            RedirectUris = [new Uri(TestConstants.RedirectUri, UriKind.Absolute)],
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };

        return Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddLogging(logging => logging
                .AddProvider(_log)
                .AddFilter<RecordingLoggerProvider>("Abblix", LogLevel.Trace));
            services.Replace(ServiceDescriptor
                .Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>());
            services.Replace(ServiceDescriptor.Singleton<IDistributedCache>(_cache));
            services.PostConfigure<OidcOptions>(options => options.Clients = [.. options.Clients, client]);
        }));
    }

    private sealed class RecordingLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Records { get; } = [];

        public ILogger CreateLogger(string categoryName) => new Recorder(categoryName, Records);

        public void Dispose()
        {
            // The records outlive the host they were written by.
        }

        private sealed class Recorder(string category, ConcurrentQueue<string> records) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
                => records.Enqueue($"{category}: {formatter(state, exception)} {exception}");
        }
    }

    private sealed class ReachableUserDeviceHandler : IUserDeviceAuthenticationHandler
    {
        public Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(
            ValidBackChannelAuthenticationRequest request)
            => Task.FromResult<Result<AuthSession, OidcError>>(Session());
    }
}
