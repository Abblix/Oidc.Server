// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 9700 section 4.11.2: the server "MUST always authenticate the user first", silent authentication excepted, so an
// erroneous request reaches its error only after the login where that error is going to be redirected.
public partial class PromptReturnTripTests
{
    // RFC 7636 section 4.4.1: a method the server cannot apply is invalid_request.
    private const string UnsupportedChallengeMethod = "S384";

    // A pushed request is refused at the pushed authorization request endpoint already, so it is not listed.
    public static TheoryData<RequestTransport> TransportsRefusedAtTheAuthorizationEndpoint()
        => [RequestTransport.Query, RequestTransport.RequestObject];

    [Theory]
    [MemberData(nameof(TransportsRefusedAtTheAuthorizationEndpoint))]
    public async Task AnError_WithNobodySignedIn_ReachesTheClientAfterTheLogin(RequestTransport transport)
    {
        var (client, endUser, host) = StartErroneous(trustEveryClient: true);
        using var _ = host;
        endUser.HasSession = false;
        var discovery = await FetchDiscoveryAsync(client);

        var (clientId, sentTo) = await SendErroneousAsync(client, discovery, transport, prompt: null);
        Assert.Equal(LoginPath, PathOf(sentTo));

        endUser.SignInAgain();
        var location = await ReturnFromPage(client, discovery, clientId, sentTo);

        Assert.StartsWith(TestConstants.RedirectUri, location.OriginalString);
        Assert.Equal(ErrorCodes.InvalidRequest, QueryValue(location, ResponseParameters.Error));
        Assert.Equal(State, QueryValue(location, ResponseParameters.State));
    }

    // An error that will not be redirected owes no login.
    [Fact]
    public async Task AnErrorOfAnUntrustedClient_WithNobodySignedIn_IsAnsweredByTheServerAtOnce()
    {
        var (client, endUser, host) = StartErroneous(trustEveryClient: false);
        using var _ = host;
        endUser.HasSession = false;
        var discovery = await FetchDiscoveryAsync(client);
        var (clientId, clientSecret, requestObject) = await SignedRequestAsync(
            client,
            discovery,
            prompt: null,
            new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.CodeChallengeMethod] = UnsupportedChallengeMethod,
            });

        using var response = await client.GetAsync(
            await FirstLegAsync(client, discovery, clientId, clientSecret, requestObject, pushed: false),
            TestContext.Current.CancellationToken);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {body}");
        Assert.Null(response.Headers.Location);
        Assert.Equal(ErrorCodes.InvalidRequest, JsonNode.Parse(body)![ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    // A registration removed mid-request must not let the error be redirected to a client nobody answers for.
    [Fact]
    public async Task AnErrorOfAClientWhoseRegistrationIsRemoved_IsAnsweredByTheServer()
    {
        var endUser = new SignedInEndUser();
        using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(endUser));
            services.Replace(ServiceDescriptor.Singleton<IRedirectUriTrustPolicy, RedirectUriTrustPolicy>());
            services.Decorate<IAuthorizationRequestValidator, RegistrationRemovingValidator>();
        }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var (clientId, clientSecret, requestObject) = await SignedRequestAsync(
            client,
            discovery,
            prompt: null,
            new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.CodeChallengeMethod] = UnsupportedChallengeMethod,
            });

        using var response = await client.GetAsync(
            await FirstLegAsync(client, discovery, clientId, clientSecret, requestObject, pushed: false),
            TestContext.Current.CancellationToken);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {body}");
        Assert.Null(response.Headers.Location);
    }

    // Stands in for the registrant deleting the client (RFC 7592 section 2.3) while the request is answered.
    private sealed class RegistrationRemovingValidator(IAuthorizationRequestValidator inner, IClientInfoManager registrations)
        : IAuthorizationRequestValidator
    {
        public async Task<Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationRequest request,
            IClientInfoProvider clients)
        {
            var result = await inner.ValidateAsync(tenant, request, clients);
            if (request.ClientId is { } clientId &&
                await registrations.TryFindRegisteredClientAsync(tenant, clientId) is { } registered)
            {
                await registrations.TryRemoveClientAsync(tenant, registered);
            }

            return result;
        }
    }

    [Theory]
    [MemberData(nameof(TransportsRefusedAtTheAuthorizationEndpoint))]
    public async Task ASilentRequestsError_WithNobodySignedIn_ReachesTheClientAtOnce(RequestTransport transport)
    {
        var (client, endUser, host) = StartErroneous(trustEveryClient: true);
        using var _ = host;
        endUser.HasSession = false;
        var discovery = await FetchDiscoveryAsync(client);

        var (_, location) = await SendErroneousAsync(client, discovery, transport, Prompts.None);

        Assert.StartsWith(TestConstants.RedirectUri, location.OriginalString);
        Assert.Equal(ErrorCodes.InvalidRequest, QueryValue(location, ResponseParameters.Error));
    }

    private (HttpClient Client, SignedInEndUser EndUser, IDisposable Host) StartErroneous(bool trustEveryClient)
    {
        var endUser = new SignedInEndUser();
        var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(endUser));
            if (!trustEveryClient)
                services.Replace(ServiceDescriptor.Singleton<IRedirectUriTrustPolicy, RedirectUriTrustPolicy>());
        }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        return (client, endUser, host);
    }

    private static async Task<(string ClientId, Uri SentTo)> SendErroneousAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        RequestTransport transport,
        string? prompt)
    {
        switch (transport)
        {
            case RequestTransport.Query:
            {
                var parameters = AuthorizeParameters(prompt ?? Prompts.Login);
                parameters[AuthorizationRequest.Parameters.CodeChallengeMethod] = UnsupportedChallengeMethod;
                if (prompt is null)
                    parameters.Remove(AuthorizationRequest.Parameters.Prompt);

                return (TestConstants.ConfidentialClientId, await RedirectOf(
                    client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters)));
            }

            case RequestTransport.RequestObject:
            {
                var (clientId, clientSecret, requestObject) = await SignedRequestAsync(
                    client,
                    discovery,
                    prompt,
                    new Dictionary<string, string>
                    {
                        [AuthorizationRequest.Parameters.CodeChallengeMethod] = UnsupportedChallengeMethod,
                    });
                return (clientId, await RedirectOf(client, await FirstLegAsync(
                    client, discovery, clientId, clientSecret, requestObject, pushed: false)));
            }

            case RequestTransport.Pushed:
            case RequestTransport.PushedRequestObject:
            default:
                throw new ArgumentOutOfRangeException(nameof(transport), transport, null);
        }
    }
}
