// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class ClientIdMetadataDocumentTests
{
    private const string UnknownClientId = "unknown-client";

    // Sections 5, 6 and 6.1: a document not retrieved or invalid is invalid_client, never redirected.
    // An unknown client is unauthorized_client, and PAR authenticates first (RFC 9126 section 2.1).
    [Theory]
    [InlineData(Arrival.Query, false, HttpStatusCode.BadRequest, ErrorCodes.UnauthorizedClient)]
    [InlineData(Arrival.Query, true, HttpStatusCode.BadRequest, ErrorCodes.InvalidClient)]
    [InlineData(Arrival.RequestObject, false, HttpStatusCode.BadRequest, ErrorCodes.UnauthorizedClient)]
    [InlineData(Arrival.RequestObject, true, HttpStatusCode.BadRequest, ErrorCodes.InvalidClient)]
    [InlineData(Arrival.RequestUri, false, HttpStatusCode.BadRequest, ErrorCodes.UnauthorizedClient)]
    [InlineData(Arrival.RequestUri, true, HttpStatusCode.BadRequest, ErrorCodes.InvalidClient)]
    [InlineData(Arrival.Pushed, false, HttpStatusCode.BadRequest, ErrorCodes.InvalidClient)]
    [InlineData(Arrival.Pushed, true, HttpStatusCode.BadRequest, ErrorCodes.InvalidClient)]
    public async Task AnAbsentClient_IsRefusedWithoutARedirect(
        Arrival arrival,
        bool namedByUrl,
        HttpStatusCode status,
        string error)
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await SendAsync(client, discovery, arrival, namedByUrl ? ClientId : UnknownClientId);

        Assert.Equal(status, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal(error, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // The request is judged again as authorization is processed (RFC 9126 section 4),
    // so a document refused since the push refuses the request.
    [Fact]
    public async Task AClientRefusedAfterItsRequestWasPushed_IsAnInvalidClient_WithoutARedirect()
    {
        _origin.Serve(ClientId, PublicClientDocument().ToJsonString(), "no-store");
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var pushed = await PushAuthorizationRequestAsync(
            client, discovery, CodeFlowParameters(ClientId, GeneratePkcePair().Challenge));
        _origin.Answer(ClientId, () => new HttpResponseMessage(HttpStatusCode.NotFound));

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = ClientId,
                [AuthorizationRequest.Parameters.RequestUri] =
                    pushed[PushedAuthorizationResponse.Parameters.RequestUri]!.GetValue<string>(),
            }),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // RFC 9126 section 4: where pushing is required, an unpushed request is refused with invalid_request
    // before the client is looked up, so no document is fetched.
    [Fact]
    public async Task ARequestNotPushedWherePushingIsRequired_IsRefusedBeforeTheClientIsJudged()
    {
        await using var host = CreateHost(options => options.RequirePushedAuthorizationRequests = true);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await SendAsync(client, discovery, Arrival.Query);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorResponseReader.ErrorCodeOf(response));
        Assert.Equal(0, _origin.RequestsTo(ClientId));
    }

    // RFC 9126 section 4: an unknown request_uri is refused before its client is looked up.
    [Fact]
    public async Task AnUnknownPushedRequest_IsRefusedBeforeTheClientIsJudged()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = ClientId,
                [AuthorizationRequest.Parameters.RequestUri] = RequestUrn.Prefix + "unknown",
            }),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequestUri, await ErrorResponseReader.ErrorCodeOf(response));
        Assert.Equal(0, _origin.RequestsTo(ClientId));
    }
}
