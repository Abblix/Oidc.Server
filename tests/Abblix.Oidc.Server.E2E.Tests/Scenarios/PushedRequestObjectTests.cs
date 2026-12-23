// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A request object pushed to the server is used once a code is issued for it, as pushed parameters are
/// (RFC 9126 section 7.3).
/// </summary>
public class PushedRequestObjectTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    [Fact]
    public async Task A_pushed_request_object_yields_one_code()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignRequestAsync(client, discovery, CodeRequestParameters());
        var pushed = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [ClientRequest.Parameters.ClientSecret] = signed.ClientSecret,
            [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
        });
        var query = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [AuthorizationRequest.Parameters.RequestUri] =
                pushed[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>(),
        };

        Assert.NotEmpty(await AuthorizeAndExtractCodeAsync(client, discovery, query));

        using var second = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
    }
}
