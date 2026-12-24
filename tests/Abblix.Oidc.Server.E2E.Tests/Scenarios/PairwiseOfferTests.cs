// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 section 8: a server names the subject types it supports in subject_types_supported
public class PairwiseOfferTests(TestFactory factory) : TestBase(factory)
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Pairwise_is_offered_and_registered_only_with_the_key_to_seal_it(bool holdsAKey)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            if (holdsAKey)
            {
                services.AddPairwiseSubjectIdentifiers(
                    new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
            }
        }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

        var document = await client.GetFromJsonAsync<JsonObject>(
            "/.well-known/openid-configuration", TestContext.Current.CancellationToken);
        var offered = document![ConfigurationResponse.Parameters.SubjectTypesSupported]!.AsArray()
            .Select(type => type!.GetValue<string>());
        Assert.Equal(
            holdsAKey ? new[] { SubjectTypes.Public, SubjectTypes.Pairwise } : [SubjectTypes.Public], offered);

        var discovery = await FetchDiscoveryAsync(client);
        using var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint,
            new JsonObject
            {
                [ClientRegistrationRequest.Parameters.RedirectUris] = new JsonArray("https://client.example.com/callback"),
                [ClientRegistrationRequest.Parameters.SubjectType] = SubjectTypes.Pairwise,
            },
            TestContext.Current.CancellationToken);

        Assert.Equal(holdsAKey ? HttpStatusCode.Created : HttpStatusCode.BadRequest, response.StatusCode);
        if (!holdsAKey)
        {
            var body = await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken);
            Assert.Equal(ErrorCodes.InvalidClientMetadata, body!["error"]!.GetValue<string>());
        }
    }
}
