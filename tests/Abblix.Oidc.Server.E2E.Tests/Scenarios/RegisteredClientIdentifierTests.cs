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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// RFC 9700 section 4.15.1: dynamic registration assigns every client_id unless the host accepts proposals.
/// </summary>
public class RegisteredClientIdentifierTests(TestFactory factory) : TestBase(factory)
{
    private const string ProposedClientId = "e2e-subject";

    [Fact]
    public async Task AProposedClientId_IsReplacedByOneTheServerAssigns()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var registered = await RegisterClientAsync(client, discovery, Proposing(ProposedClientId));

        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();
        Assert.NotEmpty(clientId);
        Assert.NotEqual(ProposedClientId, clientId);
    }

    /// <summary>
    /// The proposal is ignored rather than judged, so one naming a client the server already holds is not refused.
    /// </summary>
    [Fact]
    public async Task AProposedClientIdAnotherClientHolds_IsIgnoredRatherThanRefused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var registered = await RegisterClientAsync(client, discovery, Proposing(TestConstants.ConfidentialClientId));

        Assert.NotEqual(
            TestConstants.ConfidentialClientId, registered[ResponseMembers.ClientId]!.GetValue<string>());
    }

    // RFC 6749 appendix A.1: client-id = *VSCHAR, printable ASCII with the space
    [Theory]
    [InlineData("app7\nname")]
    [InlineData("app7\rname")]
    [InlineData("app7\tname")]
    [InlineData("app7\0name")]
    [InlineData("app7\u001fname")]
    [InlineData("app7\u007fname")]
    [InlineData("app7\u0085name")]
    [InlineData("app7\u2028name")]
    [InlineData("app7\u00e9name")]
    public async Task AProposedClientIdOutsidePrintableAscii_IsRefusedWithoutBeingRepeated(string clientId)
    {
        using var host = HostAccepting(proposals: true);
        var (client, discovery) = await EndpointsAsync(host);

        using var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, Proposing(clientId), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, body!["error"]!.GetValue<string>());
        Assert.DoesNotContain("app7", body["error_description"]!.GetValue<string>(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("with space")]
    [InlineData("!punctuation:/?#%~")]
    public async Task AProposedClientIdOfPrintableAscii_IsAccepted(string clientId)
    {
        using var host = HostAccepting(proposals: true);
        var (client, discovery) = await EndpointsAsync(host);

        var registered = await RegisterClientAsync(client, discovery, Proposing(clientId));

        Assert.Equal(clientId, registered[ResponseMembers.ClientId]!.GetValue<string>());
    }

    [Fact]
    public async Task AProposalTheHostDoesNotAccept_IsIgnoredWhateverItsCharacters()
    {
        using var host = HostAccepting(proposals: false);
        var (client, discovery) = await EndpointsAsync(host);

        var registered = await RegisterClientAsync(client, discovery, Proposing("line\nbreak"));

        Assert.NotEmpty(registered[ResponseMembers.ClientId]!.GetValue<string>());
    }

    [Fact]
    public async Task AHostAcceptingProposals_RegistersTheClientUnderTheProposedClientId()
    {
        await using var host = HostAccepting(proposals: true);
        var (client, discovery) = await EndpointsAsync(host);

        var registered = await RegisterClientAsync(client, discovery, Proposing(ProposedClientId));

        Assert.Equal(ProposedClientId, registered[ResponseMembers.ClientId]!.GetValue<string>());
    }

    /// <summary>
    /// A host may validate registrations itself and hand on the request it was given.
    /// </summary>
    [Fact]
    public async Task AHostValidatingRegistrationsItself_DoesNotRegisterTheClientUnderAProposedClientId()
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.Replace(ServiceDescriptor
                .Scoped<IRegisterClientRequestValidator, HostRegistrationValidator>())));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        var registered = await RegisterClientAsync(client, discovery, Proposing(TestConstants.ConfidentialClientId));

        Assert.NotEqual(
            TestConstants.ConfidentialClientId, registered[ResponseMembers.ClientId]!.GetValue<string>());
    }

    private sealed class HostRegistrationValidator(IClientRegistrationContextValidator validator)
        : IRegisterClientRequestValidator
    {
        public async Task<Result<ValidClientRegistrationRequest, OidcError>> ValidateAsync(
            ClientRegistrationRequest request)
        {
            var context = new ClientRegistrationValidationContext(request);
            var error = await validator.ValidateAsync(context);
            if (error is not null)
                return error;

            return new ValidClientRegistrationRequest(request, context.SectorIdentifier);
        }
    }

    private WebApplicationFactory<Program> HostAccepting(bool proposals)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
                options.NewClientOptions = options.NewClientOptions with { AcceptProposedClientId = proposals })));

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

    private static JsonObject Proposing(string clientId) => new()
    {
        [RequestMembers.ClientId] = clientId,
        [RequestMembers.ClientName] = "client proposing its client_id",
        [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
        [RequestMembers.ResponseTypes] = new JsonArray(),
        [RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
    };
}
