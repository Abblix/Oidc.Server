// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

// Offline access is the host's to give, so a client may not ask for more than the host grants
public class OfflineAccessValidatorTests
{
    private const string ClientId = "registered-client";

    private static OfflineAccessValidator Validator(bool granted)
    {
        var settings = new OidcOptions { NewClientOptions = new NewClientOptions { OfflineAccessAllowed = granted } };
        return new(Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == settings));
    }

    private static ClientRegistrationValidationContext Context(
        bool asked, string method = ClientAuthenticationMethods.ClientSecretBasic) => new(new ClientRegistrationRequest
    {
        ClientId = ClientId,
        RedirectUris = [TestConstants.DefaultRedirectUri],
        TokenEndpointAuthMethod = method,
        OfflineAccessAllowed = asked,
    });

    [Theory]
    [InlineData(true, true, null)]
    [InlineData(true, false, null)]
    [InlineData(false, true, ErrorCodes.InvalidClientMetadata)]
    [InlineData(false, false, null)]
    public async Task ARegistration_MayAskForTheHostsGrantOrLess(bool granted, bool asked, string? error)
    {
        var result = await Validator(granted).ValidateAsync(Context(asked));

        Assert.Equal(error, result?.Error);
    }

    // Such a registration gets what the host grants, so there is nothing to refuse
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARegistrationStatingNoOfflineAccess_IsNotRefused(bool granted)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            ClientId = ClientId,
            RedirectUris = [TestConstants.DefaultRedirectUri],
        });

        Assert.Null(await Validator(granted).ValidateAsync(context));
    }

    [Theory]
    [InlineData(true, true, null)]
    [InlineData(false, true, ErrorCodes.InvalidClientMetadata)]
    [InlineData(null, true, ErrorCodes.InvalidClientMetadata)]
    [InlineData(true, false, null)]
    public async Task AnUpdate_UnderAHostGrantingNothing_KeepsWhatTheClientHas(bool? existing, bool asked, string? error)
    {
        var context = Context(asked);
        context.Operation = DynamicClientOperation.Update;
        context.StoredClient = new ClientInfo(ClientId) { OfflineAccessAllowed = existing };

        var result = await Validator(granted: false).ValidateAsync(context);

        Assert.Equal(error, result?.Error);
    }

    // The host allowed it to a client that authenticates, so one that no longer does asks as a new client asks
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.None, false, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.None, true, null)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.PrivateKeyJwt, false, null)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.None, false, null)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.PrivateKeyJwt, false, null)]
    public async Task AnUpdate_KeepsOfflineAccessUnlessItMakesTheClientPublic(
        string storedMethod, string method, bool granted, string? error)
    {
        var context = Context(asked: true, method);
        context.Operation = DynamicClientOperation.Update;
        context.StoredClient = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = storedMethod,
            OfflineAccessAllowed = true,
        };

        var result = await Validator(granted).ValidateAsync(context);

        Assert.Equal(error, result?.Error);
    }

    // A host may register the validator by its type, which must still give it the server's settings
    [Theory]
    [InlineData(true, null)]
    [InlineData(false, ErrorCodes.InvalidClientMetadata)]
    public async Task AValidatorActivatedByType_ReadsTheOfflineAccessOfTheServersSettings(bool hostAllows, string? error)
    {
        var services = new ServiceCollection();
        services.Configure<OidcOptions>(options => options.NewClientOptions.OfflineAccessAllowed = hostAllows);
        services.AddSingleton<IClientRegistrationContextValidator, OfflineAccessValidator>();
        using var provider = services.BuildServiceProvider();

        var validator = provider.GetRequiredService<IClientRegistrationContextValidator>();
        var result = await validator.ValidateAsync(Context(asked: true));

        Assert.Equal(error, result?.Error);
    }

    // A request stating nothing is told apart from one stating true, so the host's grant reaches only the former
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [InlineData(null)]
    public void OfflineAccess_IsStatedOnlyWhenSent(bool? sent)
    {
        var json = new JsonObject();
        if (sent is { } value)
            json[ClientRegistrationRequest.Parameters.OfflineAccessAllowed] = value;

        var request = json.Deserialize<ClientRegistrationRequest>();

        Assert.Equal(sent, request?.StatedOfflineAccessAllowed);
        Assert.Equal(sent ?? true, request?.OfflineAccessAllowed);
    }
}
