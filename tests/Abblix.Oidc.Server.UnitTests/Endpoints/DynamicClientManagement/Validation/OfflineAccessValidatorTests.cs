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
using Abblix.Oidc.Server.Common;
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
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

// Waiving prompt=consent is the host's statement about a client, so a client may not ask for that itself
public class OfflineAccessValidatorTests
{
    private const string ClientId = "registered-client";

    private sealed class Subject(OfflineAccessValidator validator, OfflineAccess? existing)
    {
        public Task<OidcError?> ValidateAsync(TenantDefinition tenant, ClientRegistrationValidationContext context)
        {
            if (existing is { } offlineAccess)
                context.StoredClient = new ClientInfo(ClientId) { OfflineAccess = offlineAccess };

            return validator.ValidateAsync(tenant, context);
        }
    }

    private static Subject Validator(OfflineAccess? existing, OfflineAccess? granted = null)
    {
        var settings = new OidcOptions
        {
            NewClientOptions = granted is { } host ? new NewClientOptions { OfflineAccess = host } : new NewClientOptions(),
        };
        return new(
            new OfflineAccessValidator(Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == settings)),
            existing);
    }

    private static ClientRegistrationValidationContext Context(
        OfflineAccess offlineAccess,
        DynamicClientOperation operation = DynamicClientOperation.Register)
        => new(new ClientRegistrationRequest
        {
            ClientId = ClientId,
            RedirectUris = [TestConstants.DefaultRedirectUri],
            OfflineAccess = offlineAccess,
        })
        {
            Operation = operation,
        };

    [Theory]
    [InlineData(OfflineAccess.Disabled, null)]
    [InlineData(OfflineAccess.ConsentRequired, null)]
    [InlineData(OfflineAccess.Allowed, ErrorCodes.InvalidClientMetadata)]
    [InlineData((OfflineAccess)7, ErrorCodes.InvalidClientMetadata)]
    public async Task ARegistration_IsRefusedOfflineAccessWithoutConsentPromptOrAnUnnamedValue(
        OfflineAccess offlineAccess, string? error)
    {
        var result = await Validator(existing: null).ValidateAsync(SingleIssuer.Tenant, Context(offlineAccess));

        Assert.Equal(error, result?.Error);
    }

    // RFC 7592 section 2.2: an update carries the metadata as the server returned it, so a client the host allowed
    // sends allowed back and keeps it, while another cannot raise itself to it
    [Theory]
    [InlineData(OfflineAccess.Allowed, null)]
    [InlineData(OfflineAccess.ConsentRequired, ErrorCodes.InvalidClientMetadata)]
    [InlineData(OfflineAccess.Disabled, ErrorCodes.InvalidClientMetadata)]
    public async Task AnUpdate_KeepsAllowedOnlyForAClientAlreadyAllowed(OfflineAccess existing, string? error)
    {
        var result = await Validator(existing).ValidateAsync(SingleIssuer.Tenant, Context(OfflineAccess.Allowed, DynamicClientOperation.Update));

        Assert.Equal(error, result?.Error);
    }

    // The host allowed it to a client that authenticates, so one that no longer does asks as a new client asks
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.None, OfflineAccess.ConsentRequired, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.None, OfflineAccess.Allowed, null)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.PrivateKeyJwt, OfflineAccess.ConsentRequired, null)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.None, OfflineAccess.ConsentRequired, null)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.PrivateKeyJwt, OfflineAccess.ConsentRequired, null)]
    public async Task AnUpdate_KeepsAllowedUnlessItMakesTheClientPublic(
        string storedMethod, string method, OfflineAccess granted, string? error)
    {
        var settings = new OidcOptions { NewClientOptions = new NewClientOptions { OfflineAccess = granted } };
        var validator = new OfflineAccessValidator(
            Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == settings));
        var context = Context(OfflineAccess.Allowed, DynamicClientOperation.Update);
        context.Request = context.Request with { TokenEndpointAuthMethod = method };
        context.StoredClient = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = storedMethod,
            OfflineAccess = OfflineAccess.Allowed,
        };

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(error, result?.Error);
    }

    // A host may register the validator by its type, which must still give it the server's settings
    [Theory]
    [InlineData(true, null)]
    [InlineData(false, ErrorCodes.InvalidClientMetadata)]
    public async Task AValidatorActivatedByType_ReadsTheOfflineAccessOfTheServersSettings(
        bool hostAllows, string? error)
    {
        var services = new ServiceCollection();
        services.Configure<OidcOptions>(options => options.NewClientOptions = new NewClientOptions
        {
            OfflineAccess = hostAllows ? OfflineAccess.Allowed : OfflineAccess.ConsentRequired,
        });
        services.AddSingleton<IClientRegistrationContextValidator, OfflineAccessValidator>();
        using var provider = services.BuildServiceProvider();

        var validator = provider.GetRequiredService<IClientRegistrationContextValidator>();
        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context(OfflineAccess.Allowed));

        Assert.Equal(error, result?.Error);
    }

    [Theory]
    [InlineData(OfflineAccess.Allowed, OfflineAccess.Allowed, null)]
    [InlineData(OfflineAccess.Allowed, OfflineAccess.ConsentRequired, null)]
    [InlineData(OfflineAccess.Allowed, OfflineAccess.Disabled, null)]
    [InlineData(OfflineAccess.ConsentRequired, OfflineAccess.Allowed, ErrorCodes.InvalidClientMetadata)]
    [InlineData(OfflineAccess.Disabled, OfflineAccess.ConsentRequired, ErrorCodes.InvalidClientMetadata)]
    [InlineData(OfflineAccess.Disabled, OfflineAccess.Allowed, ErrorCodes.InvalidClientMetadata)]
    [InlineData(OfflineAccess.Disabled, OfflineAccess.Disabled, null)]
    public async Task ARegistration_MayAskForTheHostsGrantOrLess(OfflineAccess granted, OfflineAccess asked, string? error)
    {
        var result = await Validator(existing: null, granted).ValidateAsync(SingleIssuer.Tenant, Context(asked));

        Assert.Equal(error, result?.Error);
    }

    // Such a registration gets what the host grants, so there is nothing to refuse
    [Theory]
    [InlineData(OfflineAccess.Disabled)]
    [InlineData(OfflineAccess.ConsentRequired)]
    [InlineData(OfflineAccess.Allowed)]
    public async Task ARegistrationStatingNoOfflineAccess_IsNotRefused(OfflineAccess granted)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            ClientId = ClientId,
            RedirectUris = [TestConstants.DefaultRedirectUri],
        });

        var result = await Validator(existing: null, granted).ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Theory]
    [InlineData(OfflineAccess.ConsentRequired, OfflineAccess.ConsentRequired, null)]
    [InlineData(OfflineAccess.Disabled, OfflineAccess.ConsentRequired, ErrorCodes.InvalidClientMetadata)]
    [InlineData(OfflineAccess.Allowed, OfflineAccess.ConsentRequired, null)]
    public async Task AnUpdate_UnderAHostGrantingNothing_KeepsWhatTheClientHas(
        OfflineAccess existing, OfflineAccess asked, string? error)
    {
        var result = await Validator(existing, granted: OfflineAccess.Disabled)
            .ValidateAsync(SingleIssuer.Tenant, Context(asked, DynamicClientOperation.Update));

        Assert.Equal(error, result?.Error);
    }

    [Theory]
    [InlineData("disabled", OfflineAccess.Disabled)]
    [InlineData("consent_required", OfflineAccess.ConsentRequired)]
    [InlineData("allowed", OfflineAccess.Allowed)]
    [InlineData(null, OfflineAccess.ConsentRequired)]
    public void OfflineAccess_IsReadByItsRegistrationName(string? name, OfflineAccess expected)
        => Assert.Equal(expected, Read(name)?.OfflineAccess);

    // A silent request is told apart from one stating consent_required, so the host's grant reaches only the former
    [Theory]
    [InlineData("consent_required", OfflineAccess.ConsentRequired)]
    [InlineData(null, null)]
    public void OfflineAccess_IsStatedOnlyWhenSent(string? name, OfflineAccess? expected)
        => Assert.Equal(expected, Read(name)?.StatedOfflineAccess);

    [Fact]
    public void OfflineAccess_OfAnUnknownName_IsNotRead()
        => Assert.Throws<JsonException>(() => Read("always"));

    private static ClientRegistrationRequest? Read(string? offlineAccess)
    {
        var json = new JsonObject();
        if (offlineAccess != null)
            json[ClientRegistrationRequest.Parameters.OfflineAccess] = offlineAccess;

        return json.Deserialize<ClientRegistrationRequest>();
    }
}
