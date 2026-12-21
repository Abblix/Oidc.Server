// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

public class UpdateClientRequestValidatorTests
{
    private const string ClientId = "client";
    private const string StoredSector = "client.example.com";

    [Theory]
    [InlineData("other.example.com")]
    [InlineData(null)]
    public async Task AnUpdateDerivingAnotherSector_IsRefused(string? derivedSector)
    {
        var result = await Validator(derivedSector).ValidateAsync(SingleIssuer.Tenant, Update());

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task AnUpdateKeepingTheSector_IsAccepted()
    {
        var result = await Validator(StoredSector).ValidateAsync(SingleIssuer.Tenant, Update());

        Assert.True(result.TryGetSuccess(out _));
    }

    // RFC 7592 section 2.2: client_id "MUST be the same as its currently issued client identifier", and an
    // invalid field is answered with the RFC 7591 section 3.2.2 errors, which give a request as such no code.
    [Theory]
    [InlineData("another-client")]
    [InlineData(null)]
    public async Task AnUpdateNamingAnotherClientId_IsInvalidClientMetadata(string? bodyClientId)
    {
        var update = new UpdateClientRequest(
            new ClientRequest { ClientId = ClientId },
            new ClientRegistrationRequest { ClientId = bodyClientId! });

        var result = await Validator(StoredSector).ValidateAsync(SingleIssuer.Tenant, update);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    // Judged on the authenticated registration, so a host change meanwhile cannot have the update judged under one
    // security profile and stored under another.
    [Fact]
    public async Task AnUpdate_IsJudgedOnTheRegistrationItWasAuthenticatedAgainst()
    {
        ClientRegistrationValidationContext? judged = null;

        var result = await Validator(StoredSector, context => judged = context)
            .ValidateAsync(SingleIssuer.Tenant, Update());

        Assert.True(result.TryGetSuccess(out var valid));
        Assert.Equal(DynamicClientOperation.Update, judged?.Operation);
        Assert.Same(valid.Client.ClientInfo, judged?.StoredClient);
    }

    // The update is built from the metadata as the pipeline leaves it, values a step completes included.
    [Fact]
    public async Task AnUpdate_CarriesTheMetadataAsThePipelineLeftIt()
    {
        var result = await Validator(
                StoredSector,
                context => context.Request = context.Request with { ClientName = "completed-by-the-pipeline" })
            .ValidateAsync(SingleIssuer.Tenant, Update());

        Assert.True(result.TryGetSuccess(out var valid));
        Assert.Equal("completed-by-the-pipeline", valid.RegistrationRequest.ClientName);
    }

    // A client stored with a redirect URI on one host and the keys of its polling on another has its sector from the
    // first. Its update is judged by the rules of a registration, and keeps that sector, which every identifier it
    // issued was sealed under, through a sector document on that host.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnUpdateOfAClientWithURIsOnTwoHosts_KeepsItsSectorOnlyThroughADocument(bool withDocument)
    {
        var document = new Uri("https://app.example.com/sector.json");
        var redirect = new Uri("https://app.example.com/cb");
        var keys = new Uri("https://keys.example.com/jwks");
        var stored = new RegisteredClient(
            new ClientInfo(ClientId) { SectorIdentifier = "app.example.com" }, "token-id");

        var fetcher = new Mock<ISecureHttpFetcher>(MockBehavior.Strict);
        fetcher
            .Setup(f => f.FetchAsync<Uri[]>(document))
            .ReturnsAsync((Result<Uri[], OidcError>)new[] { redirect, keys });
        var clientValidator = new Mock<IClientRequestValidator>();
        clientValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientRequest>()))
            .ReturnsAsync((TenantDefinition _, ClientRequest request) => new ValidClientRequest(request, stored));
        var validator = new UpdateClientRequestValidator(
            clientValidator.Object,
            new SubjectTypeValidator(
                Mock.Of<ILogger<SubjectTypeValidator>>(),
                fetcher.Object,
                new FixedSubjectTypeConverter(new SubjectTypeConverter(
                    new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) }))));

        var update = new UpdateClientRequest(
            new ClientRequest { ClientId = ClientId },
            new ClientRegistrationRequest
            {
                ClientId = ClientId,
                SubjectType = SubjectTypes.Pairwise,
                GrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.Ciba],
                RedirectUris = [redirect],
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
                JwksUri = keys,
                TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
                SectorIdentifierUri = withDocument ? document : null,
            });

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, update);

        Assert.Equal(withDocument, result.TryGetSuccess(out _));
        if (result.TryGetFailure(out var error))
            Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    private static UpdateClientRequest Update()
        => new(new ClientRequest { ClientId = ClientId }, new ClientRegistrationRequest { ClientId = ClientId });

    private static UpdateClientRequestValidator Validator(
        string? derivedSector,
        Action<ClientRegistrationValidationContext>? onJudged = null)
    {
        var stored = new RegisteredClient(new ClientInfo(ClientId) { SectorIdentifier = StoredSector }, "token-id");

        var clientValidator = new Mock<IClientRequestValidator>();
        clientValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientRequest>()))
            .ReturnsAsync((TenantDefinition _, ClientRequest request) => new ValidClientRequest(request, stored));

        var registrationValidator = new Mock<IClientRegistrationContextValidator>();
        registrationValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientRegistrationValidationContext>()))
            .Callback((TenantDefinition _, ClientRegistrationValidationContext context) =>
            {
                context.SectorIdentifier = derivedSector;
                onJudged?.Invoke(context);
            })
            .ReturnsAsync((OidcError?)null);

        return new UpdateClientRequestValidator(clientValidator.Object, registrationValidator.Object);
    }
}
