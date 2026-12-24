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
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

/// <summary>
/// An update is judged against the registration it is authenticated for and built from it.
/// </summary>
public class UpdateClientRequestValidatorTests
{
    private const string ClientId = "client";
    private const string StoredSector = "client.example.com";

    [Theory]
    [InlineData("other.example.com")]
    [InlineData(null)]
    public async Task AnUpdateDerivingAnotherSector_IsRefused(string? derivedSector)
    {
        var result = await UpdatePairwiseAsync(derivedSector);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task AnUpdateKeepingTheSector_IsAccepted()
    {
        var result = await UpdatePairwiseAsync(StoredSector);

        Assert.True(result.TryGetSuccess(out _));
    }

    private static async Task<Result<ValidUpdateClientRequest, OidcError>> UpdatePairwiseAsync(string? derivedSector)
    {
        var stored = new ClientInfo(ClientId) { SubjectType = SubjectTypes.Pairwise, SectorIdentifier = StoredSector };

        var clientValidator = new Mock<IClientRequestValidator>();
        clientValidator
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync((ClientRequest request) => new ValidClientRequest(request, stored));

        var registrationValidator = new Mock<IRegisterClientRequestValidator>();
        registrationValidator
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRegistrationRequest>(), stored))
            .ReturnsAsync((ClientRegistrationRequest request, ClientInfo _) =>
                new ValidClientRegistrationRequest(request, derivedSector));

        return await new UpdateClientRequestValidator(clientValidator.Object, registrationValidator.Object)
            .ValidateAsync(new UpdateClientRequest(
                new ClientRequest { ClientId = ClientId },
                new ClientRegistrationRequest { ClientId = ClientId, SubjectType = SubjectTypes.Pairwise }));
    }

    [Fact]
    public async Task AnUpdate_IsJudgedAgainstTheAuthenticatedRegistrationAndBuiltFromIt()
    {
        var authenticated = new ClientInfo(ClientId) { SecurityProfile = ClientSecurityProfile.Fapi2 };
        ClientInfo? judged = null;
        var pipeline = new Mock<IClientRegistrationContextValidator>();
        pipeline
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRegistrationValidationContext>()))
            .Callback((ClientRegistrationValidationContext context) => judged = context.StoredClient)
            .ReturnsAsync((OidcError?)null);

        var result = await UpdateAsync(authenticated, new UpdateClientRegistrationValidator(pipeline.Object));

        Assert.True(result.TryGetSuccess(out var valid));
        Assert.Same(authenticated, judged);
        Assert.Same(authenticated, valid.ClientInfo);
    }

    /// <summary>
    /// A metadata validator of the host's own that takes the metadata alone is asked for it.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AMetadataValidatorOfTheHost_DecidesTheUpdate(bool accepts)
    {
        var authenticated = new ClientInfo(ClientId);

        var result = await UpdateAsync(authenticated, new HostValidator(accepts));

        Assert.Equal(accepts, result.TryGetSuccess(out var valid));
        if (accepts)
            Assert.Same(authenticated, valid!.ClientInfo);
    }

    private sealed class HostValidator(bool accepts) : IRegisterClientRequestValidator
    {
        public Task<Result<ValidClientRegistrationRequest, OidcError>> ValidateAsync(ClientRegistrationRequest request)
            => Task.FromResult<Result<ValidClientRegistrationRequest, OidcError>>(accepts
                ? new ValidClientRegistrationRequest(request, null)
                : new OidcError(ErrorCodes.InvalidClientMetadata, "refused by the host"));
    }

    // RFC 7592 section 2.2: the client_id of the update is the one of the client the request is authenticated for
    [Fact]
    public async Task AnUpdateNamingAnotherClient_IsRefused()
    {
        var result = await UpdateAsync(new ClientInfo("another"), new HostValidator(accepts: true));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    private static async Task<Result<ValidUpdateClientRequest, OidcError>> UpdateAsync(
        ClientInfo authenticated, IRegisterClientRequestValidator metadataValidator)
    {
        var clientValidator = new Mock<IClientRequestValidator>();
        clientValidator
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync((ClientRequest request) => new ValidClientRequest(request, authenticated));

        return await new UpdateClientRequestValidator(clientValidator.Object, metadataValidator)
            .ValidateAsync(new UpdateClientRequest(
                new ClientRequest { ClientId = ClientId },
                new ClientRegistrationRequest { ClientId = ClientId }));
    }

    // A client stored with a redirect URI on one host and the keys of its polling on another has its sector from the
    // first. Its update is judged by the rules of a registration, and keeps that sector through a sector document on
    // that host.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnUpdateOfAClientWithURIsOnTwoHosts_KeepsItsSectorOnlyThroughADocument(bool withDocument)
    {
        var document = new Uri("https://app.example.com/sector.json");
        var redirect = new Uri("https://app.example.com/cb");
        var keys = new Uri("https://keys.example.com/jwks");
        var stored = new ClientInfo(ClientId)
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "app.example.com",
        };

        var fetcher = new Mock<ISecureHttpFetcher>(MockBehavior.Strict);
        fetcher
            .Setup(f => f.FetchAsync<Uri[]>(document))
            .ReturnsAsync((Result<Uri[], OidcError>)new[] { redirect, keys });
        var clientValidator = new Mock<IClientRequestValidator>();
        clientValidator
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync((ClientRequest request) => new ValidClientRequest(request, stored));
        var validator = new UpdateClientRequestValidator(
            clientValidator.Object,
            new UpdateClientRegistrationValidator(new SubjectTypeValidator(
                Mock.Of<ILogger<SubjectTypeValidator>>(), fetcher.Object)));

        var result = await validator.ValidateAsync(new UpdateClientRequest(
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
            }));

        Assert.Equal(withDocument, result.TryGetSuccess(out _));
        if (result.TryGetFailure(out var error))
            Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }
}
