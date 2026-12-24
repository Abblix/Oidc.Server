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
/// An update is built from the copy of the client its metadata was judged against.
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
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRegistrationRequest>()))
            .ReturnsAsync((ClientRegistrationRequest request) =>
                new ValidClientRegistrationRequest(request, derivedSector) { StoredClient = stored });

        return await new UpdateClientRequestValidator(clientValidator.Object, registrationValidator.Object)
            .ValidateAsync(new UpdateClientRequest(
                new ClientRequest { ClientId = ClientId },
                new ClientRegistrationRequest { ClientId = ClientId, SubjectType = SubjectTypes.Pairwise }));
    }

    /// <summary>
    /// A metadata validator of the host's own that hands no copy back leaves the authenticated client to build from.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnUpdate_IsBuiltFromTheCopyItsMetadataWasJudgedAgainst(bool handsCopyBack)
    {
        var authenticated = new ClientInfo(ClientId);
        var judged = new ClientInfo(ClientId) { SecurityProfile = ClientSecurityProfile.Fapi2 };

        var clientValidator = new Mock<IClientRequestValidator>();
        clientValidator
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync((ClientRequest request) => new ValidClientRequest(request, authenticated));

        var registrationValidator = new Mock<IRegisterClientRequestValidator>();
        registrationValidator
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRegistrationRequest>()))
            .ReturnsAsync((ClientRegistrationRequest request) =>
                new ValidClientRegistrationRequest(request, null) { StoredClient = handsCopyBack ? judged : null });

        var result = await new UpdateClientRequestValidator(clientValidator.Object, registrationValidator.Object)
            .ValidateAsync(new UpdateClientRequest(
                new ClientRequest { ClientId = ClientId },
                new ClientRegistrationRequest { ClientId = ClientId }));

        Assert.True(result.TryGetSuccess(out var valid));
        Assert.Same(handsCopyBack ? judged : authenticated, valid.ClientInfo);
    }

    /// <summary>
    /// The update metadata validator hands back the stored client the pipeline judged the metadata against.
    /// </summary>
    [Fact]
    public async Task TheUpdateMetadataValidator_HandsBackTheClientThePipelineJudged()
    {
        var judged = new ClientInfo(ClientId);
        var pipeline = new Mock<IClientRegistrationContextValidator>();
        pipeline
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRegistrationValidationContext>()))
            .Callback((ClientRegistrationValidationContext context) => context.StoredClient = judged)
            .ReturnsAsync((OidcError?)null);

        var result = await new UpdateClientRegistrationValidator(pipeline.Object)
            .ValidateAsync(new ClientRegistrationRequest { ClientId = ClientId });

        Assert.True(result.TryGetSuccess(out var valid));
        Assert.Same(judged, valid.StoredClient);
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
