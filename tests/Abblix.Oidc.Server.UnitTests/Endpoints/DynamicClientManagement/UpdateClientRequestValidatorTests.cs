// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

/// <summary>
/// An update is built from the copy of the client its metadata was judged against.
/// </summary>
public class UpdateClientRequestValidatorTests
{
    private const string ClientId = "client";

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
}
