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
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

// OpenID Connect Core 1.0 section 8 defines pairwise subject identifiers
public class SubjectTypeValidatorTests
{
    private readonly Mock<ISecureHttpFetcher> _secureHttpFetcher;
    private readonly Mock<ILogger<SubjectTypeValidator>> _logger;
    private readonly SubjectTypeValidator _validator;

    public SubjectTypeValidatorTests()
    {
        _secureHttpFetcher = new Mock<ISecureHttpFetcher>(MockBehavior.Strict);
        _logger = new Mock<ILogger<SubjectTypeValidator>>();
        _validator = new SubjectTypeValidator(_logger.Object, _secureHttpFetcher.Object, new FixedSubjectTypeConverter(PairwiseKeyed));
    }

    // Holds a pairwise key, so a pairwise registration reaches the sector checks
    private static readonly SubjectTypeConverter PairwiseKeyed =
        new(new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });

    // The pairwise key is the tenant's own: a client registered at a tenant holding none would fail every token
    // request
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task APairwiseRegistration_IsAcceptedOnlyAtATenantHoldingAKey(bool tenantHoldsAKey)
    {
        var validator = new SubjectTypeValidator(_logger.Object, _secureHttpFetcher.Object, SingleIssuer.SubjectTypes());
        var tenant = new TestIssuer
        {
            PairwiseSubject = tenantHoldsAKey
                ? new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) }
                : null,
        }.ToTenant();
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            SubjectType = SubjectTypes.Pairwise,
            RedirectUris = [new Uri("https://client.example.com/callback")],
        });

        var error = await validator.ValidateAsync(tenant, context);

        Assert.Equal(tenantHoldsAKey ? null : ErrorCodes.InvalidClientMetadata, error?.Error);
    }

    // A grant needing no redirection registers no redirect URI, which the redirect URI validator permits, so an
    // absent and an empty list must both be refused here
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidateAsync_WithPairwiseAndNoRedirectUris_ShouldReturnError(bool nullRatherThanEmpty)
    {
        var context = CreateContext(nullRatherThanEmpty ? null! : [], SubjectTypes.Pairwise);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    private ClientRegistrationValidationContext CreateContext(
        Uri[] redirectUris,
        string? subjectType = SubjectTypes.Public,
        Uri? sectorIdentifierUri = null,
        string? deliveryMode = null,
        Uri? notificationEndpoint = null,
        Uri? jwksUri = null)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = redirectUris,
            SubjectType = subjectType,
            SectorIdentifierUri = sectorIdentifierUri,
            BackChannelTokenDeliveryMode = deliveryMode,
            BackChannelClientNotificationEndpoint = notificationEndpoint,
            JwksUri = jwksUri
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithPublicSubjectType_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            subjectType: SubjectTypes.Public);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PairwiseWithSameHost_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris:
            [
                new Uri("https://example.com/callback1"),
                new Uri("https://example.com/callback2")
            ],
            subjectType: SubjectTypes.Pairwise);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal("example.com", context.SectorIdentifier);
    }

    // OpenID Connect Core 1.0 section 8.1: without sector_identifier_uri the redirect URIs must share one host
    [Fact]
    public async Task ValidateAsync_PairwiseWithDifferentHosts_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris:
            [
                TestConstants.DefaultRedirectUri,
                new Uri("https://other.com/callback")
            ],
            subjectType: SubjectTypes.Pairwise);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("different hosts", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_PairwiseWithHttpRedirectUri_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [new Uri("http://example.com/callback")],
            subjectType: SubjectTypes.Pairwise);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("https", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_PairwiseWithValidSectorIdentifierUri_ShouldReturnNull()
    {
        var sectorUri = new Uri("https://example.com/sector.json");
        var redirectUris = new[]
        {
            new Uri("https://app1.example.com/callback"),
            new Uri("https://app2.example.com/callback")
        };

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(redirectUris));

        var context = CreateContext(
            redirectUris: redirectUris,
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal("example.com", context.SectorIdentifier);
    }

    [Fact]
    public async Task ValidateAsync_SectorIdentifierUriWithHttp_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: new Uri("http://example.com/sector.json"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("https", result.ErrorDescription);
        Assert.Contains("sector_identifier_uri", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_SectorContentWithHttpUri_ShouldReturnError()
    {
        var sectorUri = new Uri("https://example.com/sector.json");
        var sectorContent = new[]
        {
            TestConstants.DefaultRedirectUri,
            new Uri("http://example.com/callback2")
        };

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(sectorContent));

        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("https", result.ErrorDescription);
    }

    // OpenID Connect Core 1.0 section 8.1 lets several clients of a sector share one document, so extra entries pass
    [Fact]
    public async Task ValidateAsync_SectorContentWithExtraUris_ShouldReturnNull()
    {
        var sectorUri = new Uri("https://example.com/sector.json");
        var sectorContent = new[]
        {
            TestConstants.DefaultRedirectUri,
            new Uri("https://example.com/another-clients-callback")
        };

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(sectorContent));

        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal("example.com", context.SectorIdentifier);
    }

    // OpenID Connect Core 1.0 section 8.1: every registered redirect URI must be in the document, or a client could
    // claim a sector it does not belong to
    [Fact]
    public async Task ValidateAsync_RegisteredUriMissingFromSectorContent_ShouldReturnError()
    {
        var sectorUri = new Uri("https://example.com/sector.json");
        var sectorContent = new[] { new Uri("https://example.com/listed-callback") };

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(sectorContent));

        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_SectorUriFetchFails_ShouldReturnError()
    {
        var sectorUri = new Uri("https://example.com/sector.json");
        var fetchError = new OidcError(ErrorCodes.InvalidRequest, "Failed to fetch");

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(fetchError));

        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Same(fetchError, result);
    }

    [Fact]
    public async Task ValidateAsync_PairwiseSingleUri_ShouldSetSectorIdentifier()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://app.example.com/callback")],
            subjectType: SubjectTypes.Pairwise);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal("app.example.com", context.SectorIdentifier);
    }

    [Fact]
    public async Task ValidateAsync_WithSectorUri_ShouldSetSectorIdentifierFromUriHost()
    {
        var sectorUri = new Uri("https://sector.example.com/sector.json");
        var redirectUris = new[] { new Uri("https://app.example.com/callback") };

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(redirectUris));

        var context = CreateContext(
            redirectUris: redirectUris,
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal("sector.example.com", context.SectorIdentifier);
    }
    // Uri.Scheme throws on a relative URI, and [AbsoluteUri] is honored by the form binder, not the JSON
    // deserializer, so a relative value reaching this validator must be refused rather than faulting
    [Fact]
    public async Task ValidateAsync_ARelativeRedirectUri_IsRefusedRatherThanFaulting()
    {
        var context = CreateContext(
            redirectUris: [new Uri("/cb", UriKind.Relative)],
            subjectType: SubjectTypes.Pairwise);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, Assert.IsType<OidcError>(result).Error);
        Assert.Null(context.SectorIdentifier);
    }

    // The control for ValidateAsync_ARelativeRedirectUri_IsRefusedRatherThanFaulting.
    [Fact]
    public async Task ValidateAsync_AnAbsoluteHttpsRedirectUri_StillGivesItsHost()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://app.example.com/cb")],
            subjectType: SubjectTypes.Pairwise);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.Equal("app.example.com", context.SectorIdentifier);
    }

    // CIBA Core 1.0 section 4: jwks_uri (poll, ping) or backchannel_client_notification_endpoint (push) replaces
    // redirect_uri in the sector document; unchecked, it would give a client identifiers of another host's sector
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Push, true, false)]
    [InlineData(BackchannelTokenDeliveryModes.Push, false, true)]
    [InlineData(BackchannelTokenDeliveryModes.Poll, true, false)]
    [InlineData(BackchannelTokenDeliveryModes.Poll, false, true)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, true, false)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, false, true)]
    public async Task ValidateAsync_CibaSectorDocument_MustListTheUriTheModeNames(
        string deliveryMode, bool listedInDocument, bool expectError)
    {
        var sectorUri = new Uri("https://sector.example.com/sector.json");
        var modeUri = new Uri($"https://client.example.com/{deliveryMode}");

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(listedInDocument
                ? new[] { modeUri }
                : new[] { new Uri("https://client.example.com/something-else") }));

        var isPush = deliveryMode == BackchannelTokenDeliveryModes.Push;
        var context = CreateContext(
            redirectUris: [],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri,
            deliveryMode: deliveryMode,
            notificationEndpoint: isPush ? modeUri : null,
            jwksUri: isPush ? null : modeUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        if (expectError)
        {
            Assert.NotNull(result);
            Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        }
        else
        {
            Assert.Null(result);
            Assert.Equal("sector.example.com", context.SectorIdentifier);
        }
    }

    // The requirement is per delivery mode: a plain pairwise client publishing a jwks_uri, which OpenID Connect
    // Core never requires to be listed, must not be refused
    [Fact]
    public async Task ValidateAsync_PairwiseWithNoDeliveryMode_DoesNotRequireTheCibaUris()
    {
        var sectorUri = new Uri("https://sector.example.com/sector.json");
        var redirectUri = new Uri("https://client.example.com/callback");

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(new[] { redirectUri }));

        var context = CreateContext(
            redirectUris: [redirectUri],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri,
            deliveryMode: null,
            notificationEndpoint: new Uri("https://client.example.com/notify"),
            jwksUri: new Uri("https://client.example.com/jwks"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal("sector.example.com", context.SectorIdentifier);
    }

    // Calling a missing notification endpoint a redirect URI would send the client to the wrong metadata
    [Fact]
    public async Task ValidateAsync_MissingNotificationEndpoint_NamesItInTheMessage()
    {
        var sectorUri = new Uri("https://sector.example.com/sector.json");
        var notificationEndpoint = new Uri("https://client.example.com/notify");

        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(Array.Empty<Uri>()));

        var context = CreateContext(
            redirectUris: [],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri,
            deliveryMode: BackchannelTokenDeliveryModes.Push,
            notificationEndpoint: notificationEndpoint);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains(notificationEndpoint.OriginalString, result.ErrorDescription);
    }
    // CIBA Core 1.0 section 4: jwks_uri stands in for the redirect URI in poll and ping, even though ping also
    // registers a notification endpoint, and the endpoint stands in for it in push
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Push, "notify.example.com")]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "keys.example.com")]
    [InlineData(BackchannelTokenDeliveryModes.Ping, "keys.example.com")]
    public async Task ValidateAsync_CibaWithNoRedirectUri_TakesTheSectorFromTheModesUri(
        string deliveryMode, string expectedSector)
    {
        var context = CreateContext(
            redirectUris: [],
            subjectType: SubjectTypes.Pairwise,
            deliveryMode: deliveryMode,
            notificationEndpoint: new Uri("https://notify.example.com/callback"),
            jwksUri: new Uri("https://keys.example.com/jwks"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(expectedSector, context.SectorIdentifier);
    }

    // CIBA Core 1.0 section 4: the OP "MUST check if a valid jwks_uri is set when the subject_type is pairwise" in
    // poll and ping, so a client with a redirect URI and no jwks_uri should not be accepted either
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll)]
    [InlineData(BackchannelTokenDeliveryModes.Ping)]
    public async Task ValidateAsync_PairwisePollOrPingWithNoUriAtAll_ShouldReturnError(string deliveryMode)
    {
        var context = CreateContext(
            redirectUris: [],
            subjectType: SubjectTypes.Pairwise,
            deliveryMode: deliveryMode,
            notificationEndpoint: new Uri("https://notify.example.com/callback"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // The sector is part of each pairwise identifier, so a redirect URI decides it over the CIBA URIs: moving a
    // client's sector would change every identifier already issued to it
    [Fact]
    public async Task ValidateAsync_CibaClientWithARedirectUri_KeepsTheRedirectUriHost()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://app.example.com/callback")],
            subjectType: SubjectTypes.Pairwise,
            deliveryMode: BackchannelTokenDeliveryModes.Push,
            notificationEndpoint: new Uri("https://notify.example.com/callback"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal("app.example.com", context.SectorIdentifier);
    }

    // The document lists the registered URI too, so only the scheme check can refuse it, and the message is
    // asserted because the subset check answers with the same error code
    [Fact]
    public async Task ValidateAsync_ARelativeUriInTheSectorDocument_IsRefusedRatherThanFaulting()
    {
        var sectorUri = new Uri("https://sector.example.com/uris.json");
        var registered = new Uri("https://app.example.com/cb");
        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(
                new[] { registered, new Uri("/cb", UriKind.Relative) }));

        var context = CreateContext(
            redirectUris: [registered],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        var error = Assert.IsType<OidcError>(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.Contains("sector identifier document", error.ErrorDescription, StringComparison.Ordinal);
    }

    // The control for ValidateAsync_ARelativeUriInTheSectorDocument_IsRefusedRatherThanFaulting.
    [Fact]
    public async Task ValidateAsync_ASectorDocumentOfAbsoluteHttpsUris_Registers()
    {
        var sectorUri = new Uri("https://sector.example.com/uris.json");
        var registered = new Uri("https://app.example.com/cb");
        _secureHttpFetcher
            .Setup(f => f.FetchAsync<Uri[]>(sectorUri))
            .ReturnsAsync((Result<Uri[], OidcError>)(new[] { registered }));

        var context = CreateContext(
            redirectUris: [registered],
            subjectType: SubjectTypes.Pairwise,
            sectorIdentifierUri: sectorUri);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.Equal("sector.example.com", context.SectorIdentifier);
    }

    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Push)]
    [InlineData(BackchannelTokenDeliveryModes.Poll)]
    [InlineData(BackchannelTokenDeliveryModes.Ping)]
    public async Task ValidateAsync_CibaSectorUriOverHttp_ShouldReturnError(string deliveryMode)
    {
        var overHttp = new Uri("http://client.example.com/callback");
        var isPush = deliveryMode == BackchannelTokenDeliveryModes.Push;
        var context = CreateContext(
            redirectUris: [],
            subjectType: SubjectTypes.Pairwise,
            deliveryMode: deliveryMode,
            notificationEndpoint: isPush ? overHttp : null,
            jwksUri: isPush ? null : overHttp);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Null(context.SectorIdentifier);
    }
    // [AbsoluteUri] is honored by the form binder, not the JSON deserializer, and Scheme and Host throw on a
    // relative URI, so a relative CIBA URI must be refused rather than dereferenced
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Push)]
    [InlineData(BackchannelTokenDeliveryModes.Poll)]
    public async Task ValidateAsync_RelativeCibaSectorUri_IsRefusedRatherThanDereferenced(string deliveryMode)
    {
        var relative = new Uri("/jwks", UriKind.Relative);
        var isPush = deliveryMode == BackchannelTokenDeliveryModes.Push;
        var context = CreateContext(
            redirectUris: [],
            subjectType: SubjectTypes.Pairwise,
            deliveryMode: deliveryMode,
            notificationEndpoint: isPush ? relative : null,
            jwksUri: isPush ? null : relative);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Null(context.SectorIdentifier);
    }
}
