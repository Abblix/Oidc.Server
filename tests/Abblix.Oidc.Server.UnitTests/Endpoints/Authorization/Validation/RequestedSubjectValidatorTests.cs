// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Moq;
using System.Text.Json;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Storages.Proto.Mappers;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

// OpenID Connect Core 1.0 section 3.1.2.2 puts a requested sub and id_token_hint under one requirement.
public class RequestedSubjectValidatorTests
{
    private readonly RequestedSubjectValidator _validator = new();

    private static AuthorizationValidationContext Context(string? claimsJson, bool throughTheStore = false)
    {
        var claims = claimsJson is null
            ? null
            : JsonSerializer.Deserialize<RequestedClaims>(claimsJson);

        if (throughTheStore && claims is not null)
            claims = RequestedClaimsMapper.FromProto(claims.ToProto());

        return new AuthorizationValidationContext(
            new AuthorizationRequest
            {
                ClientId = TestConstants.DefaultClientId,
                ResponseType = [ResponseTypes.Code],
                RedirectUri = TestConstants.DefaultRedirectUri,
                Scope = [Scopes.OpenId],
                Claims = claims,
            })
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
            ResponseMode = ResponseModes.Query,
        };
    }

    // The store round trip turns the JsonElement the wire delivers into a string, and a pushed request, which
    // FAPI clients use, takes that path, so both are driven.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASingleRequestedValue_IsTheOnlySubjectAccepted(bool throughTheStore)
    {
        var context = Context("""{"id_token":{"sub":{"value":"alice"}}}""", throughTheStore);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.NotNull(context.RequestedSubjects);
        Assert.Equal(["alice"], context.RequestedSubjects);
    }

    // OpenID Connect Core 1.0 section 5.5.1: values are "appearing in order of preference", so order is kept.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASetOfRequestedValues_IsAcceptedInOrder(bool throughTheStore)
    {
        var context = Context("""{"id_token":{"sub":{"values":["bob","alice"]}}}""", throughTheStore);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.NotNull(context.RequestedSubjects);
        Assert.Equal(["bob", "alice"], context.RequestedSubjects);
    }

    // Each qualifier is a constraint of its own, so what survives is their intersection.
    [Fact]
    public async Task BothQualifiersAgreeing_LeaveTheOneTheyAgreeOn()
    {
        var context = Context("""{"id_token":{"sub":{"value":"alice","values":["bob","alice"]}}}""");

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.NotNull(context.RequestedSubjects);
        Assert.Equal(["alice"], context.RequestedSubjects);
    }

    // The qualifiers are compared by the section 5.5.1 equality of claim values, which is case-sensitive.
    [Fact]
    public async Task BothQualifiersAgreeingOnlyInCase_IsAnInvalidRequest()
    {
        var context = Context("""{"id_token":{"sub":{"value":"ALICE","values":["alice"]}}}""");

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // Section 5.5.1: "If the Claim was sub, a mismatch MUST cause the authentication to fail". Refusing here
    // spares the end user signing in for a request no authentication could answer.
    [Fact]
    public async Task BothQualifiersDisagreeing_IsAnInvalidRequest()
    {
        var context = Context("""{"id_token":{"sub":{"value":"carol","values":["bob","alice"]}}}""");

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Null(context.RequestedSubjects);
    }

    // "values": [] states a constraint with nothing in it, and reading it as none would serve whoever is
    // logged in.
    [Fact]
    public async Task AnEmptyValuesArray_IsAnInvalidRequest()
    {
        var context = Context("""{"id_token":{"sub":{"values":[]}}}""");

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Null(context.RequestedSubjects);
    }

    // Asking for sub by default or as essential names no end user: section 5.5.1 gives value and values that job.
    [Theory]
    [InlineData(null)]
    [InlineData("""{"userinfo":{"email":{"essential":true}}}""")]
    [InlineData("""{"id_token":{"auth_time":{"essential":true}}}""")]
    [InlineData("""{"id_token":{"sub":null}}""")]
    [InlineData("""{"id_token":{"sub":{"essential":true}}}""")]
    public async Task ARequestConstrainingNoSubject_RecordsNothing(string? claimsJson)
    {
        var context = Context(claimsJson);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.Null(context.RequestedSubjects);
    }

    // Section 5.5.1 requires "a valid value for the Claim" and sub is a string (section 2). Numbers and objects
    // come back from the store as other runtime types, so both paths are driven.
    [Theory]
    [InlineData(false, """{"id_token":{"sub":{"value":42}}}""")]
    [InlineData(false, """{"id_token":{"sub":{"value":{"nested":"object"}}}}""")]
    [InlineData(false, """{"id_token":{"sub":{"values":["alice",42]}}}""")]
    [InlineData(true, """{"id_token":{"sub":{"value":42}}}""")]
    [InlineData(true, """{"id_token":{"sub":{"value":{"nested":"object"}}}}""")]
    [InlineData(true, """{"id_token":{"sub":{"values":["alice",42]}}}""")]
    public async Task AQualifierThatIsNotAString_IsAnInvalidRequest(
        bool throughTheStore, string claimsJson)
    {
        var context = Context(claimsJson, throughTheStore);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Null(context.RequestedSubjects);
    }
}
