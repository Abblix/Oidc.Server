// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

// A registering client may narrow the host-granted resources, audiences and grant types, never widen them, in
// every registration mode and in an RFC 7592 update of a client of any trust.
public class HostGrantedMetadataValidatorTests
{
    private static readonly Uri Orders = new("https://orders.example.com");
    private static readonly Uri Billing = new("https://billing.example.com");

    private static readonly string[] SignInGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken];

    public enum Arrival
    {
        OpenRegistration,
        RegistrationWithAnInitialAccessToken,
        RegistrationWithATrustedStatement,
        UpdateOfAnUntrustedClient,
        UpdateOfATrustedClient,
    }

    public static TheoryData<Arrival> Arrivals => new()
    {
        Arrival.OpenRegistration,
        Arrival.RegistrationWithAnInitialAccessToken,
        Arrival.RegistrationWithATrustedStatement,
        Arrival.UpdateOfAnUntrustedClient,
        Arrival.UpdateOfATrustedClient,
    };

    private static OidcOptions SettingsFor(Arrival arrival, NewClientOptions granted) => arrival switch
    {
        Arrival.RegistrationWithAnInitialAccessToken => new OidcOptions
        {
            RequireInitialAccessToken = true,
            NewClientOptions = granted,
        },
        Arrival.RegistrationWithATrustedStatement => new OidcOptions
        {
            SoftwareStatement = new SoftwareStatementOptions
            {
                RequireSoftwareStatement = true,
                TrustedIssuers =
                [
                    new TrustedIssuer
                    {
                        Issuer = "https://statements.example.com",
                        JwksUri = new Uri("https://statements.example.com/jwks"),
                    },
                ],
            },
            NewClientOptions = granted,
        },
        Arrival.OpenRegistration or Arrival.UpdateOfAnUntrustedClient or Arrival.UpdateOfATrustedClient
            => new OidcOptions { NewClientOptions = granted },
        _ => throw new ArgumentOutOfRangeException(nameof(arrival), arrival, null),
    };

    private static ClientRegistrationValidationContext ContextFor(Arrival arrival, ClientRegistrationRequest request)
        => arrival switch
        {
            Arrival.OpenRegistration or
                Arrival.RegistrationWithAnInitialAccessToken or
                Arrival.RegistrationWithATrustedStatement => new ClientRegistrationValidationContext(request),
            Arrival.UpdateOfAnUntrustedClient => UpdateOf(request, ClientTrust.Untrusted),
            Arrival.UpdateOfATrustedClient => UpdateOf(request, ClientTrust.Trusted),
            _ => throw new ArgumentOutOfRangeException(nameof(arrival), arrival, null),
        };

    private static ClientRegistrationValidationContext UpdateOf(ClientRegistrationRequest request, ClientTrust trust)
        => new(request)
        {
            Operation = DynamicClientOperation.Update,
            StoredClient = new ClientInfo("client-1") { Trust = trust },
        };

    private static async Task<string?> ValidateAsync(
        NewClientOptions granted,
        Uri[]? allowedResources = null,
        string[]? tokenExchangeAudiences = null,
        string[]? grantTypes = null,
        Arrival arrival = Arrival.OpenRegistration)
    {
        var options = new Mock<IOptionsMonitor<OidcOptions>>();
        options.Setup(monitor => monitor.CurrentValue).Returns(SettingsFor(arrival, granted));
        var context = ContextFor(arrival, new ClientRegistrationRequest
        {
            AllowedResources = allowedResources,
            TokenExchangeAudiences = tokenExchangeAudiences,
            // RFC 7591 section 2: an omitted grant_types member means the authorization code grant, which the
            // registration model writes before any check runs
            GrantTypes = grantTypes ?? [GrantTypes.AuthorizationCode],
        });

        return (await new HostGrantedMetadataValidator(options.Object).ValidateAsync(SingleIssuer.Tenant, context))
            ?.Error;
    }

    [Fact]
    public async Task ARegistrationNamingNeither_IsServed()
        => Assert.Null(await ValidateAsync(new NewClientOptions()));

    [Fact]
    public async Task AResourceWithinTheHostsSet_IsServed()
        => Assert.Null(await ValidateAsync(new NewClientOptions { AllowedResources = [Orders, Billing] }, [Orders]));

    // User info takes part in the comparison, whichever side states it
    [Theory]
    [InlineData("https://someone@api.example.com", "https://someone@api.example.com", null)]
    [InlineData("https://someone@api.example.com", "https://api.example.com", ErrorCodes.InvalidClientMetadata)]
    [InlineData("https://api.example.com", "https://someone@api.example.com", ErrorCodes.InvalidClientMetadata)]
    public async Task AResource_IsComparedWithItsUserInfo(string granted, string sent, string? expected)
        => Assert.Equal(
            expected,
            await ValidateAsync(new NewClientOptions { AllowedResources = [new Uri(granted)] }, [new Uri(sent)]));

    [Fact]
    public async Task AResourceOutsideTheHostsSet_IsRefused()
        => Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(new NewClientOptions { AllowedResources = [Orders] }, [Billing]));

    [Theory]
    [MemberData(nameof(Arrivals))]
    public async Task AResourceTheDefaultListDoesNotHold_IsRefused(Arrival arrival)
        => Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(new NewClientOptions(), [Orders], arrival: arrival));

    [Fact]
    public async Task AnAudienceOutsideTheHostsSet_IsRefused()
        => Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(
                new NewClientOptions { TokenExchangeAudiences = ["orders-api"] },
                tokenExchangeAudiences: ["billing-api"]));

    // A value naming nothing is not granted wherever it stands, so the values after it are not let through unread.
    [Fact]
    public async Task AListLeadingWithNoValue_IsRefused()
        => Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(
                new NewClientOptions { TokenExchangeAudiences = ["orders-api"] },
                tokenExchangeAudiences: [null!, "billing-api"]));

    [Fact]
    public async Task ANoValueBesideAGrantedOne_IsRefused()
        => Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(
                new NewClientOptions { TokenExchangeAudiences = ["orders-api"] },
                tokenExchangeAudiences: [null!, "orders-api"]));

    [Fact]
    public async Task AnAudienceAHostGrantingNoneDidNotGrant_IsRefused()
        => Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(new NewClientOptions(), tokenExchangeAudiences: ["orders-api"]));

    [Theory]
    [MemberData(nameof(Arrivals))]
    public async Task UnderTheDefaultList_OnlyTheGrantsOfASignInAreServed(Arrival arrival)
    {
        Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(new NewClientOptions(), grantTypes: [GrantTypes.ClientCredentials], arrival: arrival));
        Assert.Null(await ValidateAsync(new NewClientOptions(), grantTypes: SignInGrantTypes, arrival: arrival));
    }

    [Theory]
    [MemberData(nameof(Arrivals))]
    public async Task AGrantTheHostLists_IsServed(Arrival arrival)
        => Assert.Null(await ValidateAsync(
            new NewClientOptions { AllowedGrantTypes = [GrantTypes.ClientCredentials] },
            grantTypes: [GrantTypes.ClientCredentials],
            arrival: arrival));

    [Fact]
    public async Task AGrantTypeOutsideTheHostsLimit_IsRefused()
        => Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(
                new NewClientOptions { AllowedGrantTypes = SignInGrantTypes },
                grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials]));

    // RFC 7591 section 2: an omitted grant_types member means the authorization code grant.
    [Fact]
    public async Task AnOmittedMemberUnderALimitWithoutTheAuthorizationCodeGrant_IsRefused()
        => Assert.Equal(
            ErrorCodes.InvalidClientMetadata,
            await ValidateAsync(new NewClientOptions { AllowedGrantTypes = [GrantTypes.ClientCredentials] }));
}
