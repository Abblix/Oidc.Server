// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi.Formatters;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using CorePushedAuthorizationResponse =
    Abblix.Oidc.Server.Endpoints.PushedAuthorization.Interfaces.PushedAuthorizationResponse;

namespace Abblix.Oidc.Server.MinimalApi.UnitTests;

// PAR is called by the client's back end, so an error must be JSON and never a redirect, which the back end
// would follow to a login page and read as its error response.
public class PushedAuthorizationResponseFormatterTests
{
    private readonly PushedAuthorizationResponseFormatter _formatter = new(
        new ServedBy(new TenantDefinition { Id = "main", Issuer = new Uri("https://auth.example.com") }));

    private static AuthorizationError Error(string errorCode, Uri? redirectUri = null)
        => new(
            new AuthorizationRequest(),
            errorCode,
            "the description the client reads",
            ResponseMode: ResponseModes.Query,
            RedirectUri: redirectUri);

    // RFC 9126 section 2.2: a stored request is answered 201 with request_uri and expires_in.
    [Fact]
    public async Task A_stored_request_is_answered_with_its_handle_and_lifetime()
    {
        var request = new AuthorizationRequest();
        var response = new CorePushedAuthorizationResponse(
            request,
            new Uri("urn:ietf:params:oauth:request_uri:abc123"),
            TimeSpan.FromSeconds(60));

        var result = await HttpResultRunner.RunAsync(await _formatter.FormatResponseAsync(request, response));

        Assert.Equal(StatusCodes.Status201Created, result.StatusCode);
        Assert.Contains("urn:ietf:params:oauth:request_uri:abc123", result.Body);
    }

    // RFC 9126 section 2.3 answers an error as the token endpoint does: 400, invalid_client included where no
    // Basic challenge is owed (OAuth 2.1 section 3.2.4).
    [Theory]
    [InlineData(ErrorCodes.InvalidClient, StatusCodes.Status400BadRequest)]
    [InlineData(ErrorCodes.InvalidRequest, StatusCodes.Status400BadRequest)]
    [InlineData(ErrorCodes.InvalidRedirectUri, StatusCodes.Status400BadRequest)]
    public async Task An_error_is_answered_with_json_at_the_status_its_kind_calls_for(
        string errorCode, int expectedStatusCode)
    {
        var request = new AuthorizationRequest();

        var result = await HttpResultRunner.RunAsync(
            await _formatter.FormatResponseAsync(request, Error(errorCode)));

        Assert.Equal(expectedStatusCode, result.StatusCode);
        Assert.Contains(errorCode, result.Body);
        Assert.Contains("the description the client reads", result.Body);
    }

    // OAuth 2.1 section 3.2.4: a client that used HTTP Basic, or is registered for it, gets a 401 with the
    // Basic challenge.
    [Fact]
    public async Task A_failed_client_authentication_owing_the_challenge_carries_it()
    {
        var request = new AuthorizationRequest();
        var error = Error(ErrorCodes.InvalidClient) with
        {
            Refusal = new OidcError(ErrorCodes.InvalidClient, "the description the client reads")
            {
                BasicChallengeOwed = true,
            },
        };

        var result = await HttpResultRunner.RunAsync(await _formatter.FormatResponseAsync(request, error));

        Assert.Equal(StatusCodes.Status401Unauthorized, result.StatusCode);
        Assert.StartsWith(
            TokenTypes.Basic,
            result.Headers[Microsoft.Net.Http.Headers.HeaderNames.WWWAuthenticate].ToString());
    }

    private sealed class ServedBy(TenantDefinition tenant) : ITenantAccessor
    {
        public TenantContext Current { get; } = new() { Tenant = tenant };
    }

    [Fact]
    public async Task An_error_is_never_delivered_as_a_redirect_even_with_a_redirect_uri_at_hand()
    {
        var request = new AuthorizationRequest();
        var error = Error(ErrorCodes.InvalidRequest, new Uri("https://client.example.com/cb"));

        var result = await HttpResultRunner.RunAsync(await _formatter.FormatResponseAsync(request, error));

        Assert.Equal(StatusCodes.Status400BadRequest, result.StatusCode);
        Assert.False(
            result.Headers.ContainsKey(Microsoft.Net.Http.Headers.HeaderNames.Location),
            "a pushed authorization error must be answered to the caller, never redirected to a browser");
        Assert.Contains(ErrorResponse.Parameters.Error, result.Body);
    }
}
