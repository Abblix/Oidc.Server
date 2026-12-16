// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.MinimalApi.UnitTests;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace Abblix.Oidc.Server.Mvc.UnitTests.ActionResults;

// The HTTP shape of protocol errors: RFC 6750 section 3, RFC 6749 section 5.2, RFC 9449 sections 7.1 and 8.
// Executed rather than inspected: a client keys on a header that a decorator applies during execution.
public class ActionResultErrorShapeTests
{
    private const string Realm = "https://auth.example.com";
    private static readonly string[] DPoPAlgs = [SigningAlgorithms.RS256, SigningAlgorithms.ES256];

    // A character RFC 6750 section 3 keeps out of the error attribute
    private const string CodeOutsideTheChallengeSet = "host_defined_\u00e9rror";

    // A character RFC 6750 section 3 keeps out of the scope attribute
    private const string ScopeOutsideTheChallengeSet = "openid caf\u00e9";

    private static string Challenge(ActionResultRunner.Response response)
        => response.Headers[HeaderNames.WWWAuthenticate].ToString();

    // RFC 6750 section 3: the client reads error off WWW-Authenticate, so a JSON body would be redundant.
    [Fact]
    public async Task Invalid_token_answers_401_on_the_header_with_no_body()
    {
        var error = new OidcError(ErrorCodes.InvalidToken, "The access token expired");

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm));

        Assert.Equal(StatusCodes.Status401Unauthorized, response.StatusCode);
        Assert.Contains(TokenTypes.Bearer, Challenge(response));
        Assert.Contains(ErrorCodes.InvalidToken, Challenge(response));
        Assert.Empty(response.Body);
    }

    // RFC 6750 section 3.1: the token is valid, so a 401 would send the client to re-authenticate for nothing.
    [Fact]
    public async Task Insufficient_scope_answers_403_on_the_header_with_no_body()
    {
        var error = new OidcError(ErrorCodes.InsufficientScope, "The token lacks the profile scope");

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm));

        Assert.Equal(StatusCodes.Status403Forbidden, response.StatusCode);
        Assert.Contains(ErrorCodes.InsufficientScope, Challenge(response));
        Assert.Empty(response.Body);
    }

    // RFC 7617 gives the Basic scheme no error attributes, so the error stays in the body (RFC 6749 section 5.2).
    [Fact]
    public async Task Invalid_client_answers_401_with_a_basic_challenge_and_the_error_in_the_body()
    {
        var error = new OidcError(ErrorCodes.InvalidClient, "Client authentication failed") { BasicChallengeOwed = true };

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm));

        Assert.Equal(StatusCodes.Status401Unauthorized, response.StatusCode);
        Assert.Contains(TokenTypes.Basic, Challenge(response));
        Assert.DoesNotContain(ErrorCodes.InvalidClient, Challenge(response));
        Assert.Contains(ErrorCodes.InvalidClient, response.Body);
    }

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 3.2.4: "Client authentication methods that do not use an HTTP
    // authentication scheme have no corresponding challenge".
    [Theory]
    [InlineData(StatusCodes.Status400BadRequest)]
    [InlineData(StatusCodes.Status401Unauthorized)]
    public async Task Invalid_client_owing_no_challenge_takes_the_requested_status_without_one(int requested)
    {
        var error = new OidcError(ErrorCodes.InvalidClient, "Client authentication failed");

        var response = await ActionResultRunner.RunAsync(error.Format(requested, Realm));

        Assert.Equal(requested, response.StatusCode);
        Assert.Empty(Challenge(response));
        Assert.Contains(ErrorCodes.InvalidClient, response.Body);
    }

    // The three fallback statuses are separate arms in the mapping, so each is driven.
    [Theory]
    [InlineData(ErrorCodes.InvalidRequest, StatusCodes.Status400BadRequest)]
    [InlineData(ErrorCodes.InvalidGrant, StatusCodes.Status401Unauthorized)]
    [InlineData(ErrorCodes.ServerError, StatusCodes.Status500InternalServerError)]
    public async Task An_ordinary_error_takes_the_requested_status_and_states_itself_in_the_body(
        string errorCode, int fallbackStatusCode)
    {
        var error = new OidcError(errorCode, "Something the client must read");

        var response = await ActionResultRunner.RunAsync(error.Format(fallbackStatusCode, Realm));

        Assert.Equal(fallbackStatusCode, response.StatusCode);
        Assert.Contains(errorCode, response.Body);
        Assert.Contains("Something the client must read", response.Body);
    }

    // RFC 9449 section 7.1: the challenge lists the accepted algorithms, so the client knows what to sign with.
    [Fact]
    public async Task A_rejected_dpop_proof_answers_401_under_the_dpop_scheme()
    {
        var error = new InvalidDPoPProofError("The proof signature did not verify");

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm, DPoPAlgs, advertiseBearer: false));

        Assert.Equal(StatusCodes.Status401Unauthorized, response.StatusCode);
        Assert.Contains(TokenTypes.DPoP, Challenge(response));
        Assert.Contains(SigningAlgorithms.ES256, Challenge(response));
        Assert.DoesNotContain(TokenTypes.Bearer, Challenge(response));
        Assert.Empty(response.Body);
    }

    // RFC 9449 section 8: without the nonce on its own header the retry carries the stale one and fails again.
    [Fact]
    public async Task A_nonce_challenge_carries_the_fresh_nonce_on_its_own_header()
    {
        var error = new UseDPoPNonceError("nonce-value-42");

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm, DPoPAlgs, advertiseBearer: true));

        Assert.Equal(StatusCodes.Status401Unauthorized, response.StatusCode);
        Assert.Equal("nonce-value-42", response.Headers[HttpRequestHeaders.DPoPNonce].ToString());
        Assert.Contains(ErrorCodes.UseDPoPNonce, Challenge(response));
    }

    // RFC 9449 section 7.2: "If the mechanism used to attempt authentication could be established unambiguously,
    // then the corresponding challenge SHOULD be used to deliver error information".
    [Fact]
    public async Task Advertising_both_schemes_puts_dpop_first_and_leaves_the_bearer_line_bare()
    {
        var error = new InvalidDPoPProofError("The proof is missing the htm claim")
        {
            PresentedScheme = AccessTokenScheme.DPoP,
        };

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm, DPoPAlgs, advertiseBearer: true));

        var challenges = response.Headers[HeaderNames.WWWAuthenticate];

        Assert.Equal(2, challenges.Count);
        Assert.StartsWith(TokenTypes.DPoP, challenges[0]);
        Assert.StartsWith(TokenTypes.Bearer, challenges[1]);
        Assert.DoesNotContain(ErrorCodes.InvalidDPoPProof, challenges[1]);
    }

    [Theory]
    [InlineData(ErrorCodes.InvalidToken, StatusCodes.Status401Unauthorized)]
    [InlineData(ErrorCodes.InsufficientScope, StatusCodes.Status403Forbidden)]
    public async Task A_token_failure_under_dpop_keeps_the_status_the_bearer_mapping_gives_it(
        string errorCode, int expectedStatusCode)
    {
        var error = new OidcError(errorCode, "Refused");

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm, DPoPAlgs, advertiseBearer: false));

        Assert.Equal(expectedStatusCode, response.StatusCode);
        Assert.Empty(response.Body);
    }

    [Theory]
    [InlineData(ErrorCodes.InvalidRequest, StatusCodes.Status400BadRequest)]
    [InlineData(ErrorCodes.InvalidGrant, StatusCodes.Status401Unauthorized)]
    [InlineData(ErrorCodes.ServerError, StatusCodes.Status500InternalServerError)]
    public async Task An_ordinary_error_under_dpop_takes_the_requested_status_with_a_body(
        string errorCode, int fallbackStatusCode)
    {
        var error = new OidcError(errorCode, "Something the client must read");

        var response = await ActionResultRunner.RunAsync(
            error.Format(fallbackStatusCode, Realm, DPoPAlgs, advertiseBearer: false));

        Assert.Equal(fallbackStatusCode, response.StatusCode);
        Assert.Contains(errorCode, response.Body);
        Assert.Contains(TokenTypes.DPoP, Challenge(response));
    }

    // Rounded up, so the client does not come back to the same refusal; no registered error code fits, so no body.
    [Fact]
    public async Task A_caller_over_its_budget_answers_429_and_says_how_long_to_wait()
    {
        var error = new TooManyRequestsError(
            "Too many introspection requests from this client",
            TimeSpan.FromMilliseconds(1500),
            CallerRateLimiters.Introspection);

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status401Unauthorized, Realm));

        Assert.Equal(StatusCodes.Status429TooManyRequests, response.StatusCode);
        Assert.Equal("2", response.Headers[HeaderNames.RetryAfter].ToString());
        Assert.Empty(response.Body);
    }

    // Otherwise a spent budget would be answered with the status for a bad request, as if about the token.
    [Fact]
    public async Task A_caller_over_its_budget_answers_429_under_the_dpop_overload_too()
    {
        var error = new TooManyRequestsError("Too many requests from this client", TimeSpan.FromSeconds(1), CallerRateLimiters.Introspection);

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm, DPoPAlgs, advertiseBearer: true));

        Assert.Equal(StatusCodes.Status429TooManyRequests, response.StatusCode);
        Assert.Equal("1", response.Headers[HeaderNames.RetryAfter].ToString());

        // And it carries no challenge: a spent budget says nothing about how the caller authenticated, so a
        // challenge here would invite it to try another scheme for a refusal no scheme can lift.
        Assert.False(response.Headers.ContainsKey(HeaderNames.WWWAuthenticate));
    }

    // A wait of zero would send every refused client straight back.
    [Fact]
    public async Task A_refusal_naming_no_interval_carries_no_retry_after_header()
    {
        var error = new TooManyRequestsError("Too many requests from this client", RetryAfter: null, CallerRateLimiters.Introspection);

        var response = await ActionResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm));

        Assert.Equal(StatusCodes.Status429TooManyRequests, response.StatusCode);
        Assert.False(response.Headers.ContainsKey(HeaderNames.RetryAfter));
    }

    // The RFC 6750 section 3 character set binds the Bearer challenge only: an error sent without one keeps its
    // status whatever its code is made of.
    [Theory]
    [InlineData(StatusCodes.Status400BadRequest)]
    [InlineData(StatusCodes.Status401Unauthorized)]
    [InlineData(StatusCodes.Status404NotFound)]
    public async Task An_error_answered_without_a_challenge_keeps_its_status_whatever_its_code_holds(
        int fallbackStatusCode)
    {
        var error = new OidcError(CodeOutsideTheChallengeSet, "Something the client must read");

        var response = await ActionResultRunner.RunAsync(error.Format(fallbackStatusCode, Realm));

        Assert.Equal(fallbackStatusCode, response.StatusCode);
        Assert.DoesNotContain(
            TokenTypes.Bearer,
            response.Headers[HeaderNames.WWWAuthenticate].Select(challenge => ChallengeReader.Parse(challenge).Scheme));
    }

    // A scope reaches the two arms a code cannot; a Basic challenge carries no scope (RFC 7617 section 2).
    [Theory]
    [InlineData(ErrorCodes.InvalidClient, StatusCodes.Status401Unauthorized, null)]
    [InlineData(ErrorCodes.InvalidRequest, StatusCodes.Status400BadRequest, null)]
    public async Task An_error_answered_without_a_bearer_challenge_keeps_its_status_whatever_its_scope_holds(
        string errorCode, int expectedStatusCode, string? expectedScheme)
    {
        var error = new OidcError(errorCode, "Something the client must read") { RequiredScope = ScopeOutsideTheChallengeSet };

        var response = await ActionResultRunner.RunAsync(error.Format(StatusCodes.Status401Unauthorized, Realm));

        string[] expectedSchemes = expectedScheme is null ? [] : [expectedScheme];
        Assert.Equal(expectedStatusCode, response.StatusCode);
        Assert.Equal(
            expectedSchemes,
            response.Headers[HeaderNames.WWWAuthenticate].Select(challenge => ChallengeReader.Parse(challenge).Scheme));
    }
}
