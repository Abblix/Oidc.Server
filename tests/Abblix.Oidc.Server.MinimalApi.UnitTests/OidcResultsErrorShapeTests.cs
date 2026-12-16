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
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace Abblix.Oidc.Server.MinimalApi.UnitTests;

// The result is executed rather than inspected, because the header a client keys on is applied by a decorator
// during execution.
public class OidcResultsErrorShapeTests
{
    private const string Realm = "https://auth.example.com";
    private static readonly string[] DPoPAlgs = [SigningAlgorithms.RS256, SigningAlgorithms.ES256];

    // A code carrying a character RFC 6750 section 3 keeps out of the error attribute.
    private const string CodeOutsideTheChallengeSet = "host_defined_\u00e9rror";

    // A scope carrying a character RFC 6750 section 3 keeps out of the scope attribute.
    private const string ScopeOutsideTheChallengeSet = "openid caf\u00e9";

    private static string Challenge(HttpResultRunner.Response response)
        => response.Headers[HeaderNames.WWWAuthenticate].ToString();

    // RFC 6750 section 3: a bad bearer token is answered on the challenge header,
    // where the client reads error.
    [Fact]
    public async Task Invalid_token_answers_401_on_the_header_with_no_body()
    {
        var error = new OidcError(ErrorCodes.InvalidToken, "The access token expired");

        var response = await HttpResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm));

        Assert.Equal(StatusCodes.Status401Unauthorized, response.StatusCode);
        Assert.Contains(TokenTypes.Bearer, Challenge(response));
        Assert.Contains(ErrorCodes.InvalidToken, Challenge(response));
        Assert.Empty(response.Body);
    }

    // RFC 6750 section 3.1: the token is valid, so a 401 would tell the client
    // to re-authenticate for nothing.
    [Fact]
    public async Task Insufficient_scope_answers_403_on_the_header_with_no_body()
    {
        var error = new OidcError(ErrorCodes.InsufficientScope, "The token lacks the profile scope");

        var response = await HttpResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm));

        Assert.Equal(StatusCodes.Status403Forbidden, response.StatusCode);
        Assert.Contains(ErrorCodes.InsufficientScope, Challenge(response));
        Assert.Empty(response.Body);
    }

    // RFC 6749 section 5.2: a client-authentication failure is a 401 with a Basic challenge. The error stays
    // in the body because RFC 7617 gives the Basic scheme no error attributes.
    [Fact]
    public async Task Invalid_client_answers_401_with_a_basic_challenge_and_the_error_in_the_body()
    {
        var error = new OidcError(ErrorCodes.InvalidClient, "Client authentication failed") { BasicChallengeOwed = true };

        var response = await HttpResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm));

        Assert.Equal(StatusCodes.Status401Unauthorized, response.StatusCode);
        Assert.Contains(TokenTypes.Basic, Challenge(response));
        Assert.DoesNotContain(ErrorCodes.InvalidClient, Challenge(response));
        Assert.Contains(ErrorCodes.InvalidClient, response.Body);
    }

    // draft-ietf-oauth-v2-1-17 section 3.2.4: "Client authentication methods that do not use an HTTP
    // authentication scheme have no corresponding challenge", so such a refusal keeps the endpoint's status.
    [Theory]
    [InlineData(StatusCodes.Status400BadRequest)]
    [InlineData(StatusCodes.Status401Unauthorized)]
    public async Task Invalid_client_owing_no_challenge_takes_the_requested_status_without_one(int requested)
    {
        var error = new OidcError(ErrorCodes.InvalidClient, "Client authentication failed");

        var response = await HttpResultRunner.RunAsync(error.Format(requested, Realm));

        Assert.Equal(requested, response.StatusCode);
        Assert.Empty(Challenge(response));
        Assert.Contains(ErrorCodes.InvalidClient, response.Body);
    }

    // The three fallbacks are separate arms in the mapping, so each is driven.
    [Theory]
    [InlineData(ErrorCodes.InvalidRequest, StatusCodes.Status400BadRequest)]
    [InlineData(ErrorCodes.InvalidGrant, StatusCodes.Status401Unauthorized)]
    [InlineData(ErrorCodes.ServerError, StatusCodes.Status500InternalServerError)]
    public async Task An_ordinary_error_takes_the_requested_status_and_states_itself_in_the_body(
        string errorCode, int fallbackStatusCode)
    {
        var error = new OidcError(errorCode, "Something the client must read");

        var response = await HttpResultRunner.RunAsync(error.Format(fallbackStatusCode, Realm));

        Assert.Equal(fallbackStatusCode, response.StatusCode);
        Assert.Contains(errorCode, response.Body);
        Assert.Contains("Something the client must read", response.Body);
    }

    // RFC 9449 section 7.1: the DPoP challenge advertises the accepted algorithms, so the client knows what
    // to sign the next proof with.
    [Fact]
    public async Task A_rejected_dpop_proof_answers_401_under_the_dpop_scheme()
    {
        var error = new InvalidDPoPProofError("The proof signature did not verify");

        var response = await HttpResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm, DPoPAlgs, advertiseBearer: false));

        Assert.Equal(StatusCodes.Status401Unauthorized, response.StatusCode);
        Assert.Contains(TokenTypes.DPoP, Challenge(response));
        Assert.Contains(SigningAlgorithms.ES256, Challenge(response));
        Assert.DoesNotContain(TokenTypes.Bearer, Challenge(response));
        Assert.Empty(response.Body);
    }

    // RFC 9449 section 8: without the nonce header the retry carries the same stale nonce and fails again.
    [Fact]
    public async Task A_nonce_challenge_carries_the_fresh_nonce_on_its_own_header()
    {
        var error = new UseDPoPNonceError("nonce-value-42");

        var response = await HttpResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm, DPoPAlgs, advertiseBearer: true));

        Assert.Equal(StatusCodes.Status401Unauthorized, response.StatusCode);
        Assert.Equal("nonce-value-42", response.Headers[HttpRequestHeaders.DPoPNonce].ToString());
        Assert.Contains(ErrorCodes.UseDPoPNonce, Challenge(response));
    }

    // RFC 9449 section 7.2: with the mechanism known, "the corresponding challenge SHOULD be used to deliver
    // error information", so a failure over DPoP leaves the Bearer line bare.
    [Fact]
    public async Task Advertising_both_schemes_puts_dpop_first_and_leaves_the_bearer_line_bare()
    {
        var error = new InvalidDPoPProofError("The proof is missing the htm claim")
        {
            PresentedScheme = AccessTokenScheme.DPoP,
        };

        var response = await HttpResultRunner.RunAsync(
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

        var response = await HttpResultRunner.RunAsync(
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

        var response = await HttpResultRunner.RunAsync(
            error.Format(fallbackStatusCode, Realm, DPoPAlgs, advertiseBearer: false));

        Assert.Equal(fallbackStatusCode, response.StatusCode);
        Assert.Contains(errorCode, response.Body);
        Assert.Contains(TokenTypes.DPoP, Challenge(response));
    }

    // The wait is rounded up, or the client comes back to the same refusal. The body stays empty because no
    // registered error code means "you asked too often".
    [Fact]
    public async Task A_caller_over_its_budget_answers_429_and_says_how_long_to_wait()
    {
        var error = new TooManyRequestsError(
            "Too many introspection requests from this client",
            TimeSpan.FromMilliseconds(1500),
            CallerRateLimiters.Introspection);

        var response = await HttpResultRunner.RunAsync(
            error.Format(StatusCodes.Status401Unauthorized, Realm));

        Assert.Equal(StatusCodes.Status429TooManyRequests, response.StatusCode);
        Assert.Equal("2", response.Headers[HeaderNames.RetryAfter].ToString());
        Assert.Empty(response.Body);
    }

    // The DPoP overload must keep the status too, or the caller reads a spent
    // budget as a refusal about its token.
    [Fact]
    public async Task A_caller_over_its_budget_answers_429_under_the_dpop_overload_too()
    {
        var error = new TooManyRequestsError("Too many requests from this client", TimeSpan.FromSeconds(1), CallerRateLimiters.Introspection);

        var response = await HttpResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm, DPoPAlgs, advertiseBearer: true));

        Assert.Equal(StatusCodes.Status429TooManyRequests, response.StatusCode);
        Assert.Equal("1", response.Headers[HeaderNames.RetryAfter].ToString());

        // And it carries no challenge: a spent budget says nothing about how the caller authenticated, so a
        // challenge here would invite it to try another scheme for a refusal no scheme can lift.
        Assert.False(response.Headers.ContainsKey(HeaderNames.WWWAuthenticate));
    }

    // A stated wait of zero would send every refused client straight back.
    [Fact]
    public async Task A_refusal_naming_no_interval_carries_no_retry_after_header()
    {
        var error = new TooManyRequestsError("Too many requests from this client", RetryAfter: null, CallerRateLimiters.Introspection);

        var response = await HttpResultRunner.RunAsync(
            error.Format(StatusCodes.Status400BadRequest, Realm));

        Assert.Equal(StatusCodes.Status429TooManyRequests, response.StatusCode);
        Assert.False(response.Headers.ContainsKey(HeaderNames.RetryAfter));
    }

    // RFC 6750 section 3's character set binds only the Bearer challenge: an error answered with no challenge
    // keeps its status instead of failing as a 500 on a header it never sends.
    [Theory]
    [InlineData(StatusCodes.Status400BadRequest)]
    [InlineData(StatusCodes.Status401Unauthorized)]
    [InlineData(StatusCodes.Status404NotFound)]
    public async Task An_error_answered_without_a_challenge_keeps_its_status_whatever_its_code_holds(
        int fallbackStatusCode)
    {
        var error = new OidcError(CodeOutsideTheChallengeSet, "Something the client must read");

        var response = await HttpResultRunner.RunAsync(error.Format(fallbackStatusCode, Realm));

        Assert.Equal(fallbackStatusCode, response.StatusCode);
        Assert.DoesNotContain(
            TokenTypes.Bearer,
            response.Headers[HeaderNames.WWWAuthenticate].Select(challenge => ChallengeReader.Parse(challenge).Scheme));
    }

    // A scope reaches the two arms a code cannot: a Basic challenge, which has no scope attribute (RFC 7617
    // section 2), and an invalid_request with no challenge.
    [Theory]
    [InlineData(ErrorCodes.InvalidClient, StatusCodes.Status401Unauthorized, null)]
    [InlineData(ErrorCodes.InvalidRequest, StatusCodes.Status400BadRequest, null)]
    public async Task An_error_answered_without_a_bearer_challenge_keeps_its_status_whatever_its_scope_holds(
        string errorCode, int expectedStatusCode, string? expectedScheme)
    {
        var error = new OidcError(errorCode, "Something the client must read") { RequiredScope = ScopeOutsideTheChallengeSet };

        var response = await HttpResultRunner.RunAsync(error.Format(StatusCodes.Status401Unauthorized, Realm));

        string[] expectedSchemes = expectedScheme is null ? [] : [expectedScheme];
        Assert.Equal(expectedStatusCode, response.StatusCode);
        Assert.Equal(
            expectedSchemes,
            response.Headers[HeaderNames.WWWAuthenticate].Select(challenge => ChallengeReader.Parse(challenge).Scheme));
    }
}
