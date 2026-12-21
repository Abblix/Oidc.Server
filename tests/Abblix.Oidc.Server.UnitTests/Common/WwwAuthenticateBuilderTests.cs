// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common;

public class WwwAuthenticateBuilderTests
{
    private const string Realm = "auth.example.com";

    private static readonly OidcError InvalidToken = new(ErrorCodes.InvalidToken, "Token expired");
    private static readonly OidcError InvalidDPoPProof = new InvalidDPoPProofError("DPoP proof rejected");

    private static readonly OidcError InsufficientScope =
        new(ErrorCodes.InsufficientScope, "Needs openid") { RequiredScope = Scopes.OpenId };

    private static readonly string[] DPoPAlgs = ["RS256", "ES256"];

    [Fact]
    public void BuildBearerChallenge_WithError_EmitsRealmAndErrorAttributes()
    {
        var challenge = WwwAuthenticateBuilder.BuildBearerChallenge(InvalidToken, Realm);

        Assert.Equal(
            $"Bearer realm=\"{Realm}\", error=\"{ErrorCodes.InvalidToken}\", error_description=\"Token expired\"",
            challenge);
    }

    [Fact]
    public void BuildBearerChallenge_WithoutError_EmitsRealmOnly()
    {
        var challenge = WwwAuthenticateBuilder.BuildBearerChallenge(InvalidToken, Realm, includeError: false);

        Assert.Equal($"Bearer realm=\"{Realm}\"", challenge);
    }

    [Fact]
    public void BuildBearerChallenge_NullRealm_OmitsRealmAttribute()
    {
        var challenge = WwwAuthenticateBuilder.BuildBearerChallenge(InvalidToken, realm: null);

        Assert.Equal(
            $"Bearer error=\"{ErrorCodes.InvalidToken}\", error_description=\"Token expired\"",
            challenge);
    }

    // RFC 6750 section 3.1: a request with no authentication information gets a bare challenge.
    [Fact]
    public void BuildChallenges_MissingAuthentication_EmitsBareChallenges()
    {
        var missingAuthentication = new MissingAuthenticationError("No access token provided");

        Assert.Equal(
            $"Bearer realm=\"{Realm}\"",
            WwwAuthenticateBuilder.BuildBearerChallenge(missingAuthentication, Realm));
        Assert.Equal(
            $"DPoP realm=\"{Realm}\", algs=\"RS256 ES256\"",
            WwwAuthenticateBuilder.BuildDPoPChallenge(missingAuthentication, Realm, DPoPAlgs));
    }

    // RFC 9449 section 7.1, Figure 15: with no realm, algs is the first parameter and follows the
    // scheme with a space; a comma there is not a challenge under RFC 9110's grammar.
    [Fact]
    public void BuildDPoPChallenge_WithoutRealm_MatchesTheSpecificationFigure()
        => Assert.Equal(
            "DPoP algs=\"ES256 PS256\"",
            WwwAuthenticateBuilder.BuildDPoPChallenge(
                new MissingAuthenticationError("No access token provided"),
                realm: null,
                ["ES256", "PS256"]));

    // algs is an unconstrained sequence on a public method, so it is escaped like any other parameter.
    [Fact]
    public void BuildDPoPChallenge_AlgsCarryingSpecials_AreEscaped()
        => Assert.Equal(
            "DPoP realm=\"r\", algs=\"a\\\"b\"",
            WwwAuthenticateBuilder.BuildDPoPChallenge(
                new MissingAuthenticationError("No access token provided"), "r", ["a\"b"]));

    // algs="" would advertise a scheme that accepts nothing.
    [Fact]
    public void BuildDPoPChallenge_NoAlgs_OmitsTheParameter()
        => Assert.Equal(
            "DPoP realm=\"r\"",
            WwwAuthenticateBuilder.BuildDPoPChallenge(
                new MissingAuthenticationError("No access token provided"), "r", []));

    [Fact]
    public void BuildBasicChallenge_WithRealm_EmitsRealmOnly()
    {
        // RFC 7617 defines no error attributes for the Basic scheme, so the challenge carries
        // only the realm - the error itself travels in the JSON body (RFC 6749 section 5.2).
        var challenge = WwwAuthenticateBuilder.BuildBasicChallenge(Realm);

        Assert.Equal($"Basic realm=\"{Realm}\"", challenge);
    }

    [Fact]
    public void BuildBasicChallenge_NullRealm_EmitsBareScheme()
    {
        var challenge = WwwAuthenticateBuilder.BuildBasicChallenge(realm: null);

        Assert.Equal(TokenTypes.Basic, challenge);
    }

    [Fact]
    public void BuildDPoPChallenge_EmitsAllAttributesIncludingSpaceSeparatedAlgs()
    {
        var challenge = WwwAuthenticateBuilder.BuildDPoPChallenge(InvalidDPoPProof, Realm, DPoPAlgs);

        Assert.Equal(
            $"DPoP realm=\"{Realm}\", error=\"{ErrorCodes.InvalidDPoPProof}\", error_description=\"DPoP proof rejected\", algs=\"RS256 ES256\"",
            challenge);
    }

    [Fact]
    public void BuildChallenges_DualScheme_DPoPFirstBearerSecond()
    {
        var challenges = WwwAuthenticateBuilder.BuildChallenges(
            InvalidDPoPProof, Realm, DPoPAlgs, advertiseBearer: true);

        Assert.Equal(2, challenges.Count);
        Assert.StartsWith("DPoP ", challenges[0]);
        Assert.StartsWith("Bearer ", challenges[1]);
    }

    // RFC 9449 section 7.2: where the mechanism is established, its challenge SHOULD carry the error.
    [Fact]
    public void BuildChallenges_DPoPPresented_ErrorOnDPoPOnly()
    {
        var challenges = WwwAuthenticateBuilder.BuildChallenges(
            InvalidDPoPProof with { PresentedScheme = AccessTokenScheme.DPoP }, Realm, DPoPAlgs, advertiseBearer: true);

        Assert.Equal(
            [
                $"DPoP realm=\"{Realm}\", error=\"{ErrorCodes.InvalidDPoPProof}\", " +
                $"error_description=\"DPoP proof rejected\", algs=\"RS256 ES256\"",
                $"Bearer realm=\"{Realm}\"",
            ],
            challenges);
    }

    // RFC 9449 section 7.2, Figure 18
    [Fact]
    public void BuildChallenges_BearerPresented_ErrorOnBearerOnly()
    {
        var challenges = WwwAuthenticateBuilder.BuildChallenges(
            InvalidToken with { PresentedScheme = AccessTokenScheme.Bearer }, Realm, DPoPAlgs, advertiseBearer: true);

        Assert.Equal(
            [
                $"DPoP realm=\"{Realm}\", algs=\"RS256 ES256\"",
                $"Bearer realm=\"{Realm}\", error=\"{ErrorCodes.InvalidToken}\", error_description=\"Token expired\"",
            ],
            challenges);
    }

    // RFC 9449 section 7.2, Figure 19: where the mechanism is unclear, both challenges MAY carry the
    // error.
    [Fact]
    public void BuildChallenges_SchemeNotEstablished_ErrorOnBoth()
    {
        var challenges = WwwAuthenticateBuilder.BuildChallenges(InvalidToken, Realm, DPoPAlgs, advertiseBearer: true);

        Assert.Equal(
            [
                $"DPoP realm=\"{Realm}\", error=\"{ErrorCodes.InvalidToken}\", error_description=\"Token expired\", " +
                "algs=\"RS256 ES256\"",
                $"Bearer realm=\"{Realm}\", error=\"{ErrorCodes.InvalidToken}\", error_description=\"Token expired\"",
            ],
            challenges);
    }

    // RFC 9449 section 7.2: with no authentication information, challenges SHOULD NOT include error
    // information.
    [Theory]
    [InlineData(null)]
    [InlineData(AccessTokenScheme.Bearer)]
    [InlineData(AccessTokenScheme.DPoP)]
    public void BuildChallenges_MissingAuthentication_BareWhateverTheScheme(AccessTokenScheme? scheme)
    {
        var challenges = WwwAuthenticateBuilder.BuildChallenges(
            new MissingAuthenticationError("No access token provided") { PresentedScheme = scheme },
            Realm, DPoPAlgs, advertiseBearer: true);

        Assert.Equal([$"DPoP realm=\"{Realm}\", algs=\"RS256 ES256\"", $"Bearer realm=\"{Realm}\""], challenges);
    }

    // With no algorithm DPoP is not offered, and the client that used it still learns why.
    [Fact]
    public void BuildChallenges_DPoPPresentedButNotOffered_ErrorOnTheSoleBearerChallenge()
    {
        var challenges = WwwAuthenticateBuilder.BuildChallenges(
            InvalidToken with { PresentedScheme = AccessTokenScheme.DPoP }, Realm, [], advertiseBearer: true);

        Assert.Equal(
            [$"Bearer realm=\"{Realm}\", error=\"{ErrorCodes.InvalidToken}\", error_description=\"Token expired\""],
            challenges);
    }

    [Fact]
    public void BuildChallenges_BearerPresentedButNotOffered_ErrorOnTheSoleDPoPChallenge()
    {
        var challenges = WwwAuthenticateBuilder.BuildChallenges(
            InvalidToken with { PresentedScheme = AccessTokenScheme.Bearer }, Realm, DPoPAlgs, advertiseBearer: false);

        Assert.Equal(
            [
                $"DPoP realm=\"{Realm}\", error=\"{ErrorCodes.InvalidToken}\", error_description=\"Token expired\", " +
                "algs=\"RS256 ES256\"",
            ],
            challenges);
    }

    // RFC 6750 section 3.1 and RFC 9449 section 7.1: insufficient_scope MAY name the scope, on the
    // challenge carrying the error.
    [Fact]
    public void BuildChallenges_InsufficientScopeOverBearer_NamesTheScopeOnBearer()
        => Assert.Equal(
            [
                $"DPoP realm=\"{Realm}\", algs=\"RS256 ES256\"",
                $"Bearer realm=\"{Realm}\", error=\"{ErrorCodes.InsufficientScope}\", " +
                $"error_description=\"Needs openid\", scope=\"{Scopes.OpenId}\"",
            ],
            WwwAuthenticateBuilder.BuildChallenges(
                InsufficientScope with { PresentedScheme = AccessTokenScheme.Bearer },
                Realm, DPoPAlgs, advertiseBearer: true));

    [Fact]
    public void BuildChallenges_InsufficientScopeOverDPoP_NamesTheScopeOnDPoP()
        => Assert.Equal(
            [
                $"DPoP realm=\"{Realm}\", error=\"{ErrorCodes.InsufficientScope}\", " +
                $"error_description=\"Needs openid\", scope=\"{Scopes.OpenId}\", algs=\"RS256 ES256\"",
                $"Bearer realm=\"{Realm}\"",
            ],
            WwwAuthenticateBuilder.BuildChallenges(
                InsufficientScope with { PresentedScheme = AccessTokenScheme.DPoP },
                Realm, DPoPAlgs, advertiseBearer: true));

    [Fact]
    public void BuildChallenges_BearerNotAdvertised_ReturnsDPoPOnly()
    {
        var challenges = WwwAuthenticateBuilder.BuildChallenges(
            InvalidDPoPProof, Realm, DPoPAlgs, advertiseBearer: false);

        var only = Assert.Single(challenges);
        Assert.StartsWith("DPoP ", only);
    }

    [Fact]
    public void BuildBearerChallenge_QuoteInRealm_BackslashEscaped()
    {
        // RFC 9110 section 5.6.4: a quote in a quoted-string is backslash-escaped. The realm is host
        // configuration and may hold one, while an error description never does.
        var error = new OidcError(ErrorCodes.InvalidToken, "The token is expired");

        var challenge = WwwAuthenticateBuilder.BuildBearerChallenge(error, realm: "realm with \"quotes\" inside");

        Assert.Contains("realm=\"realm with \\\"quotes\\\" inside\"", challenge);
    }

    [Fact]
    public void BuildBearerChallenge_BackslashInRealm_DoubledForRfc7235()
    {
        // A literal backslash inside a quoted-string is itself the escape character,
        // so it MUST be doubled per RFC 7235 section 2.2.
        var error = new OidcError(ErrorCodes.InvalidToken, "The token is expired");

        var challenge = WwwAuthenticateBuilder.BuildBearerChallenge(error, realm: @"realm with \ inside");

        Assert.Contains(@"realm=""realm with \\ inside""", challenge);
    }
}
