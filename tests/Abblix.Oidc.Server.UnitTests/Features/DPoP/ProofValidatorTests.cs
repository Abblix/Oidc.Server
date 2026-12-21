// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using System;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.DPoP;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Features.ReplayPrevention;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

using Moq;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DPoP;

public class ProofValidatorTests
{
    private const string DefaultHttpMethod = "POST";
    private static readonly Uri DefaultRequestUri = new("https://auth.example.com/token");

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 5, 7, 12, 0, 0, TimeSpan.Zero));
    private static readonly SecurityProfileRequirements Unprofiled =
        SecurityProfileRequirements.Resolve(ClientSecurityProfile.None);

    private readonly IProofValidator _sut;

    private readonly Mock<Abblix.Oidc.Server.Common.Interfaces.IRequestInfoProvider> _requestInfo
        = new(MockBehavior.Strict);

    public ProofValidatorTests()
    {
        _requestInfo.SetupGet(p => p.RequestMethod).Returns(DefaultHttpMethod);
        _requestInfo.SetupGet(p => p.RequestUri).Returns(DefaultRequestUri);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddDistributedMemoryCache();
        services.Configure<Abblix.Oidc.Server.Common.Configuration.OidcOptions>(_ => { });
        services.AddSingleton<TimeProvider>(_time);
        services.AddSingleton(_requestInfo.Object);
        // Through the library's own wiring rather than a hand-picked implementation, so this
        // suite exercises the replay cache a deployment actually gets, decorator included.
        services.AddReplayPrevention();
        services.AddSingleton<ProfiledJwtValidator>();
        services.AddSingleton<IProofValidator, ProofValidator>();
        var sp = services.BuildServiceProvider();
        _sut = sp.GetRequiredService<IProofValidator>();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ValidateAsync_ValidProofWithoutAccessToken_ReturnsSuccess()
    {
        var builder = new DPoPProofBuilder(_time.GetUtcNow());
        var proof = builder.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetSuccess(out var ok));
        Assert.Equal(builder.PublicJwk.ComputeJwkThumbprintBase64Url(), ok.ProofKeyThumbprint);
        Assert.Equal(builder.Jti, ok.JwtId);
        Assert.Equal(_time.GetUtcNow(), ok.IssuedAt);
    }

    [Fact]
    public async Task ValidateAsync_ValidProofWithMatchingAth_ReturnsSuccess()
    {
        const string accessToken = "test-access-token-value";
        var expectedAth = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));

        var builder = new DPoPProofBuilder(_time.GetUtcNow()) { Ath = expectedAth };
        var proof = builder.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, accessToken, Ct);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ValidateAsync_HtuWithDefaultPortInRequest_PassesAfterCanonicalisation()
    {
        _requestInfo.SetupGet(p => p.RequestUri).Returns(new Uri("https://auth.example.com:443/token"));
        var builder = new DPoPProofBuilder(_time.GetUtcNow());
        var proof = builder.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetSuccess(out _));
    }

    // RFC 9449 section 4.3 allows one DPoP header. ASP.NET Core joins repeats with a comma, never part of a compact
    // JWS, and the joined string would otherwise be parsed as a JWE
    [Fact]
    public async Task ValidateAsync_MultipleDpopHeaderValues_ReturnsMalformed()
    {
        var first = new DPoPProofBuilder(_time.GetUtcNow()).Build();
        var second = new DPoPProofBuilder(_time.GetUtcNow()).Build();
        var concatenated = $"{first},{second}";

        var result = await _sut.ValidateAsync(Unprofiled, concatenated, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.MalformedJwt, error.Reason);
        Assert.NotNull(error.Detail);
        Assert.Contains("RFC 9449", error.Detail);
    }

    [Theory]
    [InlineData("openid+jwt")]
    [InlineData("JWT")]
    public async Task ValidateAsync_TypNotDpopJwt_ReturnsInvalidTyp(string typ)
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { Typ = typ }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.InvalidTokenType, error.Reason);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("HS256")]
    [InlineData("HS384")]
    [InlineData("HS512")]
    public async Task ValidateAsync_AlgNotInWhitelist_ReturnsInvalidAlg(string alg)
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { Alg = alg }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.InvalidAlgorithm, error.Reason);
    }

    // FAPI 2.0 section 5.4.1 and FAPI 1.0 Part 2 section 8.6 bound proofs too; ES384 is DPoP's but neither profile's
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.ES384, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.ES384, false)]
    [InlineData(ClientSecurityProfile.None, SigningAlgorithms.ES384, true)]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.ES256, true)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.ES256, true)]
    public async Task ValidateAsync_TheProfilesAlgorithms_BoundTheProof(
        ClientSecurityProfile profile, string alg, bool admitted)
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { Alg = alg }.Build();

        var result = await _sut.ValidateAsync(SecurityProfileRequirements.Resolve(profile), proof, cancellationToken: Ct);

        var refusedForTheAlgorithm = result.TryGetFailure(out var error) && error.Reason == ProofErrorReasons.InvalidAlgorithm;
        Assert.Equal(!admitted, refusedForTheAlgorithm);
    }

    // The JWT core reports an unusable jwk, a malformed crit and a missing header under one category, so it is
    // a header error: invalid_jwk would claim more than is known
    [Fact]
    public async Task ValidateAsync_HeaderMissingJwk_ReturnsInvalidHeader()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { IncludeJwk = false }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.InvalidHeader, error.Reason);

        // The cause is only on Detail, never in a response or a log, because the core writes it by quoting the
        // token. A host reads it off the ProofError its own call returned.
        Assert.Contains("jwk", error.Detail ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_JwkContainsPrivateKeyMaterial_ReturnsInvalidHeader()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { IncludePrivateInJwk = true }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.InvalidHeader, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_SignatureCorrupted_ReturnsSignatureInvalid()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { CorruptSignature = true }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.SignatureInvalid, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_HtmDoesNotMatchRequest_ReturnsHtmMismatch()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { Htm = "GET" }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.HttpMethodMismatch, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_HtuDoesNotMatchRequest_ReturnsHtuMismatch()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow())
        {
            Htu = "https://auth.example.com/different-endpoint",
        }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.HttpUriMismatch, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_IatBeforeToleranceWindow_ReturnsIatOutOfWindow()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow().AddMinutes(-5)).Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.IssuedAtOutOfWindow, error.Reason);
    }

    // The proof is signed with the key in its own header, so iat is whatever the sender wrote
    [Theory]
    [InlineData(99999999999999L)]
    [InlineData(-99999999999999L)]
    public async Task ValidateAsync_IatOutsideTheRepresentableRange_ReturnsIatInvalid(long raw)
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { RawIat = raw }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.IssuedAtInvalid, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_IatAfterToleranceWindow_ReturnsIatOutOfWindow()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow().AddMinutes(5)).Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.IssuedAtOutOfWindow, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_AccessTokenPresentButAthAbsent_ReturnsAthMissing()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()).Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, "some-access-token", Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.AccessTokenHashMissing, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_AthDoesNotMatchAccessToken_ReturnsAthMismatch()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { Ath = "wrong-hash" }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, "some-access-token", Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.AccessTokenHashMismatch, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_JtiMissing_ReturnsJtiMissing()
    {
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { Jti = null }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.JwtIdMissing, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_JtiTooShort_ReturnsJtiMissing()
    {
        // RFC 9449 section 11.1 RECOMMENDS at least 96 bits of effective entropy in the jti
        // claim - anything shorter is rejected to harden the replay defense.
        var proof = new DPoPProofBuilder(_time.GetUtcNow()) { Jti = "short" }.Build();

        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.JwtIdMissing, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_SameJtiPresentedTwice_SecondReturnsReplayDetected()
    {
        // Same builder produces the same jti on every Build() - two consecutive validates
        // exercise the replay-cache integration: first registers the jti, second hits.
        var builder = new DPoPProofBuilder(_time.GetUtcNow());
        var proof = builder.Build();

        var first = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);
        Assert.True(first.TryGetSuccess(out _));

        var second = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);
        Assert.True(second.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.ReplayDetected, error.Reason);
    }

    [Fact]
    public async Task ValidateAsync_LongJtisDifferingOnlyAtTheEnd_AreBothFresh()
    {
        // The reservation holds a digest of the whole jti, so two proofs sharing every character but
        // the last are two identifiers, not one cut short.
        var common = new string('j', 16 * 1024);
        var first = new DPoPProofBuilder(_time.GetUtcNow()) { Jti = common + "1" }.Build();
        var second = new DPoPProofBuilder(_time.GetUtcNow()) { Jti = common + "2" }.Build();

        Assert.True((await _sut.ValidateAsync(Unprofiled, first, cancellationToken: Ct)).TryGetSuccess(out var proof));
        Assert.True((await _sut.ValidateAsync(Unprofiled, second, cancellationToken: Ct)).TryGetSuccess(out _));
        Assert.Equal(common + "1", proof.JwtId);
    }

    [Fact]
    public async Task ValidateAsync_JtisDifferingOnlyInANonAsciiCharacter_AreBothFresh()
    {
        // The digest is taken over the jti's UTF-8 bytes: an encoding that folds characters it cannot
        // represent would make the second, fresh proof read as a replay of the first.
        var first = new DPoPProofBuilder(_time.GetUtcNow()) { Jti = "jti-with-accent-\u00e9-0123456789" }.Build();
        var second = new DPoPProofBuilder(_time.GetUtcNow()) { Jti = "jti-with-accent-\u00e8-0123456789" }.Build();

        Assert.True((await _sut.ValidateAsync(Unprofiled, first, cancellationToken: Ct)).TryGetSuccess(out _));
        Assert.True((await _sut.ValidateAsync(Unprofiled, second, cancellationToken: Ct)).TryGetSuccess(out _));
    }

    [Theory]
    [InlineData("not.a.jwt.with.too.many.parts")]
    [InlineData("only.two")]
    [InlineData("")]
    public async Task ValidateAsync_MalformedJwt_ReturnsMalformedJwt(string proof)
    {
        var result = await _sut.ValidateAsync(Unprofiled, proof, cancellationToken: Ct);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ProofErrorReasons.MalformedJwt, error.Reason);
    }
}