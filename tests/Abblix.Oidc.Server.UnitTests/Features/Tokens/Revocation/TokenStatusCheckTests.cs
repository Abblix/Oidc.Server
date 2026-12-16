// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using System.Threading;
using System;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Revocation;

public class TokenStatusCheckTests
{
    private const string ActiveJwtId = "rt_jti_active";
    private const string GrantId = "grant_001";
    private const string Subject = "user_42";
    private const string SessionId = "session_7";
    private const string ClientId = "client_1";
    private const string SectorIdentifier = "https://sector.example.com/uris.json";

    // A cutoff names a principal in this server's namespace, so it applies only to tokens this server
    // issued. Every payload in this class therefore has to say who issued it.
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;

    private static readonly ISubjectTypeConverter SubjectConverter = new FixedSubjectTypeConverter(
        new SubjectTypeConverter(new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) }));
    private static readonly DateTimeOffset Expiry = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset IssuedAt = new(2024, 1, 15, 11, 0, 0, TimeSpan.Zero);

    private readonly Mock<ITokenRegistry> _registry = new(MockBehavior.Strict);
    private readonly Mock<IRevocationCutoffRegistry> _cutoffs = new(MockBehavior.Strict);
    private readonly Mock<IClientInfoProvider> _clients = new(MockBehavior.Strict);
    private readonly TokenStatusCheck _check;
    private JsonWebToken? _token;

    public TokenStatusCheckTests()
    {
        // The real converter, not a mock: what has to hold is that a pairwise pseudonym opens back into the
        // subject a host revoked, and a stub told to return the right answer proves nothing about that.
        _check = new TokenStatusCheck(
            _registry.Object,
            CutoffChecker(TimeSpan.Zero),
            new GrantRevocation(_registry.Object),
            new RegistrationAccessTokenBinding(Mock.Of<IClientInfoManager>()));

        // No cutoff recorded is the ordinary case, and every test not about cutoffs relies on it.
        _cutoffs
            .Setup(c => c.GetCutoffAsync(
                TestTenant.Matched, It.IsAny<RevocationScope>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((DateTimeOffset?)null);

        // A public client is what every test but the pairwise one carries, and for it the subject in the
        // token is already the subject a host would revoke.
        _clients
            .Setup(p => p.FindClientAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync(new ClientInfo(ClientId) { SubjectType = SubjectTypes.Public });
    }

    // The check cannot tell an attacker from a lagging client, so the whole family goes (RFC 9700 section 4.14.2).
    [Fact]
    public async Task CheckAsync_ReusedRefreshToken_RevokesFamilyAndReportsAlreadyUsed()
    {
        Checking(RefreshToken(GrantId));
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, GrantId)).ReturnsAsync(JsonWebTokenStatus.Unknown);
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, ActiveJwtId)).ReturnsAsync(JsonWebTokenStatus.Used);
        _registry
            .Setup(r => r.SetStatusAsync(TestTenant.Matched, GrantId, JsonWebTokenStatus.Revoked, Expiry))
            .Returns(Task.CompletedTask);

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenAlreadyUsed, error.Error);
        _registry.Verify(r => r.SetStatusAsync(TestTenant.Matched, GrantId, JsonWebTokenStatus.Revoked, Expiry), Times.Once);
    }

    [Fact]
    public async Task CheckAsync_ActiveTokenOfRevokedFamily_IsRejected()
    {
        Checking(RefreshToken(GrantId));
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, GrantId)).ReturnsAsync(JsonWebTokenStatus.Revoked);

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenRevoked, error.Error);
        _registry.Verify(r => r.GetStatusAsync(It.IsAny<TenantDefinition>(), ActiveJwtId), Times.Never);
    }

    [Fact]
    public async Task CheckAsync_LiveRefreshToken_PassesThrough()
    {
        var token = RefreshToken(GrantId);
        Checking(token);
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, GrantId)).ReturnsAsync(JsonWebTokenStatus.Unknown);
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, ActiveJwtId)).ReturnsAsync(JsonWebTokenStatus.Unknown);

        var result = await CheckAsync();

        Assert.True(result.TryGetSuccess(out var validated));
        Assert.Same(token, validated);
    }

    [Fact]
    public async Task CheckAsync_UsedTokenWithoutFamily_RejectsWithoutTouchingAnyFamily()
    {
        Checking(RefreshToken(grantId: null));
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, ActiveJwtId)).ReturnsAsync(JsonWebTokenStatus.Used);

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenAlreadyUsed, error.Error);
        _registry.Verify(
            r => r.SetStatusAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<JsonWebTokenStatus>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    [Fact]
    public async Task CheckAsync_TokenIssuedBeforeTheSubjectCutoff_IsRejected()
    {
        Checking(RefreshToken(GrantId));
        SetupCutoff(RevocationScope.Subject, Subject, IssuedAt.AddSeconds(1));

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenRevoked, error.Error);
    }

    [Fact]
    public async Task CheckAsync_TokenIssuedAfterTheSubjectCutoff_IsAccepted()
    {
        Checking(RefreshToken(GrantId));
        SetupCutoff(RevocationScope.Subject, Subject, IssuedAt.AddSeconds(-1));
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, GrantId)).ReturnsAsync(JsonWebTokenStatus.Unknown);
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, ActiveJwtId)).ReturnsAsync(JsonWebTokenStatus.Unknown);

        var result = await CheckAsync();

        Assert.True(result.TryGetSuccess(out _));
        _cutoffs.Verify(
            c => c.GetCutoffAsync(TestTenant.Matched, RevocationScope.Subject, Subject, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task CheckAsync_TokenOfACutOffSession_IsRejected()
    {
        Checking(RefreshToken(GrantId));
        SetupCutoff(RevocationScope.Session, SessionId, IssuedAt.AddSeconds(1));

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenRevoked, error.Error);
    }

    // RFC 7519 section 4.1.7 makes jti OPTIONAL, so the cutoff cannot hang on the per-token checks.
    [Fact]
    public async Task CheckAsync_TokenWithoutAnIdentifier_IsStillReachedByACutoff()
    {
        Checking(new JsonWebToken
        {
            Payload =
            {
                Issuer = Issuer,
                ExpiresAt = Expiry,
                Subject = Subject,
                IssuedAt = IssuedAt,
            }
        });
        SetupCutoff(RevocationScope.Subject, Subject, IssuedAt.AddSeconds(1));

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenRevoked, error.Error);
    }

    [Fact]
    public async Task CheckAsync_TokenWithoutAnIssueTime_IsNotReachedByACutoff()
    {
        Checking(new JsonWebToken
        {
            Payload =
            {
                Issuer = Issuer,
                JwtId = ActiveJwtId,
                ExpiresAt = Expiry,
                Subject = Subject,
            }
        });
        SetupCutoff(RevocationScope.Subject, Subject, Expiry);
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, ActiveJwtId)).ReturnsAsync(JsonWebTokenStatus.Unknown);

        var result = await CheckAsync();

        Assert.True(result.TryGetSuccess(out _));

        // Nothing was even asked: with no issue time there is nothing to measure, so the store is not
        // consulted at all. Without this the test passes over a decorator that ignores cutoffs entirely.
        _cutoffs.Verify(
            c => c.GetCutoffAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<RevocationScope>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task CheckAsync_PairwiseTokenOfARevokedSubject_IsRejected()
    {
        var pairwiseClient = new ClientInfo(ClientId)
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = SectorIdentifier,
        };
        _clients.Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId)).ReturnsAsync(pairwiseClient);

        var pseudonym = SubjectConverter.Convert(SingleIssuer.Tenant, Subject, pairwiseClient);
        // The fixture is only meaningful if the two actually differ
        Assert.NotEqual(Subject, pseudonym);

        Checking(new JsonWebToken
        {
            Payload =
            {
                Issuer = Issuer,
                JwtId = ActiveJwtId,
                ExpiresAt = Expiry,
                Subject = pseudonym,
                ClientId = ClientId,
                IssuedAt = IssuedAt,
            }
        });

        // The host revokes the subject it knows, which is the real one.
        SetupCutoff(RevocationScope.Subject, Subject, IssuedAt.AddSeconds(1));

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenRevoked, error.Error);
    }

    // The logout endpoint reads id_token_hint without lifetime: the cutoff its own logout writes would
    // otherwise refuse the hint on a retry.
    [Fact]
    public async Task CheckAsync_WhenTheCallerDoesNotValidateLifetime_ACutoffDoesNotRefuse()
    {
        Checking(RefreshToken(GrantId));
        SetupCutoff(RevocationScope.Session, SessionId, IssuedAt.AddSeconds(1));
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, GrantId)).ReturnsAsync(JsonWebTokenStatus.Unknown);
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, ActiveJwtId)).ReturnsAsync(JsonWebTokenStatus.Unknown);

        var result = await CheckAsync(ValidationOptions.Default & ~ValidationOptions.ValidateLifetime);

        Assert.True(result.TryGetSuccess(out _));

        // The store is not consulted at all, so this cannot pass by the cutoff happening to be absent.
        _cutoffs.Verify(
            c => c.GetCutoffAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<RevocationScope>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    private void SetupCutoff(RevocationScope scope, string principal, DateTimeOffset cutoff)
        => _cutoffs
            .Setup(c => c.GetCutoffAsync(TestTenant.Matched, scope, principal, It.IsAny<CancellationToken>()))
            .ReturnsAsync(cutoff);

    private void Checking(JsonWebToken token) => _token = token;

    private Task<Result<JsonWebToken, JwtValidationError>> CheckAsync(
        ValidationOptions options = ValidationOptions.Default)
        => _check.CheckAsync(SingleIssuer.Tenant, _clients.Object, Checked, options);

    private JsonWebToken Checked => _token ?? throw new InvalidOperationException("No token is being checked.");


    private IRevocationCutoffChecker CutoffChecker(TimeSpan skew) => new RevocationCutoffChecker(
        NullLogger<RevocationCutoffChecker>.Instance,
        _cutoffs.Object,
        Options.Create(new OidcOptions { ReplicaClockSkew = skew }),
        SubjectConverter);

    private static JsonWebToken RefreshToken(string? grantId) => new()
    {
        Payload =
        {
            Issuer = Issuer,
            JwtId = ActiveJwtId,
            ExpiresAt = Expiry,
            GrantId = grantId,
            Subject = Subject,
            SessionId = SessionId,
            IssuedAt = IssuedAt,
        }
    };

    [Fact]
    public async Task CheckAsync_TokenFromAnotherIssuer_IsNotReachedByACutoff()
    {
        Checking(new JsonWebToken
        {
            Payload =
            {
                Issuer = "https://partner.example.net",
                JwtId = ActiveJwtId,
                ExpiresAt = Expiry,
                Subject = Subject,
                IssuedAt = IssuedAt,
            }
        });
        SetupCutoff(RevocationScope.Subject, Subject, Expiry);
        _registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, ActiveJwtId)).ReturnsAsync(JsonWebTokenStatus.Unknown);

        var result = await CheckAsync();

        Assert.True(result.TryGetSuccess(out _));

        // Nothing was asked of the cutoff store: a foreign subject is not a principal we record cutoffs for,
        // so the question is not one to ask rather than one to answer negatively.
        _cutoffs.Verify(
            c => c.GetCutoffAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<RevocationScope>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    // No cutoff is recorded against a pseudonym, so falling back to the sealed value would accept the token.
    [Fact]
    public async Task CheckAsync_PairwisePseudonymThatCannotBeOpened_IsRefused()
    {
        var pairwiseClient = new ClientInfo(ClientId)
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = SectorIdentifier,
        };
        _clients.Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId)).ReturnsAsync(pairwiseClient);

        Checking(new JsonWebToken
        {
            Payload =
            {
                Issuer = Issuer,
                JwtId = ActiveJwtId,
                ExpiresAt = Expiry,

                // Not a pseudonym this converter sealed, so opening it fails - the state a salt rotation
                // leaves every previously issued token in.
                Subject = "not-a-pseudonym-this-server-sealed",
                ClientId = ClientId,
                IssuedAt = IssuedAt,
            }
        });

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenRevoked, error.Error);
    }

    [Fact]
    public async Task CheckAsync_TokenNamingAClientThatIsGone_IsRefused()
    {
        _clients.Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId)).ReturnsAsync(ClientAbsence.Unknown);

        Checking(new JsonWebToken
        {
            Payload =
            {
                Issuer = Issuer,
                JwtId = ActiveJwtId,
                ExpiresAt = Expiry,
                Subject = Subject,
                ClientId = ClientId,
                IssuedAt = IssuedAt,
            }
        });

        var result = await CheckAsync();

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenRevoked, error.Error);
    }

    [Fact]
    public async Task CheckAsync_TokenIssuedWithinTheSkewAfterACutoff_IsStillRefused()
    {
        var check = new TokenStatusCheck(
            _registry.Object,
            CutoffChecker(TimeSpan.FromMinutes(1)),
            new GrantRevocation(_registry.Object),
            new RegistrationAccessTokenBinding(Mock.Of<IClientInfoManager>()));

        Checking(new JsonWebToken
        {
            Payload =
            {
                Issuer = Issuer,
                JwtId = ActiveJwtId,
                ExpiresAt = Expiry,
                Subject = Subject,
                IssuedAt = IssuedAt,
            }
        });

        // Recorded half a minute before this token says it was minted, which is what a lagging clock on the
        // revoking instance looks like from here.
        SetupCutoff(RevocationScope.Subject, Subject, IssuedAt.AddSeconds(-30));

        var result = await check.CheckAsync(SingleIssuer.Tenant, _clients.Object, Checked, ValidationOptions.Default);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.TokenRevoked, error.Error);
    }
}
