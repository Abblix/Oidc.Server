// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Claims;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils.Collections;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace Abblix.Oidc.Server.AspNetCore.UnitTests;

public class AuthenticationSchemeAdapterTests
{
	private const string Scheme = CookieAuthenticationDefaults.AuthenticationScheme;

	private readonly Mock<IHttpContextAccessor> _httpContextAccessor;
	private readonly DefaultHttpContext _httpContext;
	private readonly AuthenticationSchemeAdapter _adapter;

	public AuthenticationSchemeAdapterTests()
	{
		_httpContextAccessor = new Mock<IHttpContextAccessor>(MockBehavior.Strict);
		_httpContext = new DefaultHttpContext();
		_httpContextAccessor.Setup(x => x.HttpContext).Returns(_httpContext);

		_adapter = new AuthenticationSchemeAdapter(_httpContextAccessor.Object, Scheme);
	}

	private static AuthSession Session(JsonObject? additionalClaims = null, string identityProvider = "TestProvider") => new(
		Subject: "user123",
		SessionId: "session456",
		AuthenticationTime: DateTimeOffset.FromUnixTimeSeconds(1_700_000_000),
		IdentityProvider: identityProvider)
	{
		AdditionalClaims = additionalClaims,
	};

	/// <summary>
	/// Runs a full write→read cycle: SignInAsync builds the principal/properties the cookie handler would persist,
	/// and AuthenticateAsync reconstructs the <see cref="AuthSession"/> from exactly those - the round-trip the
	/// production flow performs across two requests.
	/// </summary>
	private async Task<AuthSession?> RoundTripAsync(AuthSession input, AuthenticationSchemeAdapter? adapter = null)
	{
		ClaimsPrincipal? captured = null;
		AuthenticationProperties? capturedProps = null;

		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.SignInAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.Callback<HttpContext, string, ClaimsPrincipal, AuthenticationProperties>((_, _, p, props) =>
			{
				captured = p;
				capturedProps = props;
			})
			.Returns(Task.CompletedTask);
		authService
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme))
			.ReturnsAsync(() => captured is null
				? AuthenticateResult.NoResult()
				: AuthenticateResult.Success(new AuthenticationTicket(captured, capturedProps, Scheme)));

		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).BuildServiceProvider();

		adapter ??= _adapter;
		await adapter.SignInAsync(input);
		return await adapter.AuthenticateAsync();
	}

	/// <summary>Sets up AuthenticateAsync to return the given principal, simulating an arbitrary cookie under the scheme.</summary>
	private Mock<IAuthenticationService> SetupAuthenticate(ClaimsPrincipal principal, AuthenticationProperties? properties = null)
	{
		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme))
			.ReturnsAsync(AuthenticateResult.Success(new AuthenticationTicket(principal, properties, Scheme)));
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).BuildServiceProvider();
		return authService;
	}

	private void SetupSignIn()
	{
		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.SignInAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.Returns(Task.CompletedTask);
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).BuildServiceProvider();
	}

	// ---------- Round-trip fidelity ----------

	[Fact]
	public async Task RoundTrip_PreservesStandardSessionFields()
	{
		var result = await RoundTripAsync(Session());

		Assert.NotNull(result);
		Assert.Equal("user123", result!.Subject);
		Assert.Equal("session456", result.SessionId);
		Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), result.AuthenticationTime);
		Assert.Equal("TestProvider", result.IdentityProvider);
	}

	[Theory]
	[InlineData("a string")]
	[InlineData("true")]
	[InlineData("42")]
	public async Task RoundTrip_StringAdditionalClaim_StaysString(string value)
	{
		var result = await RoundTripAsync(Session(new JsonObject { ["s"] = JsonValue.Create(value) }));

		Assert.Equal(value, (string)result!.AdditionalClaims!["s"]!);
	}

	[Fact]
	public async Task RoundTrip_PrimitiveAdditionalClaims_PreserveValues()
	{
		var result = await RoundTripAsync(Session(new JsonObject
		{
			["b"] = JsonValue.Create(true),
			["i"] = JsonValue.Create(42),
			["l"] = JsonValue.Create(9_000_000_000L),
			["d"] = JsonValue.Create(45.67),
		}));

		var claims = result!.AdditionalClaims!;
		Assert.True(claims["b"]!.GetValue<bool>());
		Assert.Equal(42, claims["i"]!.GetValue<int>());
		Assert.Equal(9_000_000_000L, claims["l"]!.GetValue<long>());
		Assert.Equal(45.67, claims["d"]!.GetValue<double>());
	}

	[Fact]
	public async Task RoundTrip_ArrayAdditionalClaim_StaysJsonArray()
	{
		var result = await RoundTripAsync(Session(new JsonObject { ["roles"] = new JsonArray("admin", "user") }));

		var roles = Assert.IsType<JsonArray>(result!.AdditionalClaims!["roles"]);
		Assert.Equal(["admin", "user"], roles.Select(n => (string)n!));
	}

	[Fact]
	public async Task RoundTrip_ObjectAdditionalClaim_StaysJsonObject()
	{
		var result = await RoundTripAsync(Session(new JsonObject { ["address"] = new JsonObject { ["city"] = "Astana" } }));

		var address = Assert.IsType<JsonObject>(result!.AdditionalClaims!["address"]);
		Assert.Equal("Astana", (string)address["city"]!);
	}

	[Fact]
	public async Task RoundTrip_UnspecifiedDateTime_PreservesValueWithoutBakingLocalOffset()
	{
		// A DateTime with Kind=Unspecified must come back identical, not silently shifted by the server's local
		// offset (which DateTimeOffset.Parse would otherwise assume). Compared via the original's JSON form, so the
		// assertion is machine-independent while the bug (local-offset bake-in) makes the round-trip diverge.
		var dateTime = new DateTime(2009, 6, 15, 13, 45, 30, DateTimeKind.Unspecified);

		var result = await RoundTripAsync(Session(new JsonObject { ["ts"] = JsonValue.Create(dateTime) }));

		Assert.Equal(JsonValue.Create(dateTime).ToJsonString(), result!.AdditionalClaims!["ts"]!.ToJsonString());
	}

	[Fact]
	public async Task RoundTrip_DateTimeOffset_PreservesInstantAndOffset()
	{
		var value = new DateTimeOffset(2009, 6, 15, 13, 45, 30, TimeSpan.FromHours(-7));

		var result = await RoundTripAsync(Session(new JsonObject { ["ts"] = JsonValue.Create(value) }));

		Assert.Equal(JsonValue.Create(value).ToJsonString(), result!.AdditionalClaims!["ts"]!.ToJsonString());
	}

	[Fact]
	public async Task RoundTrip_AmrAndAffectedClientIds_Preserved()
	{
		var input = Session() with
		{
			AuthenticationMethodReferences = ["pwd", "otp"],
			AffectedClientIds = ["client-a", "client-b"],
		};

		var result = await RoundTripAsync(input);

		Assert.Equal(["pwd", "otp"], result!.AuthenticationMethodReferences);
		Assert.Equal(["client-a", "client-b"], result.AffectedClientIds);
	}

	[Fact]
	public async Task SignInAsync_AdditionalClaimCollidingWithReservedName_IsNotInjected()
	{
		// An AdditionalClaims entry keyed on a reserved/adapter-managed claim name must not overwrite or duplicate
		// the managed claim. After round-trip the reserved value stays the one the adapter set.
		var input = Session(new JsonObject { [JwtClaimTypes.Subject] = JsonValue.Create("attacker") });

		var result = await RoundTripAsync(input);

		Assert.Equal("user123", result!.Subject);
		Assert.True(result.AdditionalClaims is null || !result.AdditionalClaims.ContainsKey(JwtClaimTypes.Subject));
	}

	[Fact]
	public async Task SignInAsync_StampsTheMomentOfTheSignIn_WhateverTheSessionSays()
	{
		var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
		var clock = new Mock<TimeProvider>();
		clock.Setup(c => c.GetUtcNow()).Returns(now);
		var adapter = new AuthenticationSchemeAdapter(_httpContextAccessor.Object, Scheme, clock.Object);

		var result = await RoundTripAsync(Session() with { SignedInAt = now.AddHours(-1) }, adapter);

		Assert.Equal(now, result!.SignedInAt);
		Assert.Null(result.AdditionalClaims);
	}

	// Recording one more client on the session the cookie holds is the server's own doing, not the end user's.
	[Theory]
	[InlineData("user123", "session456", 1_700_000_000, new[] { "a", "b" }, true)]
	[InlineData("user123", "session456", 1_700_000_000, new[] { "a" }, false)]
	[InlineData("user123", "session456", 1_700_000_000, new[] { "b", "c" }, false)]
	[InlineData("user123", "another", 1_700_000_000, new[] { "a", "b" }, false)]
	[InlineData("another", "session456", 1_700_000_000, new[] { "a", "b" }, false)]
	[InlineData("user123", "session456", 1_700_000_060, new[] { "a", "b" }, false)]
	public async Task SignInAsync_KeepsTheMoment_OnlyWhenItRecordsAnotherClient(
		string subject, string sessionId, long authenticatedAt, string[] clients, bool kept)
	{
		var signedInAt = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
		var now = signedInAt.AddMinutes(1);
		var clock = new Mock<TimeProvider>();
		clock.SetupSequence(c => c.GetUtcNow()).Returns(signedInAt).Returns(now);
		var adapter = new AuthenticationSchemeAdapter(_httpContextAccessor.Object, Scheme, clock.Object);
		await RoundTripAsync(Session() with { AffectedClientIds = new ConcurrentSet<string>(["a"]) }, adapter);

		await adapter.SignInAsync(Session() with
		{
			Subject = subject,
			SessionId = sessionId,
			AuthenticationTime = DateTimeOffset.FromUnixTimeSeconds(authenticatedAt),
			AffectedClientIds = new ConcurrentSet<string>(clients),
		});

		Assert.Equal(kept ? signedInAt : now, (await adapter.AuthenticateAsync())!.SignedInAt);
	}

	[Fact]
	public async Task SignInAsync_RecordingAnotherClientOnASessionWithoutAMoment_InventsNone()
	{
		var identity = new ClaimsIdentity([
			new Claim(JwtClaimTypes.Subject, "user123"),
			new Claim(JwtClaimTypes.SessionId, "session456"),
			new Claim(JwtClaimTypes.AuthenticationTime, "1700000000")
		], Scheme);
		var authentication = SetupAuthenticate(new ClaimsPrincipal(identity));
		AuthenticationProperties? written = null;
		authentication
			.Setup(x => x.SignInAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.Callback<HttpContext, string, ClaimsPrincipal, AuthenticationProperties>((_, _, _, properties) => written = properties)
			.Returns(Task.CompletedTask);

		await _adapter.SignInAsync(Session() with { AffectedClientIds = new ConcurrentSet<string>(["a"]) });

		Assert.NotNull(written);
		Assert.DoesNotContain("abblix_signed_in_at", written.Items.Keys);
	}

	[Theory]
	[InlineData(null)]
	[InlineData("not-a-moment")]
	[InlineData("999999999999999")]
	public async Task AuthenticateAsync_WithoutAReadableSignInMoment_KeepsTheSession(string? signedInAt)
	{
		var identity = new ClaimsIdentity([
			new Claim(JwtClaimTypes.Subject, "user"),
			new Claim(JwtClaimTypes.SessionId, "s"),
			new Claim(JwtClaimTypes.AuthenticationTime, "1700000000")
		], Scheme);
		SetupAuthenticate(
			new ClaimsPrincipal(identity),
			new AuthenticationProperties(new Dictionary<string, string?> { ["abblix_signed_in_at"] = signedInAt }));

		var result = await _adapter.AuthenticateAsync();

		Assert.NotNull(result);
		Assert.Null(result!.SignedInAt);
	}

	// ---------- Robustness: a foreign/malformed cookie under the same scheme is "no session", not a 500 ----------

	[Fact]
	public async Task AuthenticateAsync_CookieWithoutSessionId_ReturnsNull()
	{
		// A plain host login cookie under the shared "Cookies" scheme: it has sub but no OIDC sid/auth_time.
		var identity = new ClaimsIdentity([new Claim(JwtClaimTypes.Subject, "user")], Scheme);
		SetupAuthenticate(new ClaimsPrincipal(identity));

		Assert.Null(await _adapter.AuthenticateAsync());
	}

	[Fact]
	public async Task AuthenticateAsync_CookieWithoutSubject_ReturnsNull()
	{
		var identity = new ClaimsIdentity([
			new Claim(JwtClaimTypes.SessionId, "s"),
			new Claim(JwtClaimTypes.AuthenticationTime, "1700000000")
		], Scheme);
		SetupAuthenticate(new ClaimsPrincipal(identity));

		Assert.Null(await _adapter.AuthenticateAsync());
	}

	[Fact]
	public async Task AuthenticateAsync_MalformedAuthenticationTime_ReturnsNull()
	{
		var identity = new ClaimsIdentity([
			new Claim(JwtClaimTypes.Subject, "user"),
			new Claim(JwtClaimTypes.SessionId, "s"),
			new Claim(JwtClaimTypes.AuthenticationTime, "not-a-number")
		], Scheme);
		SetupAuthenticate(new ClaimsPrincipal(identity));

		Assert.Null(await _adapter.AuthenticateAsync());
	}

	[Fact]
	public async Task AuthenticateAsync_OutOfRangeAuthenticationTime_ReturnsNull()
	{
		var identity = new ClaimsIdentity([
			new Claim(JwtClaimTypes.Subject, "user"),
			new Claim(JwtClaimTypes.SessionId, "s"),
			new Claim(JwtClaimTypes.AuthenticationTime, long.MaxValue.ToString(System.Globalization.CultureInfo.InvariantCulture))
		], Scheme);
		SetupAuthenticate(new ClaimsPrincipal(identity));

		Assert.Null(await _adapter.AuthenticateAsync());
	}

	[Fact]
	public async Task AuthenticateAsync_NotAuthenticated_ReturnsNull()
	{
		SetupAuthenticate(new ClaimsPrincipal(new ClaimsIdentity()));

		Assert.Null(await _adapter.AuthenticateAsync());
	}

	// ---------- Fail-fast: an empty IdentityProvider would produce an unreadable session (silent login loop) ----------

	[Fact]
	public async Task SignInAsync_EmptyIdentityProvider_Throws()
	{
		SetupSignIn();

		await Assert.ThrowsAsync<ArgumentException>(() => _adapter.SignInAsync(Session(identityProvider: "")));
	}

	[Fact]
	public async Task SignInAsync_NonEmptyIdentityProvider_DoesNotThrow()
	{
		SetupSignIn();

		var exception = await Record.ExceptionAsync(() => _adapter.SignInAsync(Session()));
		Assert.Null(exception);
	}
}
