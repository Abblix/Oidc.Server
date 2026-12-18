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
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;

namespace Abblix.Oidc.Server.AspNetCore.UnitTests;

public class AuthenticationSchemeAdapterTests
{
	private const string Scheme = CookieAuthenticationDefaults.AuthenticationScheme;

	private readonly Mock<IHttpContextAccessor> _httpContextAccessor;
	private readonly DefaultHttpContext _httpContext;
	private readonly FakeTimeProvider _clock = new(DateTimeOffset.UnixEpoch.AddYears(56));
	private readonly AuthenticationSchemeAdapter _adapter;
	private readonly List<string> _calls = [];

	private readonly ServedTenant _servedTenant = new();

	public AuthenticationSchemeAdapterTests()
	{
		_httpContextAccessor = new Mock<IHttpContextAccessor>(MockBehavior.Strict);
		_httpContext = new DefaultHttpContext();
		_httpContextAccessor.Setup(x => x.HttpContext).Returns(_httpContext);

		var terminator = new Mock<IAuthSessionTerminator>(MockBehavior.Strict);
		terminator
			.Setup(t => t.TerminateAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<string>()))
			.Callback((TenantDefinition tenant, string sessionId, string subject)
				=> _calls.Add($"terminate {tenant.Id} {sessionId} {subject}"))
			.ReturnsAsync((TenantDefinition _, string sessionId, string subject) => new LogoutContext(sessionId, subject, "issuer"));

		_adapter = new AuthenticationSchemeAdapter(_httpContextAccessor.Object, terminator.Object, _clock, Scheme);
	}

	private static AuthSession Session(JsonObject? additionalClaims = null, string identityProvider = "TestProvider") => new(
		Subject: "user123",
		SessionId: "session456",
		AuthenticationTime: DateTimeOffset.FromUnixTimeSeconds(1_700_000_000),
		IdentityProvider: identityProvider)
	{
		AdditionalClaims = additionalClaims,
	};

	private async Task<AuthSession?> RoundTripAsync(AuthSession input)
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

		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();

		await _adapter.SignInAsync(input);

		// Read on the next request, which parses the cookie instead of answering with the session just written.
		NextRequest();
		return await _adapter.AuthenticateAsync();
	}

	private void SetupAuthenticate(ClaimsPrincipal principal)
	{
		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme))
			.ReturnsAsync(AuthenticateResult.Success(new AuthenticationTicket(principal, null, Scheme)));
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();
	}

	private void SetupSignIn()
	{
		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.SignInAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.Returns(Task.CompletedTask);
		authService
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme))
			.ReturnsAsync(AuthenticateResult.NoResult());
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();
	}

	// One cookie across requests: each sign-in's principal is handed to the next read.
	private void SetupCookie()
	{
		ClaimsPrincipal? written = null;
		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.SignInAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.Callback<HttpContext, string, ClaimsPrincipal, AuthenticationProperties>((_, _, p, _) => written = p)
			.Returns(Task.CompletedTask);
		authService
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme))
			.ReturnsAsync(() => written is null
				? AuthenticateResult.NoResult()
				: AuthenticateResult.Success(new AuthenticationTicket(written, Scheme)));
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();
	}

	// What a request remembers of its own writes does not carry over to the next one.
	private void NextRequest() => _httpContext.Items.Clear();

	[Fact]
	public async Task SignInAsync_WithoutASession_WritesTheSessionGivenAndEndsNone()
	{
		SetupCookie();

		var result = await _adapter.SignInAsync(Session());

		Assert.Equal("session456", result.Session.SessionId);
		Assert.Empty(result.EndedSessions);
		Assert.Empty(_calls);
	}

	[Fact]
	public async Task SignInAsync_OverAnotherPersonsSession_EndsIt()
	{
		SetupCookie();
		await _adapter.SignInAsync(Session() with { Subject = "alice", SessionId = "alice-session" });
		NextRequest();

		var result = await _adapter.SignInAsync(Session() with { Subject = "bob", SessionId = "bob-session" });

		Assert.Equal("bob-session", result.Session.SessionId);
		var ended = Assert.Single(result.EndedSessions);
		Assert.Equal(("alice", "alice-session"), (ended.Subject, ended.SessionId));
		Assert.Equal([$"terminate {TestTenantAccess.Main} alice-session alice"], _calls);
		NextRequest();
		Assert.Equal("bob-session", (await _adapter.AuthenticateAsync())!.SessionId);
	}

	// The replaced session is ended only once the new cookie is written, so a refused sign-in signs nobody out.
	[Fact]
	public async Task SignInAsync_TheSchemeRefuses_EndsNothing()
	{
		SetupCookie();
		await _adapter.SignInAsync(Session() with { Subject = "alice", SessionId = "alice-session" });
		NextRequest();
		var refusing = new Mock<IAuthenticationService>();
		refusing
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme))
			.ReturnsAsync(await _httpContext.RequestServices.GetRequiredService<IAuthenticationService>()
				.AuthenticateAsync(_httpContext, Scheme));
		refusing
			.Setup(x => x.SignInAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.ThrowsAsync(new InvalidOperationException("the scheme refused"));
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(refusing.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();

		await Assert.ThrowsAsync<InvalidOperationException>(
			() => _adapter.SignInAsync(Session() with { Subject = "bob", SessionId = "bob-session" }));

		Assert.Empty(_calls);
	}

	[Fact]
	public async Task SignInAsync_OverTheSamePersonsSession_ContinuesItUnderItsIdentifier()
	{
		SetupCookie();
		await _adapter.SignInAsync(Session() with { SessionId = "first-session" });
		NextRequest();
		var reauthenticatedAt = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

		var result = await _adapter.SignInAsync(
			Session() with { SessionId = "second-session", AuthenticationTime = reauthenticatedAt });

		Assert.Equal("first-session", result.Session.SessionId);
		Assert.Empty(result.EndedSessions);
		Assert.Empty(_calls);
		NextRequest();
		var written = await _adapter.AuthenticateAsync();
		Assert.Equal(("first-session", reauthenticatedAt), (written!.SessionId, written.AuthenticationTime));
	}

	// Subjects are identifiers compared exactly, so two differing only in case are two people.
	[Fact]
	public async Task SignInAsync_OverASubjectDifferingOnlyInCase_EndsIt()
	{
		SetupCookie();
		await _adapter.SignInAsync(Session() with { Subject = "alice", SessionId = "first-session" });
		NextRequest();

		var result = await _adapter.SignInAsync(Session() with { Subject = "Alice", SessionId = "second-session" });

		Assert.Equal("second-session", result.Session.SessionId);
		Assert.Single(result.EndedSessions);
	}

	// Within one request the scheme keeps answering with the cookie it arrived with, so a sign-in replaces the
	// session this request wrote last.
	[Fact]
	public async Task SignInAsync_TwiceInOneRequest_EndsWhatTheFirstWrote()
	{
		SetupSignIn();

		await _adapter.SignInAsync(Session() with { Subject = "bob", SessionId = "bob-session" });
		var result = await _adapter.SignInAsync(Session() with { Subject = "carol", SessionId = "carol-session" });

		Assert.Equal("bob-session", Assert.Single(result.EndedSessions).SessionId);
		Assert.Equal([$"terminate {TestTenantAccess.Main} bob-session bob"], _calls);
	}

	[Fact]
	public async Task SignInAsync_AfterSignOutInTheSameRequest_EndsNothing()
	{
		SetupCookie();
		await _adapter.SignInAsync(Session() with { Subject = "alice", SessionId = "alice-session" });
		NextRequest();
		var cookie = _httpContext.RequestServices.GetRequiredService<IAuthenticationService>();
		var arrived = await cookie.AuthenticateAsync(_httpContext, Scheme);
		var signingOut = new Mock<IAuthenticationService>();
		signingOut.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme)).ReturnsAsync(arrived);
		signingOut.Setup(x => x.SignOutAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<AuthenticationProperties>()))
			.Returns(Task.CompletedTask);
		signingOut
			.Setup(x => x.SignInAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.Returns(Task.CompletedTask);
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(signingOut.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();

		await _adapter.SignOutAsync();
		var result = await _adapter.SignInAsync(Session() with { Subject = "bob", SessionId = "bob-session" });

		Assert.Empty(result.EndedSessions);
		Assert.Empty(_calls);
	}

	[Fact]
	public async Task AuthenticateAsync_AfterSignInInTheSameRequest_ReturnsTheSessionWritten()
	{
		SetupSignIn();

		var result = await _adapter.SignInAsync(Session() with { Subject = "bob", SessionId = "bob-session" });

		var read = await _adapter.AuthenticateAsync();
		Assert.Equal(("bob", "bob-session"), (read!.Subject, read.SessionId));
		Assert.Equal(["bob-session"], (await _adapter.GetAvailableAuthSessions()
			.ToArrayAsync(TestContext.Current.CancellationToken)).Select(session => session.SessionId));
		Assert.Equal("bob-session", result.Session.SessionId);
	}

	[Fact]
	public async Task AuthenticateAsync_AfterSignInInTheSameRequest_DropsAdditionalClaimsNamedLikeManagedOnes()
	{
		SetupSignIn();

		await _adapter.SignInAsync(Session(new JsonObject
		{
			[JwtClaimTypes.Subject] = JsonValue.Create("attacker"),
			[IanaClaimTypes.Sid] = JsonValue.Create("forged-session"),
			["tenant"] = JsonValue.Create("acme"),
		}));

		var read = await _adapter.AuthenticateAsync();
		Assert.Equal(("user123", "session456"), (read!.Subject, read.SessionId));
		Assert.Equal(["tenant"], read.AdditionalClaims!.Select(claim => claim.Key));
	}

	// A host carrying on from the sign-in result meets the same filtering as one carrying on from a read.
	[Fact]
	public async Task SignInAsync_ReturnsTheSessionTheCookieHolds()
	{
		SetupSignIn();

		var result = await _adapter.SignInAsync(Session(new JsonObject
		{
			[JwtClaimTypes.Subject] = JsonValue.Create("attacker"),
			["tenant"] = JsonValue.Create("acme"),
		}));

		Assert.Equal("user123", result.Session.Subject);
		Assert.Equal(["tenant"], result.Session.AdditionalClaims!.Select(claim => claim.Key));
	}

	// The cookie's own claim for the sign-in moment must not read back as an additional claim a token carries.
	[Fact]
	public async Task SignInAsync_StampsTheMomentTheSessionWasSignedIn()
	{
		SetupSignIn();
		var signedInAt = _clock.GetUtcNow();

		var result = await _adapter.SignInAsync(Session(new JsonObject { ["tenant"] = JsonValue.Create("acme") }));
		var read = await _adapter.AuthenticateAsync();

		Assert.Equal(signedInAt.ToUnixTimeSeconds(), result.Session.SignedInAt?.ToUnixTimeSeconds());
		Assert.Equal(result.Session.SignedInAt, read!.SignedInAt);
		Assert.Equal(["tenant"], read.AdditionalClaims!.Select(claim => claim.Key));
	}

	[Theory]
	[InlineData("", "session456")]
	[InlineData("user123", "")]
	public async Task SignInAsync_WithoutSubjectOrSessionId_Throws(string subject, string sessionId)
	{
		SetupSignIn();

		await Assert.ThrowsAsync<ArgumentException>(
			() => _adapter.SignInAsync(Session() with { Subject = subject, SessionId = sessionId }));
	}

	[Fact]
	public async Task AuthenticateAsync_AfterSignOutInTheSameRequest_ReturnsNone()
	{
		SetupCookie();
		await _adapter.SignInAsync(Session() with { Subject = "alice", SessionId = "alice-session" });
		NextRequest();
		var arrived = await _httpContext.RequestServices.GetRequiredService<IAuthenticationService>()
			.AuthenticateAsync(_httpContext, Scheme);
		var signingOut = new Mock<IAuthenticationService>();
		signingOut.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme)).ReturnsAsync(arrived);
		signingOut.Setup(x => x.SignOutAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<AuthenticationProperties>()))
			.Returns(Task.CompletedTask);
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(signingOut.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();

		await _adapter.SignOutAsync();

		Assert.Null(await _adapter.AuthenticateAsync());
	}

	[Fact]
	public async Task SignInAsync_RetriedAfterTheSchemeRefused_EndsTheArrivedSession()
	{
		SetupCookie();
		await _adapter.SignInAsync(Session() with { Subject = "alice", SessionId = "alice-session" });
		NextRequest();
		var arrived = await _httpContext.RequestServices.GetRequiredService<IAuthenticationService>()
			.AuthenticateAsync(_httpContext, Scheme);
		var refuseOnce = new Mock<IAuthenticationService>();
		refuseOnce.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme)).ReturnsAsync(arrived);
		refuseOnce
			.SetupSequence(x => x.SignInAsync(It.IsAny<HttpContext>(), Scheme, It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.ThrowsAsync(new InvalidOperationException("the scheme refused"))
			.Returns(Task.CompletedTask);
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(refuseOnce.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();

		await Assert.ThrowsAsync<InvalidOperationException>(
			() => _adapter.SignInAsync(Session() with { Subject = "bob", SessionId = "bob-session" }));
		var result = await _adapter.SignInAsync(Session() with { Subject = "bob", SessionId = "bob-session" });

		Assert.Equal("alice-session", Assert.Single(result.EndedSessions).SessionId);
		Assert.Equal([$"terminate {TestTenantAccess.Main} alice-session alice"], _calls);
	}

	[Fact]
	public async Task SignInAsync_UnderAnotherScheme_DoesNotSeeThisSchemesWrite()
	{
		const string otherScheme = "Other";
		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.SignInAsync(It.IsAny<HttpContext>(), It.IsAny<string>(), It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()))
			.Returns(Task.CompletedTask);
		authService
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), It.IsAny<string>()))
			.ReturnsAsync(AuthenticateResult.NoResult());
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();
		var other = new AuthenticationSchemeAdapter(
			_httpContextAccessor.Object, Mock.Of<IAuthSessionTerminator>(MockBehavior.Strict), _clock, otherScheme);

		await _adapter.SignInAsync(Session() with { Subject = "alice", SessionId = "alice-session" });
		var result = await other.SignInAsync(Session() with { Subject = "bob", SessionId = "bob-session" });

		Assert.Empty(result.EndedSessions);
	}

	[Fact]
	public async Task SignInAsync_TheSamePersonTwiceInOneRequest_KeepsTheFirstIdentifier()
	{
		SetupSignIn();

		await _adapter.SignInAsync(Session() with { SessionId = "first-session" });
		var result = await _adapter.SignInAsync(Session() with { SessionId = "second-session" });

		Assert.Equal("first-session", result.Session.SessionId);
		Assert.Empty(result.EndedSessions);
		Assert.Empty(_calls);
	}

	[Fact]
	public async Task RoundTrip_PreservesStandardSessionFields()
	{
		var result = await RoundTripAsync(Session());

		Assert.NotNull(result);
		Assert.Equal("user123", result.Subject);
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
	public async Task RoundTrip_FloatAndDecimalAdditionalClaims_KeepTheirTypes()
	{
		var result = await RoundTripAsync(Session(new JsonObject
		{
			["f"] = JsonValue.Create(1.5f),
			["m"] = JsonValue.Create(12.345m),
		}));

		var claims = result!.AdditionalClaims!;
		Assert.Equal(1.5f, claims["f"]!.GetValue<float>());
		Assert.Equal(12.345m, claims["m"]!.GetValue<decimal>());
	}

	// A parsed number converts to every wide enough kind, so the order the formats are tried in, not the value,
	// decides the CLR type a host gets back.
	[Theory]
	[InlineData("42", typeof(int))]
	[InlineData("9000000000", typeof(long))]
	[InlineData("1.5", typeof(float))]
	[InlineData("1.23456789012", typeof(double))]
	[InlineData("12345678901234567890", typeof(decimal))]
	public async Task RoundTrip_NumberParsedFromJson_ReadsBackAsFirstKindThatTakesIt(string json, Type expected)
	{
		var result = await RoundTripAsync(Session(new JsonObject { ["n"] = JsonNode.Parse(json) }));

		var value = Assert.IsAssignableFrom<JsonValue>(result!.AdditionalClaims!["n"]);
		Assert.IsType(expected, value.GetValue<object>());
	}

	// Float and double accept longer numbers than they keep, so a parsed number must not be rounded to the
	// narrowest kind that takes it.
	[Theory]
	[InlineData("1.23456789012")]
	[InlineData("0.1")]
	[InlineData("1.0000000000000000001")]
	[InlineData("1E+300")]
	[InlineData("1.23456789012E+30")]
	[InlineData("1.2345678901234567890123E+40")]
	[InlineData("1E-50")]
	[InlineData("1.23456789012E-25")]
	[InlineData("123456789012345678901234567890")]
	[InlineData("1.2345678901234567890123456789012")]
	public async Task RoundTrip_FractionalNumberParsedFromJson_KeepsEveryDigit(string json)
	{
		var result = await RoundTripAsync(Session(new JsonObject { ["n"] = JsonNode.Parse(json) }));

		Assert.Equal(json, result!.AdditionalClaims!["n"]!.ToJsonString());
	}

	[Theory]
	[InlineData(ClaimValueTypes.Boolean)]
	[InlineData(ClaimValueTypes.Integer32)]
	[InlineData(ClaimValueTypes.Integer64)]
	[InlineData(ClaimValueTypes.Double)]
	[InlineData(ClaimValueTypes.DateTime)]
	[InlineData("http://www.w3.org/2001/XMLSchema#float")]
	[InlineData("http://www.w3.org/2001/XMLSchema#decimal")]
	[InlineData("urn:abblix:datetimeoffset")]
	public async Task AuthenticateAsync_TypedClaimThatDoesNotParse_ReadsBackAsString(string valueType)
	{
		SetupAuthenticate(PrincipalWith(new Claim("extra", "[1]", valueType)));

		var extra = (await _adapter.AuthenticateAsync())!.AdditionalClaims!["extra"];

		Assert.Equal("[1]", extra!.GetValue<string>());
	}

	[Fact]
	public async Task AuthenticateAsync_ClaimOfUnknownTypeHoldingJson_ReadsBackAsJson()
	{
		SetupAuthenticate(PrincipalWith(new Claim("extra", "[1]", "urn:unknown")));

		var extra = (await _adapter.AuthenticateAsync())!.AdditionalClaims!["extra"];

		Assert.IsType<JsonArray>(extra);
	}

	private static ClaimsPrincipal PrincipalWith(Claim extra) => new(new ClaimsIdentity([
		new Claim(JwtClaimTypes.Subject, "user"),
		new Claim(IanaClaimTypes.Sid, "s"),
		new Claim(IanaClaimTypes.AuthTime, "1700000000"),
		new Claim(AuthenticationSchemeAdapter.TenantClaimType, TestTenantAccess.Main),
		extra,
	], Scheme));

	private AuthenticationSchemeAdapter AtAcme()
	{
		_servedTenant.Serve("acme");
		return new AuthenticationSchemeAdapter(
			_httpContextAccessor.Object, Mock.Of<IAuthSessionTerminator>(MockBehavior.Strict), _clock, Scheme);
	}

	private sealed class ServedTenant : ITenantAccessor
	{
		public TenantContext? Current { get; private set; } = Of(TestTenantAccess.Main);

		public void Serve(string tenantId) => Current = Of(tenantId);

		private static TenantContext Of(string tenantId) => new()
		{
			Tenant = new TenantDefinition { Id = tenantId, Issuer = new Uri($"https://auth.example.com/{tenantId}") },
		};
	}

	[Fact]
	public async Task AuthenticateAsync_UnderATenant_IgnoresASessionNamingNoTenant()
	{
		SetupAuthenticate(PrincipalWith(new Claim(IanaClaimTypes.Acr, "1")));

		Assert.Null(await AtAcme().AuthenticateAsync());
	}

	// Only the adapter names a session's tenant, or a host claim could pass a tenantless session off as acme's.
	[Fact]
	public async Task SignInAsync_DoesNotLetAnAdditionalClaimNameTheTenant()
	{
		SetupCookie();
		await _adapter.SignInAsync(Session(new JsonObject { ["abblix_tenant"] = "acme" }));
		NextRequest();

		Assert.Null(await AtAcme().AuthenticateAsync());
	}

	[Fact]
	public async Task AuthenticateAsync_UnderAnotherTenant_DoesNotSeeASessionWrittenInThisRequest()
	{
		SetupCookie();
		await AtAcme().SignInAsync(Session());

		_servedTenant.Serve("globex");
		var globex = new AuthenticationSchemeAdapter(
			_httpContextAccessor.Object, Mock.Of<IAuthSessionTerminator>(MockBehavior.Strict), _clock, Scheme);

		Assert.Null(await globex.AuthenticateAsync());
	}

	[Fact]
	public async Task OutsideEveryTenant_NoSessionIsReadAndNoneSignedIn()
	{
		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme))
			.ReturnsAsync(AuthenticateResult.Success(new AuthenticationTicket(
				PrincipalWith(new Claim("abblix_tenant", "acme")), null, Scheme)));
		_httpContext.RequestServices = new ServiceCollection()
			.AddSingleton(authService.Object)
			.AddSingleton(Mock.Of<ITenantAccessor>(accessor => accessor.Current == null))
			.BuildServiceProvider();
		var acme = AtAcme();

		Assert.Null(await acme.AuthenticateAsync());
		await Assert.ThrowsAsync<InvalidOperationException>(() => acme.SignInAsync(Session()));
		authService.Verify(
			x => x.SignInAsync(It.IsAny<HttpContext>(), It.IsAny<string>(), It.IsAny<ClaimsPrincipal>(), It.IsAny<AuthenticationProperties>()),
			Times.Never);
	}

	[Fact]
	public async Task SignInAsync_UnderATenant_IsReadBackThere()
	{
		SetupCookie();
		var acme = AtAcme();
		await acme.SignInAsync(Session());
		NextRequest();

		Assert.Equal("user123", (await acme.AuthenticateAsync())?.Subject);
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
		// Kind=Unspecified must not be shifted by the server's local offset, as DateTimeOffset.Parse assumes;
		// comparing the original's JSON form keeps the assertion machine-independent.
		var dateTime = new DateTime(2009, 6, 15, 13, 45, 30, DateTimeKind.Unspecified);

		var result = await RoundTripAsync(Session(new JsonObject { ["ts"] = JsonValue.Create(dateTime) }));

		Assert.Equal(JsonValue.Create(dateTime).ToJsonString(), result!.AdditionalClaims!["ts"]!.ToJsonString());
	}

	[Fact]
	public async Task RoundTrip_Date_ComesBackAsTheSameDate()
	{
		var birthdate = new DateOnly(1990, 1, 1);

		var result = await RoundTripAsync(Session(new JsonObject { [IanaClaimTypes.Birthdate] = JsonValue.Create(birthdate) }));

		Assert.Equal(birthdate, result!.AdditionalClaims![IanaClaimTypes.Birthdate]!.GetValue<DateOnly>());
	}

	// Issued cookies may tag a DateTime claim written without an offset, which means UTC.
	[Theory]
	[InlineData("2009-06-15T13:45:30.0000000Z")]
	[InlineData("2009-06-15T13:45:30")]
	public async Task AuthenticateAsync_DateTimeClaim_ReadsAsAUtcInstant(string text)
	{
		SetupAuthenticate(PrincipalWith(new Claim("ts", text, ClaimValueTypes.DateTime)));

		var ts = (await _adapter.AuthenticateAsync())!.AdditionalClaims!["ts"]!.GetValue<DateTimeOffset>();

		Assert.Equal(new DateTimeOffset(2009, 6, 15, 13, 45, 30, TimeSpan.Zero), ts);
		Assert.Equal(TimeSpan.Zero, ts.Offset);
	}

	[Fact]
	public async Task RoundTrip_DateTimeOffset_PreservesInstantAndOffset()
	{
		var value = new DateTimeOffset(2009, 6, 15, 13, 45, 30, TimeSpan.FromHours(-7));

		var result = await RoundTripAsync(Session(new JsonObject { ["ts"] = JsonValue.Create(value) }));

		Assert.Equal(JsonValue.Create(value).ToJsonString(), result!.AdditionalClaims!["ts"]!.ToJsonString());
	}

	[Fact]
	public async Task RoundTrip_Amr_Preserved()
	{
		var input = Session() with
		{
			AuthenticationMethodReferences = ["pwd", "otp"],
		};

		var result = await RoundTripAsync(input);

		Assert.Equal(["pwd", "otp"], result!.AuthenticationMethodReferences);
	}

	// Issued cookies may keep the session's clients in the authentication properties; upgrading must not sign
	// their users out.
	[Fact]
	public async Task AuthenticateAsync_CookieCarryingAClientListProperty_StillReadsTheSession()
	{
		var identity = new ClaimsIdentity([
			new Claim(JwtClaimTypes.Subject, "user"),
			new Claim(IanaClaimTypes.Sid, "s"),
			new Claim(IanaClaimTypes.AuthTime, "1700000000"),
			new Claim(AuthenticationSchemeAdapter.TenantClaimType, TestTenantAccess.Main),
		], "TestProvider");

		var properties = new AuthenticationProperties();
		properties.SetString("AffectedClientIds", "[\"client-a\"]");

		var authService = new Mock<IAuthenticationService>();
		authService
			.Setup(x => x.AuthenticateAsync(It.IsAny<HttpContext>(), Scheme))
			.ReturnsAsync(AuthenticateResult.Success(
				new AuthenticationTicket(new ClaimsPrincipal(identity), properties, Scheme)));
		_httpContext.RequestServices = new ServiceCollection().AddSingleton(authService.Object).AddSingleton<ITenantAccessor>(_servedTenant).BuildServiceProvider();

		var result = await _adapter.AuthenticateAsync();

		Assert.Equal("s", result?.SessionId);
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

	// A foreign or malformed cookie under the same scheme is no session, not a 500.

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
			new Claim(IanaClaimTypes.Sid, "s"),
			new Claim(IanaClaimTypes.AuthTime, "1700000000")
		], Scheme);
		SetupAuthenticate(new ClaimsPrincipal(identity));

		Assert.Null(await _adapter.AuthenticateAsync());
	}

	[Fact]
	public async Task AuthenticateAsync_MalformedAuthenticationTime_ReturnsNull()
	{
		var identity = new ClaimsIdentity([
			new Claim(JwtClaimTypes.Subject, "user"),
			new Claim(IanaClaimTypes.Sid, "s"),
			new Claim(IanaClaimTypes.AuthTime, "not-a-number")
		], Scheme);
		SetupAuthenticate(new ClaimsPrincipal(identity));

		Assert.Null(await _adapter.AuthenticateAsync());
	}

	[Fact]
	public async Task AuthenticateAsync_OutOfRangeAuthenticationTime_ReturnsNull()
	{
		var identity = new ClaimsIdentity([
			new Claim(JwtClaimTypes.Subject, "user"),
			new Claim(IanaClaimTypes.Sid, "s"),
			new Claim(IanaClaimTypes.AuthTime, long.MaxValue.ToString(System.Globalization.CultureInfo.InvariantCulture))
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

	// An empty IdentityProvider would produce an unreadable session: a silent login loop.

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
