// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Endpoints.EndSession;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Endpoints.EndSession.Validation;
using Abblix.Oidc.Server.Endpoints.Introspection;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Features.TokenExchange;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using AuthorizationClientValidator = Abblix.Oidc.Server.Endpoints.Authorization.Validation.ClientValidator;
using ClientValidator = Abblix.Oidc.Server.Endpoints.EndSession.Validation.ClientValidator;
using IdTokenHintValidator = Abblix.Oidc.Server.Endpoints.EndSession.Validation.IdTokenHintValidator;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

/// <summary>
/// A client the license turns away is still a registered client where nothing is served to it.
/// </summary>
[Collection(nameof(LicenseEnforcementTests))]
public sealed class ClientLimitLookupTests : IDisposable
{
    private const string Subject = "subject";
    private const string Token = "token";

    private static readonly ClientInfo Client = new("turned-away")
    {
        SubjectType = SubjectTypes.Pairwise,
        SectorIdentifier = "sector.example.com",
        OfflineAccessAllowed = true,
    };

    private readonly Mock<IClientInfoProvider> _clients = new();
    private readonly Mock<IAuthServiceJwtValidator> _tokens = HostJwtValidator.Create();
    private readonly SubjectTypeConverter _subjects = new(
        new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });

    public ClientLimitLookupTests()
    {
        _clients.Setup(p => p.TryFindClientAsync(Client.ClientId)).ReturnsAsync(Client);

        TestLicense.ClearChecker();
        LicenseChecker.AddLicense(new License
        {
            ClientLimit = 1,
            NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
            ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
        });
        Assert.NotNull(new ClientInfo("served-first").CheckClientLicense());
        Assert.NotNull(new ClientInfo("served-second").CheckClientLicense());
        Assert.Null(Client.CheckClientLicense());
    }

    public void Dispose() => TestLicense.ResetChecker();

    /// <summary>
    /// An authorization request names it.
    /// </summary>
    [Fact]
    public async Task An_authorization_request_finds_it()
    {
        var context = new AuthorizationValidationContext(new AuthorizationRequest { ClientId = Client.ClientId });

        Assert.Null(await new AuthorizationClientValidator(
            NullLogger<AuthorizationClientValidator>.Instance, _clients.Object).ValidateAsync(context));

        Assert.Same(Client, context.ClientInfo);
    }

    /// <summary>
    /// A request object is read against it.
    /// </summary>
    [Fact]
    public async Task A_request_object_is_read_against_it()
    {
        var request = new AuthorizationRequest { ClientId = Client.ClientId, Request = Token };
        var objects = new Mock<IRequestObjectFetcher>();
        objects
            .Setup(f => f.FetchAsync(Client, request, Token, It.IsAny<Func<ClientInfo, string?>>()))
            .ReturnsAsync(request);

        var result = await new RequestObjectFetchAdapter(objects.Object, _clients.Object).FetchAsync(request);

        Assert.True(result.TryGetSuccess(out _));
    }

    /// <summary>
    /// It authenticates, so it can revoke a token it holds.
    /// </summary>
    [Fact]
    public async Task It_authenticates()
    {
        var client = Client with { TokenEndpointAuthMethod = ClientAuthenticationMethods.None };
        _clients.Setup(p => p.TryFindClientAsync(Client.ClientId)).ReturnsAsync(client);

        Assert.Same(client, await new NoneClientAuthenticator(
                NullLogger<NoneClientAuthenticator>.Instance, _clients.Object)
            .TryAuthenticateClientAsync(new ClientRequest { ClientId = Client.ClientId }));
    }

    /// <summary>
    /// The end of a session is told to every client that took part in it.
    /// </summary>
    [Fact]
    public async Task A_logout_is_told_to_it()
    {
        var session = new AuthSession("subject", "session", DateTimeOffset.UtcNow, "local");
        session.AffectedClientIds.Add(Client.ClientId);
        var sessions = new Mock<IAuthSessionService>();
        sessions.Setup(s => s.AuthenticateAsync()).ReturnsAsync(session);
        var notifier = new Mock<ILogoutNotifier>();
        var processor = new EndSessionRequestProcessor(
            NullLogger<EndSessionRequestProcessor>.Instance,
            sessions.Object,
            Mock.Of<IIssuerProvider>(p => p.GetIssuer() == TestLicense.Issuer),
            _clients.Object,
            notifier.Object,
            Mock.Of<ITokenRevoker>(),
            Options.Create(new OidcOptions()));

        var result = await processor.ProcessAsync(new ValidEndSessionRequest(new EndSessionRequest(), null));

        Assert.True(result.TryGetSuccess(out _));
        notifier.Verify(n => n.NotifyClientAsync(Client, It.IsAny<LogoutContext>()), Times.Once);
    }

    /// <summary>
    /// A logout it starts is carried out, whether the request names it or its ID token does.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_logout_it_starts_is_carried_out(bool namedByItsIdToken)
    {
        IssuedToIt(new JsonWebToken
        {
            Payload =
            {
                Audiences = [Client.ClientId],
                IssuedAt = DateTimeOffset.UnixEpoch,
                ExpiresAt = DateTimeOffset.UnixEpoch.AddMinutes(5),
            },
        });
        var context = new EndSessionValidationContext(namedByItsIdToken
            ? new EndSessionRequest { IdTokenHint = Token }
            : new EndSessionRequest { ClientId = Client.ClientId });

        Assert.Null(await new IdTokenHintValidator(new IdTokenHintParser(_tokens.Object), _clients.Object)
            .ValidateAsync(context));
        Assert.Null(await new ClientValidator(NullLogger<ClientValidator>.Instance, _clients.Object)
            .ValidateAsync(context));

        Assert.Same(Client, context.ClientInfo);
    }

    /// <summary>
    /// The pairwise subject of a token issued to it is opened when another client exchanges the token.
    /// </summary>
    [Fact]
    public async Task The_pairwise_subject_of_its_token_is_opened()
    {
        var token = AccessToken();
        token.Payload.SessionId = "session";
        token.Payload.AuthenticationTime = DateTimeOffset.UnixEpoch;
        IssuedToIt(token);

        var result = await new JwtSubjectTokenResolver(_tokens.Object, _subjects, _clients.Object)
            .ResolveAsync(Token, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var context));
        Assert.Equal(Subject, context.Subject);
    }

    /// <summary>
    /// Its refresh token is resolved to the grant when another client exchanges the token.
    /// </summary>
    [Fact]
    public async Task Its_refresh_token_is_resolved()
    {
        IssuedToIt(new JsonWebToken
        {
            Header = { Type = JwtTypes.RefreshToken },
            Payload = { ClientId = Client.ClientId },
        });
        var grants = new Mock<IRefreshTokenService>();
        grants
            .Setup(g => g.AuthorizeByRefreshTokenAsync(It.IsAny<JsonWebToken>(), Client))
            .ReturnsAsync(new AuthorizedGrant(
                new AuthSession(Subject, "session", DateTimeOffset.UnixEpoch, "local"),
                new AuthorizationContext(Client.ClientId, [], null)));

        var result = await new RefreshTokenSubjectTokenResolver(_tokens.Object, grants.Object, _clients.Object)
            .ResolveAsync(Token, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var context));
        Assert.Equal(Subject, context.Subject);
    }

    /// <summary>
    /// A pairwise caller of introspection learns the subject of a token issued to it under its own pseudonym.
    /// </summary>
    [Fact]
    public async Task The_subject_of_its_token_is_introspected_under_the_pseudonym_of_the_caller()
    {
        var caller = new ClientInfo("caller")
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "caller.example.com",
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            JwksUri = new Uri("https://caller.example.com/keys"),
        };

        var result = await new IntrospectionRequestProcessor(_clients.Object, _subjects).ProcessAsync(
            new ValidIntrospectionRequest(new IntrospectionRequest { Token = Token }, caller, AccessToken()));

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal(
            _subjects.Convert(Subject, caller), response.Claims?[IanaClaimTypes.Sub]?.GetValue<string>());
    }

    private void IssuedToIt(JsonWebToken token) => _tokens
        .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
        .ReturnsAsync(token);

    private JsonWebToken AccessToken() => new()
    {
        Header = { Algorithm = SigningAlgorithms.RS256 },
        Payload = { Subject = _subjects.Convert(Subject, Client), SessionId = "session", ClientId = Client.ClientId },
    };
}
