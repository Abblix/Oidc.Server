// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

// A sender that never authenticates still costs a signature check per assertion, and no budget charged to a client
// can reach it, since it never proves to be one
public class ThrottledClientAuthenticatorTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    // Long enough that no budget replenishes mid-test
    private static readonly TimeSpan OneMinute = TimeSpan.FromMinutes(1);

    private const int RequestsWellPastTheBudget = 10;

    private static readonly IPAddress Source = IPAddress.Parse("203.0.113.7");

    private static readonly IPAddress AnotherSource = IPAddress.Parse("203.0.113.8");

    private readonly Mock<IClientAuthenticator> _inner = new(MockBehavior.Strict);
    private readonly Mock<IRequestInfoProvider> _requestInfoProvider = new();

    public ThrottledClientAuthenticatorTests()
    {
        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(Source);
    }

    private ThrottledClientAuthenticator CreateAuthenticator(int? permitLimit, RecordingLoggerFactory? recorded = null)
    {
        var limit = new AuthenticationFailureLimitOptions { PermitLimit = permitLimit, Window = OneMinute };
        return new(
            NullLogger<ThrottledClientAuthenticator>.Instance,
            _inner.Object,
            new ServiceCollection()
                .AddSingleton(new AuthenticationFailureBudget(CallerRateLimiters.Create(limit), _requestInfoProvider.Object))
                .BuildServiceProvider(),
            new UnnamedSourceNotice(
                new Logger<UnnamedSourceNotice>(recorded ?? new RecordingLoggerFactory()),
                Options.Create(new OidcOptions { AuthenticationFailureLimit = limit })));
    }

    private static ClientRequest CreateRequest() => new() { ClientId = TestConstants.DefaultClientId };

    [Fact]
    public async Task ASourcePastItsBudget_HasNoFurtherCredentialLookedAt()
    {
        var authenticator = CreateAuthenticator(permitLimit: 1);
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        Assert.False((await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).TryGetSuccess(out _));
        var refusal = await Assert.ThrowsAsync<TooManyAuthenticationFailuresException>(
            () => authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients));

        Assert.NotNull(refusal.RetryAfter);
        Assert.Equal(CallerRateLimiters.AuthenticationFailures, refusal.Refusal.Budget);

        _inner.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
    }

    // The token endpoint asks which credentials are presented before reading any, as it reads a refresh token's client,
    // a signature check, so a source past its budget is refused at that question already
    [Fact]
    public async Task ASourcePastItsBudget_IsRefusedBeforeItsPresentedCredentialsAreSought()
    {
        var authenticator = CreateAuthenticator(permitLimit: 1);
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));
        _inner
            .Setup(a => a.FindPresentedCredentialsAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync([]);

        Assert.Empty(await authenticator.FindPresentedCredentialsAsync(SingleIssuer.Tenant, CreateRequest(), Clients));
        Assert.False((await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).TryGetSuccess(out _));
        var refusal = await Assert.ThrowsAsync<TooManyAuthenticationFailuresException>(
            () => authenticator.FindPresentedCredentialsAsync(SingleIssuer.Tenant, CreateRequest(), Clients));

        Assert.Equal(CallerRateLimiters.AuthenticationFailures, refusal.Refusal.Budget);
        _inner.Verify(a => a.FindPresentedCredentialsAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
    }

    // Refused before any credential is looked at, so it costs nothing the budget prices
    [Fact]
    public async Task ARequestUsingMoreThanOneMethod_IsNotChargedToTheBudget()
    {
        var authenticator = CreateAuthenticator(permitLimit: 1);
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.MoreThanOneMethod));

        for (var request = 0; request < RequestsWellPastTheBudget; request++)
        {
            var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients);
            Assert.Same(ClientAuthenticationFailures.MoreThanOneMethod, result.GetFailure());
        }

        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        Assert.Same(
            ClientAuthenticationFailures.InvalidCredential,
            (await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).GetFailure());
        await Assert.ThrowsAsync<TooManyAuthenticationFailuresException>(
            () => authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients));
    }

    [Fact]
    public async Task ASourceThatSpentItsBudget_LeavesAnotherSourceItsOwn()
    {
        var authenticator = CreateAuthenticator(permitLimit: 1);
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        Assert.False((await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).TryGetSuccess(out _));
        await Assert.ThrowsAsync<TooManyAuthenticationFailuresException>(
            () => authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients));

        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(AnotherSource);

        Assert.False((await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).TryGetSuccess(out _));
    }

    // A dual-stack server reports one peer as IPv4 over one socket and as IPv4-mapped IPv6 over another
    [Fact]
    public async Task ASourceArrivingUnderBothAddressForms_SpendsOneBudget()
    {
        var authenticator = CreateAuthenticator(permitLimit: 1);
        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(IPAddress.Parse($"::ffff:{Source}"));
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        Assert.False((await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).TryGetSuccess(out _));

        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(Source);

        await Assert.ThrowsAsync<TooManyAuthenticationFailuresException>(
            () => authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients));
    }

    // On a mapped address the interface identifier names the mapping, not the address inside it
    [Fact]
    public async Task ASourceArrivingUnderAMappedFormWithAnInterface_SpendsOneBudget()
    {
        var authenticator = CreateAuthenticator(permitLimit: 1);
        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(IPAddress.Parse($"::ffff:{Source}%5"));
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        Assert.False((await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).TryGetSuccess(out _));

        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(Source);

        await Assert.ThrowsAsync<TooManyAuthenticationFailuresException>(
            () => authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients));
    }

    [Fact]
    public async Task ASourceThatAuthenticates_IsNeverCounted()
    {
        var authenticator = CreateAuthenticator(permitLimit: 1);
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        for (var attempt = 0; attempt < RequestsWellPastTheBudget; attempt++)
            Assert.Same(clientInfo, (await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).GetSuccess());
    }

    // One shared bucket would let a single sender close every endpoint to everyone else arriving the same way
    [Fact]
    public async Task ASourceThatCannotBeNamed_IsNeverCounted()
    {
        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns((IPAddress?)null);
        var authenticator = CreateAuthenticator(permitLimit: 1);
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        for (var attempt = 0; attempt < RequestsWellPastTheBudget; attempt++)
            Assert.False((await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)]
    public async Task ASourceThatCannotBeNamed_IsReportedOnce(bool unnamed, int reported)
    {
        if (unnamed)
            _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns((IPAddress?)null);

        var recorded = new RecordingLoggerFactory();
        var authenticator = CreateAuthenticator(permitLimit: 1, recorded);
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(new ClientInfo(TestConstants.DefaultClientId)));

        await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients);
        await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients);

        Assert.Equal(reported, recorded.Entries.Count(
            entry => entry.EventId.Id == LogEvents.RateLimiting.UnnamedSourceNotice.BudgetLeavesUncharged));
    }

    [Fact]
    public async Task WithNoLimitConfigured_EveryCredentialIsStillLookedAt()
    {
        Assert.Null(new AuthenticationFailureLimitOptions().PermitLimit);
        var authenticator = CreateAuthenticator(new AuthenticationFailureLimitOptions().PermitLimit);
        _inner
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        for (var attempt = 0; attempt < RequestsWellPastTheBudget; attempt++)
            Assert.False((await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, CreateRequest(), Clients)).TryGetSuccess(out _));
    }

    [Fact]
    public void TheSupportedMethods_AreTheOnesItWraps()
    {
        var methods = new[] { ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.PrivateKeyJwt };
        _inner.Setup(a => a.ClientAuthenticationMethodsSupported).Returns(methods);

        Assert.Equal(methods, CreateAuthenticator(permitLimit: 1).ClientAuthenticationMethodsSupported);
    }
}
