// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Runtime.CompilerServices;
using Abblix.Jwt;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests;

// Compiled into both adapter suites, so their answers cannot drift apart.
public sealed class CustodianFailureShapeTests
{
    // The refusal names the key asked for, so a test can tell which enumeration it came from.
    private sealed class FailingCustodian(Func<string, Exception> failure) : IKeyCustodian
    {
        public Task<byte[]> SignAsync(
            string keyId, string algorithm, byte[] data, CancellationToken cancellationToken)
            => throw failure(keyId);

        public Task<byte[]?> UnwrapKeyAsync(
            string keyId,
            string algorithm,
            JsonWebTokenHeader header,
            byte[] encryptedKey,
            CancellationToken cancellationToken)
            => throw failure(keyId);

        public Task<byte[]?> AgreeKeyAsync(
            string keyId, string algorithm, JsonWebKey ephemeralPublicKey, CancellationToken cancellationToken)
            => throw failure(keyId);

        public bool ServesKeyManagement(string algorithm) => true;

        public async IAsyncEnumerable<KeyVersion> GetKeyVersionsAsync(
            string keyName, [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.Yield();
            throw failure(keyName);
#pragma warning disable CS0162 // Unreachable, and required: a method without a yield is not an iterator.
            yield break;
#pragma warning restore CS0162
        }
    }

    private static HttpClient ClientWhoseKeysFail(TestFactory factory, Func<string, Exception> failure)
        => factory
            .WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            {
                services.AddSingleton<IKeyCustodian>(new FailingCustodian(failure));
                services.AddCustodian<FailingCustodian>().UseKeysInCustodian();
                services.PostConfigure<TestTenantSettings>(tenant =>
                {
                    tenant.SigningKeys = [];
                    tenant.CustodianKeys = new CustodianHeldKeys { SigningKeyName = "signing" };
                });
            }))
            .CreateClient(new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
                BaseAddress = TestServerAddress.BaseAddress,
            });

    private static readonly Uri Keys = new("/.well-known/jwks", UriKind.Relative);

    [Fact]
    public async Task UnsignedDiscoveryDoesNotReadTheCustodiansSigningKey()
    {
        using var factory = new TestFactory();
        var calls = 0;
        using var client = ClientWhoseKeysFail(factory, role =>
        {
            Interlocked.Increment(ref calls);
            return new KeyCustodianUnavailableException(role, "sealed", TimeSpan.FromSeconds(30));
        });

        using var discovery = await client.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, discovery.StatusCode);
        Assert.Equal(0, calls);

        using var jwks = await client.GetAsync(Keys, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, jwks.StatusCode);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task AnUnavailableCustodianAnswers503WithRetryAfter()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseKeysFail(
            factory,
            role => new KeyCustodianUnavailableException(role, "sealed", TimeSpan.FromSeconds(30)));

        var response = await client.GetAsync(Keys, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(30), response.Headers.RetryAfter?.Delta);
    }

    [Fact]
    public async Task ACustodianFailureThatWillNotClearAnswers500()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseKeysFail(
            factory,
            role => new KeyCustodianFailedException(
                role,
                new InvalidOperationException("the identity lacks the permission")));

        var response = await client.GetAsync(Keys, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Null(response.Headers.RetryAfter);
    }

    [Fact]
    public async Task NeitherAnswerCarriesTheExceptionText()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseKeysFail(
            factory,
            role => new KeyCustodianFailedException(
                role,
                new InvalidOperationException("transit/keys/oidc-sign failed with 503")));

        var response = await client.GetAsync(Keys, TestContext.Current.CancellationToken);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.DoesNotContain("transit/keys/oidc-sign", body);
        Assert.DoesNotContain(nameof(KeyCustodianFailedException), body);
    }

    // Control: without it the failure tests pass on a server that refuses everything.
    [Fact]
    public async Task AHealthyProviderStillPublishesItsKeys()
    {
        using var factory = new TestFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

        var response = await client.GetAsync(Keys, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("\"keys\"", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
}
