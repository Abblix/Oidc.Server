// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Globalization;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

public class AuthorizationRequestStorageTests
{
    private readonly Mock<IAuthorizationRequestUriGenerator> _uriGenerator;
    private readonly Mock<IEntityStorage> _storage;
    private readonly Mock<IEntityStorageKeyFactory> _keyFactory;
    private readonly AuthorizationRequestStorage _requestStorage;

    public AuthorizationRequestStorageTests()
    {
        _uriGenerator = new Mock<IAuthorizationRequestUriGenerator>(MockBehavior.Strict);
        _storage = new Mock<IEntityStorage>(MockBehavior.Strict);
        _keyFactory = new Mock<IEntityStorageKeyFactory>(MockBehavior.Strict);

        _keyFactory
            .Setup(kf => kf.AuthorizationRequestKey(TestTenant.Matched, It.IsAny<Uri>()))
            .Returns<TenantDefinition, Uri>((_, uri) => $"Abblix.Oidc.Server:PAR:{uri.OriginalString}");

        _requestStorage = new AuthorizationRequestStorage(
            _uriGenerator.Object,
            _storage.Object,
            _keyFactory.Object);
    }

    private static AuthorizationRequest CreateMinimalRequest()
    {
        return new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [TestConstants.DefaultScope],
        };
    }

    private static AuthorizationRequest CreateCompleteRequest()
    {
        return new AuthorizationRequest
        {
            ClientId = "client_456",
            ResponseType = [ResponseTypes.Code, ResponseTypes.IdToken],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [TestConstants.DefaultScope, Scopes.Profile, Scopes.Email, Scopes.OfflineAccess],
            State = "state_xyz",
            ResponseMode = ResponseModes.FormPost,
            Nonce = "nonce_abc",
            Display = DisplayModes.Page,
            Prompt = [Prompts.Consent],
            MaxAge = TimeSpan.FromHours(2),
            UiLocales = [CultureInfo.GetCultureInfo("en-US"), CultureInfo.GetCultureInfo("fr-FR")],
            IdTokenHint = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
            LoginHint = "user@example.com",
            AcrValues = ["urn:mace:incommon:iap:silver"],
            CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            CodeChallengeMethod = CodeChallengeMethods.S256,
        };
    }

    [Fact]
    public async Task StoreAsync_ShouldGenerateUriFromGenerator()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var expectedUri = new Uri("urn:ietf:params:oauth:request_uri:generated_123");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(expectedUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        var result = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.Equal(expectedUri, result.RequestUri);
    }

    [Fact]
    public async Task StoreAsync_ShouldStoreRequestWithCorrectKey()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:test_key");
        string? capturedKey = null;

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizationRequest, StorageOptions, System.Threading.CancellationToken?>(
                (key, _, _, _) => capturedKey = key)
            .Returns(Task.CompletedTask);

        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.Equal($"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}", capturedKey);
    }

    [Fact]
    public async Task StoreAsync_ShouldReturnPushedAuthorizationResponseWithRequest()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:resp_test");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        var result = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.Same(request, result.Model);
    }

    [Fact]
    public async Task StoreAsync_ShouldReturnResponseWithGeneratedUri()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var expectedUri = new Uri("urn:ietf:params:oauth:request_uri:uri_test");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(expectedUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        var result = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.Equal(expectedUri, result.RequestUri);
    }

    [Fact]
    public async Task StoreAsync_ShouldReturnResponseWithCorrectExpiresIn()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(15);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:expires_test");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        var result = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.Equal(expiresIn, result.ExpiresIn);
    }

    [Fact]
    public async Task StoreAsync_ShouldUseUriOriginalStringAsStorageKey()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:original_string_test");
        string? capturedKey = null;

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizationRequest, StorageOptions, System.Threading.CancellationToken?>(
                (key, _, _, _) => capturedKey = key)
            .Returns(Task.CompletedTask);

        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.Equal($"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}", capturedKey);
    }

    [Fact]
    public async Task StoreAsync_ShouldSetAbsoluteExpirationRelativeToNow()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:expiration_test");
        StorageOptions? capturedOptions = null;

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizationRequest, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedOptions = options)
            .Returns(Task.CompletedTask);

        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.NotNull(capturedOptions);
        Assert.Equal(expiresIn, capturedOptions.AbsoluteExpirationRelativeToNow);
    }

    [Fact]
    public async Task StoreAsync_ShouldCallUriGeneratorOnce()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:once_test");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        _uriGenerator.Verify(g => g.GenerateRequestUri(), Times.Once);
    }

    [Fact]
    public async Task StoreAsync_ShouldCallStorageSetAsyncOnce()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:set_once_test");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        _storage.Verify(
            s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task StoreAsync_MultipleCalls_ShouldGenerateDifferentUris()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);

        _uriGenerator
            .SetupSequence(g => g.GenerateRequestUri())
            .Returns(new Uri("urn:ietf:params:oauth:request_uri:first"))
            .Returns(new Uri("urn:ietf:params:oauth:request_uri:second"))
            .Returns(new Uri("urn:ietf:params:oauth:request_uri:third"));

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        var result1 = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);
        var result2 = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);
        var result3 = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.NotEqual(result1.RequestUri, result2.RequestUri);
        Assert.NotEqual(result2.RequestUri, result3.RequestUri);
        Assert.NotEqual(result1.RequestUri, result3.RequestUri);
    }

    [Fact]
    public async Task TryGetAsync_WithValidUri_ShouldReturnStoredRequest()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:valid_get");
        var expectedRequest = CreateMinimalRequest();

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(expectedRequest);

        var result = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);

        Assert.NotNull(result);
        Assert.Same(expectedRequest, result);
    }

    [Fact]
    public async Task TryGetAsync_WithUnknownUri_ShouldReturnNull()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:unknown");

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync((AuthorizationRequest?)null);

        var result = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);

        Assert.Null(result);
    }

    [Fact]
    public async Task TryGetAsync_ShouldUseUriOriginalStringAsStorageKey()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:get_key_test");
        var request = CreateMinimalRequest();

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);

        _storage.Verify(
            s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task TryGetAsync_WithShouldRemoveTrue_ShouldPassToStorage()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:remove_true");
        var request = CreateMinimalRequest();
        bool? capturedShouldRemove = null;

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                It.IsAny<string>(),
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, bool, System.Threading.CancellationToken?>(
                (_, shouldRemove, _) => capturedShouldRemove = shouldRemove)
            .ReturnsAsync(request);

        await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri, true);

        Assert.True(capturedShouldRemove);
    }

    [Fact]
    public async Task TryGetAsync_WithShouldRemoveFalse_ShouldPassToStorage()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:remove_false");
        var request = CreateMinimalRequest();
        bool? capturedShouldRemove = null;

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                It.IsAny<string>(),
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, bool, System.Threading.CancellationToken?>(
                (_, shouldRemove, _) => capturedShouldRemove = shouldRemove)
            .ReturnsAsync(request);

        await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);

        Assert.False(capturedShouldRemove);
    }

    [Fact]
    public async Task TryGetAsync_ShouldCallStorageGetAsyncOnce()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:get_once");
        var request = CreateMinimalRequest();

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);

        _storage.Verify(
            s => s.GetAsync<AuthorizationRequest>(
                It.IsAny<string>(),
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task TryGetAsync_DifferentUris_ShouldMapToDifferentKeys()
    {
        var uri1 = new Uri("urn:ietf:params:oauth:request_uri:key1");
        var uri2 = new Uri("urn:ietf:params:oauth:request_uri:key2");
        var request1 = CreateMinimalRequest();
        var request2 = CreateCompleteRequest();

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{uri1.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request1);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{uri2.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request2);

        var result1 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, uri1);
        var result2 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, uri2);

        Assert.NotEqual(uri1.OriginalString, uri2.OriginalString);
        Assert.Same(request1, result1);
        Assert.Same(request2, result2);
    }

    [Fact]
    public async Task Integration_StoreThenGet_WithShouldRemoveFalse_ShouldReturnRequest()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:integration1");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                request,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        var storeResult = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);
        var getResult = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, storeResult.RequestUri);

        Assert.Same(request, getResult);
    }

    [Fact]
    public async Task Integration_StoreThenGet_WithShouldRemoveTrue_ShouldReturnRequest()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:integration2");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                request,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                true,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        var storeResult = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);
        var getResult = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, storeResult.RequestUri, true);

        Assert.Same(request, getResult);
    }

    [Fact]
    public async Task Integration_MultipleSequentialGets_WithShouldRemoveFalse_ShouldSucceed()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:multiple_gets");
        var request = CreateMinimalRequest();

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        var result1 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);
        var result2 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);
        var result3 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);

        Assert.Same(request, result1);
        Assert.Same(request, result2);
        Assert.Same(request, result3);
        _storage.Verify(
            s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Exactly(3));
    }

    [Fact]
    public async Task Integration_GetWithShouldRemoveTrue_SimulatesRemoval()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:simulate_removal");
        var request = CreateMinimalRequest();

        _storage
            .SetupSequence(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                true,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request)
            .ReturnsAsync((AuthorizationRequest?)null);

        var firstGet = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri, true);
        var secondGet = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri, true);

        Assert.Same(request, firstGet);
        Assert.Null(secondGet);
    }

    [Fact]
    public async Task Integration_MultipleDifferentRequests_StoredIndependently()
    {
        var request1 = CreateMinimalRequest();
        var request2 = CreateCompleteRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var uri1 = new Uri("urn:ietf:params:oauth:request_uri:multi1");
        var uri2 = new Uri("urn:ietf:params:oauth:request_uri:multi2");

        _uriGenerator
            .SetupSequence(g => g.GenerateRequestUri())
            .Returns(uri1)
            .Returns(uri2);

        _storage
            .Setup(s => s.SetAsync(
                $"Abblix.Oidc.Server:PAR:{uri1.OriginalString}",
                request1,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.SetAsync(
                $"Abblix.Oidc.Server:PAR:{uri2.OriginalString}",
                request2,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{uri1.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request1);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{uri2.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request2);

        var store1 = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request1, expiresIn);
        var store2 = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request2, expiresIn);
        var get1 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, store1.RequestUri);
        var get2 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, store2.RequestUri);

        Assert.Same(request1, get1);
        Assert.Same(request2, get2);
        Assert.NotEqual(store1.RequestUri, store2.RequestUri);
    }

    [Fact]
    public async Task Integration_DifferentUris_RetrieveCorrectRequests()
    {
        var uri1 = new Uri("urn:ietf:params:oauth:request_uri:correct1");
        var uri2 = new Uri("urn:ietf:params:oauth:request_uri:correct2");
        var request1 = CreateMinimalRequest();
        var request2 = CreateCompleteRequest();

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{uri1.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request1);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{uri2.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request2);

        var result1 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, uri1);
        var result2 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, uri2);

        Assert.Same(request1, result1);
        Assert.Same(request2, result2);
    }

    [Fact]
    public async Task Integration_StoreGetStoreCycle_WithSameUri_ShouldWork()
    {
        var request1 = CreateMinimalRequest();
        var request2 = CreateCompleteRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:cycle");

        _uriGenerator
            .SetupSequence(g => g.GenerateRequestUri())
            .Returns(requestUri)
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .SetupSequence(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request1)
            .ReturnsAsync(request2);

        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request1, expiresIn);
        var getResult1 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);
        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request2, expiresIn);
        var getResult2 = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, requestUri);

        Assert.Same(request1, getResult1);
        Assert.Same(request2, getResult2);
        _storage.Verify(
            s => s.SetAsync(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task EdgeCase_RequestWithMinimumRequiredFields_ShouldWork()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:minimal");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                request,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        var storeResult = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);
        var getResult = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, storeResult.RequestUri);

        Assert.Same(request, getResult);
        Assert.NotNull(getResult!.ClientId);
        Assert.NotNull(getResult.ResponseType);
        Assert.NotNull(getResult.RedirectUri);
        Assert.NotEmpty(getResult.Scope);
    }

    [Fact]
    public async Task EdgeCase_RequestWithAllOptionalFields_ShouldWork()
    {
        var request = CreateCompleteRequest();
        var expiresIn = TimeSpan.FromMinutes(10);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:complete");

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                request,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{requestUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        var storeResult = await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);
        var getResult = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, storeResult.RequestUri);

        Assert.Same(request, getResult);
        Assert.NotNull(getResult!.State);
        Assert.NotNull(getResult.Nonce);
        Assert.NotNull(getResult.MaxAge);
        Assert.NotNull(getResult.UiLocales);
        Assert.NotNull(getResult.CodeChallenge);
    }

    [Fact]
    public async Task EdgeCase_VeryShortExpiration_ShouldBeHandled()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromSeconds(1);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:short_exp");
        StorageOptions? capturedOptions = null;

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizationRequest, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedOptions = options)
            .Returns(Task.CompletedTask);

        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.NotNull(capturedOptions);
        Assert.Equal(expiresIn, capturedOptions.AbsoluteExpirationRelativeToNow);
    }

    [Fact]
    public async Task EdgeCase_VeryLongExpiration_ShouldBeHandled()
    {
        var request = CreateMinimalRequest();
        var expiresIn = TimeSpan.FromDays(365);
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:long_exp");
        StorageOptions? capturedOptions = null;

        _uriGenerator
            .Setup(g => g.GenerateRequestUri())
            .Returns(requestUri);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizationRequest>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizationRequest, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedOptions = options)
            .Returns(Task.CompletedTask);

        await _requestStorage.StoreAsync(SingleIssuer.Tenant, request, expiresIn);

        Assert.NotNull(capturedOptions);
        Assert.Equal(expiresIn, capturedOptions.AbsoluteExpirationRelativeToNow);
    }

    [Fact]
    public async Task EdgeCase_DifferentUriSchemes_ShouldBeHandled()
    {
        var request = CreateMinimalRequest();
        var urnUri = new Uri("urn:ietf:params:oauth:request_uri:scheme_test");
        var httpsUri = new Uri("https://as.example.com/request_uri/abc123");

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{urnUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{httpsUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        var urnResult = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, urnUri);
        var httpsResult = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, httpsUri);

        Assert.Same(request, urnResult);
        Assert.Same(request, httpsResult);
        Assert.NotEqual(urnUri.OriginalString, httpsUri.OriginalString);
    }

    [Fact]
    public async Task EdgeCase_ComplexUriWithQueryAndFragment_ShouldBeHandled()
    {
        var request = CreateMinimalRequest();
        var complexUri = new Uri("https://as.example.com/request?client_id=123&state=abc#fragment");

        _storage
            .Setup(s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{complexUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(request);

        var result = await _requestStorage.TryGetAsync(SingleIssuer.Tenant, complexUri);

        Assert.Same(request, result);
        _storage.Verify(
            s => s.GetAsync<AuthorizationRequest>(
                $"Abblix.Oidc.Server:PAR:{complexUri.OriginalString}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }
}
