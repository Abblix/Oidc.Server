// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Moq.Protected;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.SecureHttpFetch;

public class SecureHttpFetcherTests
{
    private readonly Mock<ILogger<SecureHttpFetcher>> _logger;
    private readonly Mock<HttpMessageHandler> _httpMessageHandler;
    private readonly HttpClient _httpClient;

    public SecureHttpFetcherTests()
    {
        _logger = new Mock<ILogger<SecureHttpFetcher>>();
        _httpMessageHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        _httpClient = new HttpClient(_httpMessageHandler.Object);
    }

    private SecureHttpFetcher CreateFetcher()
    {
        var options = Options.Create(new SecureHttpFetchOptions());
        return new SecureHttpFetcher(_logger.Object, _httpClient, options);
    }

    private void SetupHttpResponse(HttpStatusCode statusCode, string content, string contentType = "application/json")
    {
        var response = new HttpResponseMessage(statusCode)
        {
            Content = new StringContent(content, Encoding.UTF8, contentType)
        };

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(response);
    }

    private record TestModel(string Name, int Value);

    // The host serving the document chooses the media type, of any length.
    [Fact]
    public async Task FetchAsync_WithUnexpectedMediaType_ShouldWriteItCutShort()
    {
        const int tail = 5000;
        using var loggers = new RecordingLoggerFactory();
        var fetcher = new SecureHttpFetcher(
            new Logger<SecureHttpFetcher>(loggers), _httpClient, Options.Create(new SecureHttpFetchOptions()));
        SetupHttpResponse(HttpStatusCode.OK, "{}", "text/" + new string('x', tail));

        await fetcher.FetchAsync<TestModel>(new Uri("https://example.com/data"));

        var written = Assert.Single(loggers.Entries).Message;
        Assert.Contains("text/x", written, StringComparison.Ordinal);
        Assert.True(written.Length < tail, $"the line grew to {written.Length} characters");
    }

    [Fact]
    public async Task FetchAsync_WithValidJson_ShouldDeserializeSuccessfully()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/data");
        var json = JsonSerializer.Serialize(new TestModel("Test", 42));
        SetupHttpResponse(HttpStatusCode.OK, json);

        var result = await fetcher.FetchAsync<TestModel>(uri);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("Test", value.Name);
        Assert.Equal(42, value.Value);
    }

    [Fact]
    public async Task FetchAsync_WithStringType_ShouldReturnRawContent()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/jwt");
        var jwtContent = "eyJhbGci.eyJzdWIi.signature";
        SetupHttpResponse(HttpStatusCode.OK, jwtContent, "text/plain");

        var result = await fetcher.FetchAsync<string>(uri);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal(jwtContent, value);
    }

    [Fact]
    public async Task FetchAsync_With404Response_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/notfound");
        SetupHttpResponse(HttpStatusCode.NotFound, "Not Found");

        var result = await fetcher.FetchAsync<TestModel>(uri);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task FetchAsync_With500Response_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/error");
        SetupHttpResponse(HttpStatusCode.InternalServerError, "Server Error");

        var result = await fetcher.FetchAsync<string>(uri);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithInvalidJson_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/invalid");
        SetupHttpResponse(HttpStatusCode.OK, "not valid json{");

        var result = await fetcher.FetchAsync<TestModel>(uri);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithNullContent_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/null");
        SetupHttpResponse(HttpStatusCode.OK, "null");

        var result = await fetcher.FetchAsync<TestModel>(uri);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("empty or null", error.ErrorDescription);
    }

    [Fact]
    public async Task FetchAsync_WithEmptyContent_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/empty");
        SetupHttpResponse(HttpStatusCode.OK, "");

        var result = await fetcher.FetchAsync<TestModel>(uri);

        Assert.True(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task FetchAsync_WithNetworkError_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/network");

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ThrowsAsync(new HttpRequestException("Network error"));

        var result = await fetcher.FetchAsync<string>(uri);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithTimeout_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/timeout");

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ThrowsAsync(new TaskCanceledException("Timeout"));

        var result = await fetcher.FetchAsync<string>(uri);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task FetchAsync_ShouldUseGetMethod()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/data");
        HttpMethod? capturedMethod = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedMethod = req.Method)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("\"test\"", Encoding.UTF8, "application/json")
            });

        await fetcher.FetchAsync<string>(uri);

        Assert.Equal(HttpMethod.Get, capturedMethod);
    }

    [Fact]
    public async Task FetchAsync_ShouldUseCorrectUri()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://specific.example.com/path?query=value");
        Uri? capturedUri = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedUri = req.RequestUri)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("\"test\"", Encoding.UTF8, "application/json")
            });

        await fetcher.FetchAsync<string>(uri);

        Assert.Equal(uri, capturedUri);
    }

    [Fact]
    public async Task FetchAsync_MultipleSequentialCalls_ShouldWork()
    {
        var fetcher = CreateFetcher();
        var uri1 = new Uri("https://example.com/1");
        var uri2 = new Uri("https://example.com/2");

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(() => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("\"test\"", Encoding.UTF8, "application/json")
            });

        var result1 = await fetcher.FetchAsync<string>(uri1);
        var result2 = await fetcher.FetchAsync<string>(uri2);

        Assert.True(result1.TryGetSuccess(out _));
        Assert.True(result2.TryGetSuccess(out _));
        _httpMessageHandler.Protected().Verify(
            "SendAsync",
            Times.Exactly(2),
            ItExpr.IsAny<HttpRequestMessage>(),
            ItExpr.IsAny<CancellationToken>());
    }

    [Fact]
    public async Task FetchAsync_WithSpecialCharactersInJson_ShouldDeserialize()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/special");
        var json = JsonSerializer.Serialize(new TestModel("Test with \"quotes\" and \n newlines", 123));
        SetupHttpResponse(HttpStatusCode.OK, json);

        var result = await fetcher.FetchAsync<TestModel>(uri);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Contains("quotes", value.Name);
    }

    [Fact]
    public async Task FetchAsync_WithHttpsUri_ShouldWork()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://secure.example.com/data");
        SetupHttpResponse(HttpStatusCode.OK, "\"test\"");

        var result = await fetcher.FetchAsync<string>(uri);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task FetchAsync_WithPortNumber_ShouldWork()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com:8443/data");
        Uri? capturedUri = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedUri = req.RequestUri)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("\"test\"", Encoding.UTF8, "application/json")
            });

        await fetcher.FetchAsync<string>(uri);

        Assert.Equal(8443, capturedUri!.Port);
    }

    [Fact]
    public async Task FetchAsync_With204NoContent_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/nocontent");

        var response = new HttpResponseMessage(HttpStatusCode.NoContent)
        {
            Content = new StringContent("", Encoding.UTF8, "application/json")
        };

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(response);

        var result = await fetcher.FetchAsync<string>(uri);

        Assert.True(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task FetchAsync_WithLargeJson_ShouldWork()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/large");
        var largeValue = new string('a', 10000);
        var json = JsonSerializer.Serialize(new TestModel(largeValue, 999));
        SetupHttpResponse(HttpStatusCode.OK, json);

        var result = await fetcher.FetchAsync<TestModel>(uri);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal(10000, value.Name.Length);
    }

    [Fact]
    public async Task FetchAsync_WithNestedJson_ShouldDeserialize()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/nested");
        var json = "{\"Name\":\"Parent\",\"Value\":1}";
        SetupHttpResponse(HttpStatusCode.OK, json);

        var result = await fetcher.FetchAsync<TestModel>(uri);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("Parent", value.Name);
    }

    [Fact]
    public async Task FetchAsync_OnError_ShouldProvideDescriptiveErrorMessage()
    {
        var fetcher = CreateFetcher();
        var uri = new Uri("https://example.com/error");

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ThrowsAsync(new HttpRequestException("Specific network error"));

        var result = await fetcher.FetchAsync<string>(uri);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("Unable to fetch content", error.ErrorDescription);
    }

    // ReadFromJsonAsync starts from the web defaults, which ignore case; a JWK Set must not be read so.
    [Theory]
    [InlineData("""{"keys":[{"kty":"oct","kid":"a","k":"AQID"}]}""", "a")]
    [InlineData("""{"keys":[{"kty":"oct","KID":"a","k":"AQID"}]}""", null)]
    public async Task FetchAsync_AKeySet_MatchesItsMemberNamesExactly(string json, string? keyId)
    {
        var fetcher = CreateFetcher();
        SetupHttpResponse(HttpStatusCode.OK, json);

        var result = await fetcher.FetchAsync<Abblix.Jwt.JsonWebKeySet>(new Uri("https://client.example.com/jwks"));

        Assert.True(result.TryGetSuccess(out var keySet));
        Assert.Equal(keyId, Assert.Single(keySet.Keys).KeyId);
    }

    [Fact]
    public async Task FetchAsync_AKeySetNamedInAnotherCase_HoldsNoKeys()
    {
        var fetcher = CreateFetcher();
        SetupHttpResponse(HttpStatusCode.OK, """{"KEYS":[{"kty":"oct","kid":"a","k":"AQID"}]}""");

        var result = await fetcher.FetchAsync<Abblix.Jwt.JsonWebKeySet>(new Uri("https://client.example.com/jwks"));

        Assert.True(result.TryGetSuccess(out var keySet));
        Assert.Empty(keySet.Keys);
    }

    [Theory]
    [InlineData("refused", LogEvents.HttpFetch.SecureHttpFetcher.SsrfProtectionBlocked)]
    [InlineData("wrapped", LogEvents.HttpFetch.SecureHttpFetcher.SsrfProtectionBlocked)]
    [InlineData("worded", LogEvents.HttpFetch.SecureHttpFetcher.FetchFailed)]
    public async Task FetchAsync_TellsARefusalByItsType(string thrown, int eventId)
    {
        Exception failure = thrown switch
        {
            "refused" => new OutboundAddressRefusedException("not this address"),
            "wrapped" => new HttpRequestException(
                "An error occurred while sending the request.", new OutboundAddressRefusedException("not this address")),
            "worded" => new HttpRequestException("SSRF protection: words alone"),
            _ => throw new ArgumentOutOfRangeException(nameof(thrown), thrown, "A failure this row does not know."),
        };
        _logger.Setup(logger => logger.IsEnabled(It.IsAny<LogLevel>())).Returns(true);
        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ThrowsAsync(failure);

        var result = await CreateFetcher().FetchAsync<TestModel>(new Uri("https://example.com/data"));

        Assert.True(result.TryGetFailure(out _));
        _logger.Verify(
            logger => logger.Log(
                LogLevel.Warning,
                It.Is<EventId>(id => id.Id == eventId),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<Exception?>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }
}
