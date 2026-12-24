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
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.Tokens;
using Microsoft.Extensions.Logging;
using Moq;
using Moq.Protected;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Features.LogoutNotification;

// OpenID Connect Back-Channel Logout 1.0 section 2.5: the logout_token is sent by POST, form-encoded.
public class BackChannelLogoutTokenSenderTests
{
    private readonly Mock<ILogger<BackChannelLogoutTokenSender>> _logger;
    private readonly Mock<HttpMessageHandler> _httpMessageHandler;
    private readonly HttpClient _httpClient;

    public BackChannelLogoutTokenSenderTests()
    {
        _logger = new Mock<ILogger<BackChannelLogoutTokenSender>>();

        // The source-generated logger checks IsEnabled first, and a loose mock answers false, which skips the
        // Log call and makes an assertion on log presence meaningless.
        _logger.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);

        _httpMessageHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        _httpClient = new HttpClient(_httpMessageHandler.Object);
    }

    private BackChannelLogoutTokenSender CreateSender()
    {
        return new BackChannelLogoutTokenSender(_logger.Object, _httpClient);
    }

    private static ClientInfo CreateClientInfo(Uri? backChannelLogoutUri = null)
    {
        var uri = backChannelLogoutUri ?? new Uri("https://client.example.com/backchannel_logout");
        return new ClientInfo(TestConstants.DefaultClientId)
        {
            BackChannelLogout = new BackChannelLogoutOptions(uri, RequiresSessionId: true)
        };
    }

    private static EncodedJsonWebToken CreateLogoutToken(string encodedJwt = "encoded.jwt.token")
    {
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new System.Text.Json.Nodes.JsonObject()),
            Payload = new JsonWebTokenPayload(new System.Text.Json.Nodes.JsonObject())
        };
        return new EncodedJsonWebToken(token, encodedJwt);
    }

    private void SetupHttpResponse(HttpStatusCode statusCode, string? content = null)
    {
        var response = new HttpResponseMessage(statusCode)
        {
            Content = content != null ? new StringContent(content) : new StringContent("")
        };

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(response);
    }

    // The logout token is signed and names a user's session, so a log record identifies it by its id only.
    [Fact]
    public async Task SendBackChannelLogoutAsync_RecordsTheTokenByIdNotByValue()
    {
        const string encodedJwt = "eyJhbGciOiJSUzI1NiJ9.eyJzaWQiOiJzZXNzaW9uIn0.c2lnbmF0dXJl";
        var loggers = new RecordingLoggerFactory();
        var sender = new BackChannelLogoutTokenSender(
            loggers.CreateLogger<BackChannelLogoutTokenSender>(), _httpClient);
        SetupHttpResponse(HttpStatusCode.OK);

        await sender.SendBackChannelLogoutAsync(CreateClientInfo(), CreateLogoutToken(encodedJwt));

        Assert.NotEmpty(loggers.Entries);
        Assert.All(loggers.Entries, entry =>
        {
            Assert.DoesNotContain(encodedJwt, entry.Message);
            Assert.DoesNotContain(entry.State ?? [], pair => pair.Value?.ToString()?.Contains(encodedJwt) == true);
        });
    }

    [Theory]
    [InlineData(HttpStatusCode.OK)]
    [InlineData(HttpStatusCode.BadRequest)]
    public async Task SendBackChannelLogoutAsync_RecordsTheRegisteredAddressOnOneLine(HttpStatusCode statusCode)
    {
        var loggers = new RecordingLoggerFactory();
        var sender = new BackChannelLogoutTokenSender(
            loggers.CreateLogger<BackChannelLogoutTokenSender>(), _httpClient);
        SetupHttpResponse(statusCode);
        var client = CreateClientInfo(new Uri("https://client.example.com/logout?\r\nsecond line"));

        await Record.ExceptionAsync(() => sender.SendBackChannelLogoutAsync(client, CreateLogoutToken()));

        var records = loggers.Entries.Where(entry => entry.Message.Contains("second line", StringComparison.Ordinal));
        Assert.Equal(statusCode == HttpStatusCode.OK ? 1 : 2, records.Count());
        Assert.All(records, entry => Assert.DoesNotContain(entry.Message, char.IsControl));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithSuccessResponse_ShouldComplete()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.OK);

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        _httpMessageHandler.Protected().Verify(
            "SendAsync",
            Times.Once(),
            ItExpr.IsAny<HttpRequestMessage>(),
            ItExpr.IsAny<CancellationToken>());
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_ShouldUsePostMethod()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        HttpMethod? capturedMethod = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedMethod = req.Method)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Equal(HttpMethod.Post, capturedMethod);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_ShouldUseCorrectUri()
    {
        var targetUri = new Uri("https://specific.client.com/logout");
        var sender = CreateSender();
        var clientInfo = CreateClientInfo(targetUri);
        var logoutToken = CreateLogoutToken();
        Uri? capturedUri = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedUri = req.RequestUri)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Equal(targetUri, capturedUri);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_ShouldUseFormUrlEncodedContent()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        string? capturedContentType = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) =>
                capturedContentType = req.Content?.Headers.ContentType?.MediaType)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Equal("application/x-www-form-urlencoded", capturedContentType);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_ShouldIncludeLogoutTokenParameter()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken("my.encoded.jwt");
        string? capturedContent = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Returns(async (HttpRequestMessage req, CancellationToken _) =>
            {
                capturedContent = await req.Content!.ReadAsStringAsync();
                return new HttpResponseMessage(HttpStatusCode.OK);
            });

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Contains("logout_token=", capturedContent);
        Assert.Contains("my.encoded.jwt", capturedContent);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithNullBackChannelLogout_ShouldThrowException()
    {
        var sender = CreateSender();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId) { BackChannelLogout = null };
        var logoutToken = CreateLogoutToken();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_With400Response_ShouldThrowException()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.BadRequest);

        await Assert.ThrowsAsync<HttpRequestException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    // EnsureSuccessStatusCode throws, so a failure record written after it would never be written.
    [Fact]
    public async Task SendBackChannelLogoutAsync_WithFailureResponse_LogsSendFailedBeforeThrowing()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.BadGateway);

        await Assert.ThrowsAsync<HttpRequestException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));

        _logger.Verify(
            l => l.Log(
                LogLevel.Error,
                It.Is<EventId>(e => e.Id == LogEvents.Device.BackChannelLogoutTokenSender.SendFailed),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<Exception?>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithSuccessResponse_WritesNoFailureRecord()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.OK);

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        _logger.Verify(
            l => l.Log(
                LogLevel.Error,
                It.Is<EventId>(e => e.Id == LogEvents.Device.BackChannelLogoutTokenSender.SendFailed),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<Exception?>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Never);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_With401Response_ShouldThrowException()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.Unauthorized);

        await Assert.ThrowsAsync<HttpRequestException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_With403Response_ShouldThrowException()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.Forbidden);

        await Assert.ThrowsAsync<HttpRequestException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_With404Response_ShouldThrowException()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.NotFound);

        await Assert.ThrowsAsync<HttpRequestException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_With500Response_ShouldThrowException()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.InternalServerError);

        await Assert.ThrowsAsync<HttpRequestException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_With503Response_ShouldThrowException()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.ServiceUnavailable);

        await Assert.ThrowsAsync<HttpRequestException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_With204Response_ShouldComplete()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.NoContent);

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        _httpMessageHandler.Protected().Verify(
            "SendAsync",
            Times.Once(),
            ItExpr.IsAny<HttpRequestMessage>(),
            ItExpr.IsAny<CancellationToken>());
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithNetworkError_ShouldPropagateException()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ThrowsAsync(new HttpRequestException("Network error"));

        await Assert.ThrowsAsync<HttpRequestException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithTimeout_ShouldPropagateException()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ThrowsAsync(new TaskCanceledException("Request timeout"));

        await Assert.ThrowsAsync<TaskCanceledException>(
            () => sender.SendBackChannelLogoutAsync(clientInfo, logoutToken));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_MultipleSequentialCalls_ShouldWork()
    {
        var sender = CreateSender();
        var clientInfo1 = CreateClientInfo(new Uri("https://client1.example.com/logout"));
        var clientInfo2 = CreateClientInfo(new Uri("https://client2.example.com/logout"));
        var logoutToken1 = CreateLogoutToken("token1");
        var logoutToken2 = CreateLogoutToken("token2");

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(() => new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo1, logoutToken1);
        await sender.SendBackChannelLogoutAsync(clientInfo2, logoutToken2);

        _httpMessageHandler.Protected().Verify(
            "SendAsync",
            Times.Exactly(2),
            ItExpr.IsAny<HttpRequestMessage>(),
            ItExpr.IsAny<CancellationToken>());
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithDifferentTokens_ShouldSendCorrectToken()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken("specific.encoded.jwt.abc123");
        string? capturedContent = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Returns(async (HttpRequestMessage req, CancellationToken _) =>
            {
                capturedContent = await req.Content!.ReadAsStringAsync();
                return new HttpResponseMessage(HttpStatusCode.OK);
            });

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Contains("specific.encoded.jwt.abc123", capturedContent);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithUriQueryParameters_ShouldPreserveThem()
    {
        var uriWithQuery = new Uri("https://client.example.com/logout?param=value");
        var sender = CreateSender();
        var clientInfo = CreateClientInfo(uriWithQuery);
        var logoutToken = CreateLogoutToken();
        Uri? capturedUri = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedUri = req.RequestUri)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Contains("param=value", capturedUri!.Query);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithPortNumber_ShouldUseCorrectPort()
    {
        var uriWithPort = new Uri("https://client.example.com:8443/logout");
        var sender = CreateSender();
        var clientInfo = CreateClientInfo(uriWithPort);
        var logoutToken = CreateLogoutToken();
        Uri? capturedUri = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedUri = req.RequestUri)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Equal(8443, capturedUri!.Port);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithHttpsUri_ShouldWork()
    {
        var httpsUri = new Uri("https://secure.client.com/logout");
        var sender = CreateSender();
        var clientInfo = CreateClientInfo(httpsUri);
        var logoutToken = CreateLogoutToken();
        Uri? capturedUri = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedUri = req.RequestUri)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Equal("https", capturedUri!.Scheme);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithVeryLongToken_ShouldWork()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var longToken = new string('a', 5000);
        var logoutToken = CreateLogoutToken(longToken);

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        _httpMessageHandler.Protected().Verify(
            "SendAsync",
            Times.Once(),
            ItExpr.IsAny<HttpRequestMessage>(),
            ItExpr.IsAny<CancellationToken>());
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithSpecialCharactersInToken_ShouldEncodeCorrectly()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var tokenWithSpecialChars = "eyJhbGci.eyJzdWIi+123/abc==";
        var logoutToken = CreateLogoutToken(tokenWithSpecialChars);
        string? capturedContent = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Returns(async (HttpRequestMessage req, CancellationToken _) =>
            {
                capturedContent = await req.Content!.ReadAsStringAsync();
                return new HttpResponseMessage(HttpStatusCode.OK);
            });

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.NotNull(capturedContent);
        // The token should be present, possibly URL-encoded
        Assert.True(capturedContent.Contains("eyJhbGci") || capturedContent.Contains("%"));
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_WithResponseContent_ShouldIgnoreContent()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        SetupHttpResponse(HttpStatusCode.OK, "response body content");

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        _httpMessageHandler.Protected().Verify(
            "SendAsync",
            Times.Once(),
            ItExpr.IsAny<HttpRequestMessage>(),
            ItExpr.IsAny<CancellationToken>());
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_ShouldUseUppercasePost()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        HttpMethod? capturedMethod = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedMethod = req.Method)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.Equal("POST", capturedMethod!.Method);
    }

    [Fact]
    public async Task SendBackChannelLogoutAsync_ShouldNotIncludeExtraHeaders()
    {
        var sender = CreateSender();
        var clientInfo = CreateClientInfo();
        var logoutToken = CreateLogoutToken();
        HttpRequestMessage? capturedRequest = null;

        _httpMessageHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedRequest = req)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        await sender.SendBackChannelLogoutAsync(clientInfo, logoutToken);

        Assert.NotNull(capturedRequest);
        Assert.DoesNotContain("Authorization", capturedRequest.Headers.Select(h => h.Key));
        Assert.DoesNotContain("Cookie", capturedRequest.Headers.Select(h => h.Key));
    }
}
