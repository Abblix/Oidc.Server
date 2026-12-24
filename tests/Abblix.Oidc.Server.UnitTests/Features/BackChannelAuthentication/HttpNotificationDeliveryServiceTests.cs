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
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Moq;
using Moq.Protected;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

// CIBA Core 1.0 section 10.2: the ping POSTs auth_req_id, authorized by the client_notification_token.
public class HttpNotificationDeliveryServiceTests
{
    private const string AuthReqId = "auth_req_abc123";
    private const string ClientNotificationToken = "bearer_token_xyz";
    private readonly Uri _clientNotificationEndpoint = new("https://client.example.com/ciba/notify");

    private readonly Mock<IHttpClientFactory> _httpClientFactory;
    private readonly Mock<ILogger<HttpNotificationDeliveryService>> _logger;
    private readonly HttpNotificationDeliveryService _service;

    public HttpNotificationDeliveryServiceTests()
    {
        _httpClientFactory = new Mock<IHttpClientFactory>(MockBehavior.Strict);
        _logger = new Mock<ILogger<HttpNotificationDeliveryService>>(MockBehavior.Loose);
        // [LoggerMessage] source generator gates calls on IsEnabled; default Loose mock returns false.
        _logger.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);
        _service = new HttpNotificationDeliveryService(_logger.Object, _httpClientFactory.Object);
    }

    [Fact]
    public async Task NotifyAsync_Success_SendsCorrectHttpRequest()
    {
        HttpRequestMessage? capturedRequest = null;
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedRequest = req)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        var httpClient = new HttpClient(mockHandler.Object);
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(httpClient);

        var payload = new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId };
        await _service.SendAsync(_clientNotificationEndpoint, ClientNotificationToken, payload, "ping");

        Assert.NotNull(capturedRequest);
        Assert.Equal(HttpMethod.Post, capturedRequest.Method);
        Assert.Equal(_clientNotificationEndpoint, capturedRequest.RequestUri);
        Assert.Contains(capturedRequest.Headers.GetValues("Authorization"),
            h => h == $"Bearer {ClientNotificationToken}");

        var content = await capturedRequest.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var deserializedPayload = JsonSerializer.Deserialize<JsonElement>(content);
        Assert.Equal(AuthReqId, deserializedPayload.GetProperty("auth_req_id").GetString());
    }

    [Fact]
    public async Task NotifyAsync_RecordsTheRegisteredAddressOnOneLine()
    {
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ThrowsAsync(new HttpRequestException("not reached"));
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(new HttpClient(mockHandler.Object));
        var loggers = new RecordingLoggerFactory();
        var service = new HttpNotificationDeliveryService(
            loggers.CreateLogger<HttpNotificationDeliveryService>(), _httpClientFactory.Object);

        await service.SendAsync(
            new Uri("https://client.example.com/ciba/notify?\r\nsecond line"),
            ClientNotificationToken,
            new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId },
            "ping");

        var records = loggers.Entries.Where(entry => entry.Message.Contains("second line", StringComparison.Ordinal));
        Assert.Equal(2, records.Count());
        Assert.All(records, entry => Assert.DoesNotContain(entry.Message, char.IsControl));
    }

    [Fact]
    public async Task NotifyAsync_SuccessResponse_LogsSuccess()
    {
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.NoContent));

        var httpClient = new HttpClient(mockHandler.Object);
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(httpClient);

        var payload = new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId };
        var delivered = await _service.SendAsync(_clientNotificationEndpoint, ClientNotificationToken, payload, "ping");

        Assert.True(delivered);
        _logger.Verify(
            l => l.Log(
                LogLevel.Information,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((o, t) => o!.ToString()!.Contains("Successfully sent CIBA ping notification")),
                null,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyAsync_ErrorResponse_LogsWarningAndDoesNotThrow()
    {
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.BadRequest));

        var httpClient = new HttpClient(mockHandler.Object);
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(httpClient);

        var payload = new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId };
        var delivered = await _service.SendAsync(_clientNotificationEndpoint, ClientNotificationToken, payload, "ping");

        Assert.False(delivered);
        _logger.Verify(
            l => l.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((o, t) => o!.ToString()!.Contains("Failed to send CIBA ping notification")),
                null,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyAsync_HttpException_LogsErrorAndDoesNotThrow()
    {
        var expectedException = new HttpRequestException("Network error");
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ThrowsAsync(expectedException);

        var httpClient = new HttpClient(mockHandler.Object);
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(httpClient);

        var payload = new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId };
        var delivered = await _service.SendAsync(_clientNotificationEndpoint, ClientNotificationToken, payload, "ping");

        Assert.False(delivered);
        _logger.Verify(
            l => l.Log(
                LogLevel.Error,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((o, t) => o!.ToString()!.Contains("Error sending CIBA ping notification")),
                expectedException,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyAsync_IncludesAuthorizationHeader()
    {
        HttpRequestMessage? capturedRequest = null;
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedRequest = req)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        var httpClient = new HttpClient(mockHandler.Object);
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(httpClient);

        var payload = new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId };
        await _service.SendAsync(_clientNotificationEndpoint, ClientNotificationToken, payload, "ping");

        Assert.NotNull(capturedRequest);
        Assert.True(capturedRequest.Headers.Contains("Authorization"));
        var authHeader = string.Join("", capturedRequest.Headers.GetValues("Authorization"));
        Assert.Equal($"Bearer {ClientNotificationToken}", authHeader);
    }

    [Fact]
    public async Task NotifyAsync_UsesCorrectHttpClientName()
    {
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        var httpClient = new HttpClient(mockHandler.Object);
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(httpClient);

        var payload = new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId };
        await _service.SendAsync(_clientNotificationEndpoint, ClientNotificationToken, payload, "ping");

        _httpClientFactory.Verify(
            f => f.CreateClient(BackChannelNotificationTransport.HttpClientName),
            Times.Once);
    }

    [Fact]
    public async Task NotifyAsync_PayloadContainsAuthReqId()
    {
        string? capturedContent = null;
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Returns(async (HttpRequestMessage req, CancellationToken _) =>
            {
                capturedContent = await req.Content!.ReadAsStringAsync();
                return new HttpResponseMessage(HttpStatusCode.OK);
            });

        var httpClient = new HttpClient(mockHandler.Object);
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(httpClient);

        var payload = new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId };
        await _service.SendAsync(_clientNotificationEndpoint, ClientNotificationToken, payload, "ping");

        Assert.NotNull(capturedContent);
        var deserializedPayload = JsonSerializer.Deserialize<JsonElement>(capturedContent);
        Assert.True(deserializedPayload.TryGetProperty("auth_req_id", out var authReqIdProperty));
        Assert.Equal(AuthReqId, authReqIdProperty.GetString());
    }

    [Fact]
    public async Task NotifyAsync_UsesJsonContentType()
    {
        HttpRequestMessage? capturedRequest = null;
        var mockHandler = new Mock<HttpMessageHandler>(MockBehavior.Strict);
        mockHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((req, _) => capturedRequest = req)
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        var httpClient = new HttpClient(mockHandler.Object);
        _httpClientFactory.Setup(f => f.CreateClient(BackChannelNotificationTransport.HttpClientName))
            .Returns(httpClient);

        var payload = new BackChannelPingNotificationRequest { AuthenticationRequestId = AuthReqId };
        await _service.SendAsync(_clientNotificationEndpoint, ClientNotificationToken, payload, "ping");

        Assert.NotNull(capturedRequest?.Content);
        Assert.Equal("application/json", capturedRequest.Content.Headers.ContentType?.MediaType);
    }
}
