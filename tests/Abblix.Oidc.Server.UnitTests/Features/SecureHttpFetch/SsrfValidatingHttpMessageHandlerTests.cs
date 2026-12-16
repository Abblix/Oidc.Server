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
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Tests.Shared;
using Abblix.Utils;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.SecureHttpFetch;

public class SsrfValidatingHttpMessageHandlerTests
{
    private static readonly IPAddress PublicAddress = IPAddress.Parse("93.184.216.34");
    private static readonly IPAddress PrivateAddress = IPAddress.Parse("10.0.0.7");

    private const string PublicLiteral = "https://93.184.216.34/api";

    private static readonly ResolveHostDelegate RefusesToResolve = (host, _) => throw new NotSupportedException(
        $"This test resolved '{host}'; a unit test decides an address without leaving the process.");

    private sealed class Judge : SsrfValidatingHttpMessageHandler
    {
        private Judge(IOptions<SecureHttpFetchOptions> options, ResolveHostDelegate resolveHost)
            : base(options, new SecureUriValidator(options, NullLogger<SecureUriValidator>.Instance), resolveHost)
        {
            // The transport the handler built for itself is released here, the last moment anything holds it
            InnerHandler!.Dispose();
            InnerHandler = new CountingTransport();
        }

        public static Judge Under(SecureHttpFetchOptions options, ResolveHostDelegate? resolveHost = null)
        {
            var accessor = Options.Create(options);
            return new Judge(accessor, resolveHost ?? RefusesToResolve);
        }

        public async Task OfAsync(string url)
        {
            using var invoker = new HttpMessageInvoker(this, disposeHandler: false);
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using var response = await invoker.SendAsync(request, TestContext.Current.CancellationToken);
        }

        public OutboundAddressRule RuleFor(string url) => AddressRuleFor(new Uri(url));
    }

    private static ResolveHostDelegate Standing(params IPAddress[] addresses)
        => (_, _) => Task.FromResult(addresses);

    // Match a specific reason: a refused resolution arrives with the same prefix as every other refusal.
    private static async Task RefusedBecauseAsync(Judge judge, string url, string reason)
    {
        var exception = await Assert.ThrowsAsync<OutboundAddressRefusedException>(() => judge.OfAsync(url));

        Assert.Contains(reason, exception.Message);
    }

    private static async Task RefusedAsync(Judge judge, string url)
        => await Assert.ThrowsAsync<OutboundAddressRefusedException>(() => judge.OfAsync(url));

    private static async Task PassesAsync(Judge judge, string url)
        => Assert.Null(await Record.ExceptionAsync(() => judge.OfAsync(url)));

    [Fact]
    public async Task Refuses_TheLocalhostName()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://localhost/api",
            "Hostname 'localhost' matches internal hostname pattern");

    [Fact]
    public async Task Refuses_TheLoopbackAddress()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://127.0.0.1/api",
            "IP address '127.0.0.1' is private/internal");

    [Fact]
    public async Task Refuses_APrivateNetworkAddress()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://192.168.1.1/api",
            "IP address '192.168.1.1' is private/internal");

    [Fact]
    public async Task Refuses_TheLocalTopLevelDomain()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://myserver.local/api",
            "Hostname 'myserver.local' matches internal hostname pattern");

    [Fact]
    public async Task Refuses_ASingleLabelName()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://intranet/api",
            "Hostname 'intranet' matches internal hostname pattern");

    [Fact]
    public async Task Refuses_TheTenDotRange()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://10.0.0.1/api",
            "IP address '10.0.0.1' is private/internal");

    [Fact]
    public async Task Refuses_TheOneSeventyTwoRange()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://172.16.0.1/api",
            "IP address '172.16.0.1' is private/internal");

    [Fact]
    public async Task Refuses_TheLinkLocalRange()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://169.254.169.254/api",
            "IP address '169.254.169.254' is private/internal");

    [Fact]
    public async Task Refuses_TheIpv6Loopback()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://[::1]/api",
            "is private/internal");

    [Fact]
    public async Task Refuses_TheInternalTopLevelDomain()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }),
            "https://api.internal/data",
            "Hostname 'api.internal' matches internal hostname pattern");

    [Fact]
    public async Task Allows_APublicName()
        => await PassesAsync(
            Judge.Under(
                new SecureHttpFetchOptions { BlockPrivateNetworks = true },
                Standing(PublicAddress)),
            "https://example.com/api");

    [Fact]
    public async Task Refuses_ANameStandingForAnInternalAddress()
        => await RefusedAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }, Standing(PrivateAddress)),
            "https://example.com/api");

    [Fact]
    public async Task Refuses_AName_WhenOneOfItsAddressesIsInternal()
        => await RefusedAsync(
            Judge.Under(
                new SecureHttpFetchOptions { BlockPrivateNetworks = true },
                Standing(PublicAddress, PrivateAddress)),
            "https://example.com/api");

    // Handed on, an unresolved name would be resolved again by the transport, past this check.
    [Fact]
    public async Task Refuses_ANameThatCannotBeResolved()
        => await RefusedBecauseAsync(
            Judge.Under(
                new SecureHttpFetchOptions { BlockPrivateNetworks = true },
                (_, _) => throw new InvalidOperationException("no answer")),
            "https://example.com/api",
            "Unable to resolve hostname 'example.com'");

    [Fact]
    public async Task Resolves_TheNameOfTheAddressItIsJudging()
    {
        string? asked = null;
        var judge = Judge.Under(
            new SecureHttpFetchOptions { BlockPrivateNetworks = true },
            (host, _) =>
            {
                asked = host;
                return Task.FromResult<IPAddress[]>([PublicAddress]);
            });

        await judge.OfAsync("https://example.com/api");

        Assert.Equal("example.com", asked);
    }

    [Fact]
    public async Task Resolves_UnderTheCallersCancellation()
    {
        var given = CancellationToken.None;
        var judge = Judge.Under(
            new SecureHttpFetchOptions { BlockPrivateNetworks = true },
            (_, cancellationToken) =>
            {
                given = cancellationToken;
                return Task.FromResult<IPAddress[]>([PublicAddress]);
            });

        await judge.OfAsync("https://example.com/api");

        // The runner's own token, which every row here is driven under, so this says the caller's token arrives
        // rather than that some token does.
        Assert.Equal(TestContext.Current.CancellationToken, given);
    }

    // The default resolution throws, so resolving a literal address would fail this row.
    [Fact]
    public async Task Allows_APublicAddress_WithoutResolvingIt()
        => await PassesAsync(Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = true }), PublicLiteral);

    [Fact]
    public async Task Allows_TheLocalhostName_WhenBlockingIsOff()
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = false }, Standing(PrivateAddress)),
            "https://localhost/api");

    [Fact]
    public async Task Allows_TheLoopbackAddress_WhenBlockingIsOff()
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = false }),
            "https://127.0.0.1/api");

    [Fact]
    public async Task Allows_APrivateNetworkAddress_WhenBlockingIsOff()
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = false }),
            "https://192.168.1.1/api");

    [Fact]
    public async Task Allows_TheLocalTopLevelDomain_WhenBlockingIsOff()
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = false }, Standing(PrivateAddress)),
            "https://myserver.local/api");

    [Fact]
    public async Task Allows_ASingleLabelName_WhenBlockingIsOff()
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = false }, Standing(PrivateAddress)),
            "https://intranet/api");

    [Fact]
    public async Task Allows_ANameStandingForAPrivateAddress_WhenBlockingIsOff()
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions { BlockPrivateNetworks = false }, Standing(PrivateAddress)),
            "https://example.com/api");

    [Fact]
    public async Task Allows_Https_WhenHttpsIsAllowed()
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions
            {
                AllowedSchemes = [Uri.UriSchemeHttps],
                BlockPrivateNetworks = false,
            },
            Standing(PublicAddress)),
            "https://example.com/api");

    [Fact]
    public async Task Refuses_Http_WhenOnlyHttpsIsAllowed()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions
            {
                AllowedSchemes = [Uri.UriSchemeHttps],
                BlockPrivateNetworks = false,
            }),
            "http://example.com/api",
            "URI scheme 'http' is not allowed");

    [Fact]
    public async Task Allows_Http_WhenHttpIsAllowed()
        // Plain HTTP, the member the default list would refuse.
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions
            {
                AllowedSchemes = [Uri.UriSchemeHttp, Uri.UriSchemeHttps],
                BlockPrivateNetworks = false,
            },
            Standing(PublicAddress)),
            "http://example.com/api");

    [Fact]
    public async Task Refuses_Http_WhenNoSchemesAreStated()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions
            {
                AllowedSchemes = null,
                BlockPrivateNetworks = false,
            }),
            "http://example.com/api",
            "URI scheme 'http' is not allowed");

    [Fact]
    public async Task Allows_Http_WhenTheStatedListIsEmpty()
        // Plain HTTP, because HTTPS passes under the default too and would prove nothing.
        => await PassesAsync(
            Judge.Under(new SecureHttpFetchOptions
            {
                AllowedSchemes = [],
                BlockPrivateNetworks = false,
            },
            Standing(PublicAddress)),
            "http://example.com/api");

    // The validator and the connection's address rule refuse separately; a permission has to clear both.
    [Fact]
    public async Task Allows_ANamedDestination_StandingForALoopbackAddress()
        => await PassesAsync(
            Judge.Under(
                new SecureHttpFetchOptions
                {
                    BlockPrivateNetworks = true,
                    AllowedDestinations = [new Uri("http://localhost:5002")],
                },
                Standing(IPAddress.Loopback)),
            "http://localhost:5002/health");

    // Over https so that the address is what refuses; in cleartext the scheme would.
    [Fact]
    public async Task Refuses_ANeighborOfANamedDestination()
        => await RefusedBecauseAsync(
            Judge.Under(new SecureHttpFetchOptions
            {
                BlockPrivateNetworks = true,
                AllowedDestinations = [new Uri("http://localhost:5002")],
            }),
            "https://169.254.169.254/latest/meta-data",
            "IP address '169.254.169.254' is private/internal");

    [Fact]
    public async Task ANameBehindNat64_IsRefusedOnlyInsideASpecialPurposeScope()
    {
        var judge = Judge.Under(
            new SecureHttpFetchOptions { BlockPrivateNetworks = true },
            Standing(IPAddress.Parse("64:ff9b::808:808")));

        await PassesAsync(judge, "https://example.com/api");
        using (SpecialPurposeFetches.Enter())
            await RefusedAsync(judge, "https://example.com/api");
    }

    [Theory]
    [InlineData(true, "https://example.com/api", false, OutboundAddressRule.NoPrivateOrReserved)]
    [InlineData(true, "https://example.com/api", true, OutboundAddressRule.NoSpecialPurpose)]
    [InlineData(true, "http://localhost:5002/health", true, OutboundAddressRule.Unrestricted)]
    [InlineData(true, "http://localhost:5002/other", true, OutboundAddressRule.NoSpecialPurpose)]
    [InlineData(false, "https://example.com/api", true, OutboundAddressRule.Unrestricted)]
    public void TheRuleARequestIsConnectedBy(bool block, string url, bool strict, OutboundAddressRule expected)
    {
        var judge = Judge.Under(new SecureHttpFetchOptions
        {
            BlockPrivateNetworks = block,
            AllowedDestinations = [new Uri("http://localhost:5002/health")],
        });

        using (strict ? SpecialPurposeFetches.Enter() : null)
            Assert.Equal(expected, judge.RuleFor(url));
    }

    [Fact]
    public async Task TheSendPath_JudgesTheAddressOfItsOwnRequest()
    {
        var (client, transport) = Sending(new SecureHttpFetchOptions { BlockPrivateNetworks = true });

        var refusal = await Assert.ThrowsAsync<OutboundAddressRefusedException>(
            () => client.GetAsync(
                "https://169.254.169.254/latest/meta-data", TestContext.Current.CancellationToken));

        Assert.Contains("IP address '169.254.169.254' is private/internal", refusal.Message);
        Assert.Equal(0, transport.Requests);
    }

    [Fact]
    public async Task TheSendPath_CarriesAnAllowedAddressThrough()
    {
        var (client, transport) = Sending(new SecureHttpFetchOptions { BlockPrivateNetworks = true });

        var response = await client.GetAsync(PublicLiteral, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, transport.Requests);
    }

    // Guards DNS rebinding: no system resolver knows the name, so only the given answer reaches the origin.
    [Fact]
    public async Task TheConnection_IsMadeToTheAddressTheSendResolved()
    {
        using var origin = new LoopbackOrigin();
        var url = $"http://rebind.invalid:{origin.Port}/jwks";
        var accessor = Options.Create(new SecureHttpFetchOptions { AllowedDestinations = [new Uri(url)] });
        var answers = 0;
        using var handler = new SsrfValidatingHttpMessageHandler(
            accessor,
            new SecureUriValidator(accessor, NullLogger<SecureUriValidator>.Instance),
            (_, _) => Interlocked.Increment(ref answers) == 1
                ? Task.FromResult(new[] { IPAddress.Loopback })
                : throw new InvalidOperationException("The name was resolved a second time."));
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);

        using var response = await invoker.SendAsync(
            new HttpRequestMessage(HttpMethod.Get, url), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, origin.Requests);
        Assert.Equal(1, answers);
    }

    [Fact]
    public async Task TheNamedOutboundProxy_CarriesTheRequest()
    {
        using var proxy = new LoopbackOrigin();
        var accessor = Options.Create(new SecureHttpFetchOptions
        {
            AllowedSchemes = [],
            OutboundProxy = new Uri($"http://127.0.0.1:{proxy.Port}/"),
        });
        using var handler = new SsrfValidatingHttpMessageHandler(
            accessor,
            new SecureUriValidator(accessor, NullLogger<SecureUriValidator>.Instance),
            Standing(PublicAddress));
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);

        // Bounded, since a request that skipped the proxy would be dialing the target's public address
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        using var response = await invoker.SendAsync(
            new HttpRequestMessage(HttpMethod.Get, "http://example.com/api"), deadline.Token);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["GET http://example.com/api HTTP/1.1"], proxy.RequestLines);
    }

    private static (HttpClient Client, CountingTransport Transport) Sending(SecureHttpFetchOptions options)
    {
        var accessor = Options.Create(options);
        var transport = new CountingTransport();
        var handler = new SsrfValidatingHttpMessageHandler(
            accessor,
            new SecureUriValidator(accessor, NullLogger<SecureUriValidator>.Instance),
            RefusesToResolve);

        // Releasing the transport the handler built for itself: this is the last moment anything holds it, because
        // the assignment below drops the only reference to it.
        Assert.NotNull(handler.InnerHandler);
        handler.InnerHandler.Dispose();
        handler.InnerHandler = transport;

        return (new HttpClient(handler), transport);
    }

    private sealed class CountingTransport : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
