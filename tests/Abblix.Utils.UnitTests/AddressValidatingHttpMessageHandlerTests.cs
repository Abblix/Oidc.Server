// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Abblix.Tests.Shared;

namespace Abblix.Utils.UnitTests;

[SuppressMessage("Minor Code Smell", "S1313:IP addresses should not be hardcoded",
    Justification = "The addresses are the values the guard under test judges; none of them is reached.")]
public class AddressValidatingHttpMessageHandlerTests
{
    private static readonly IPAddress PublicAddress = IPAddress.Parse("8.8.8.8");

    // The answer a name gives the second time it is asked.
    private static readonly IPAddress OtherPublicAddress = IPAddress.Parse("1.1.1.1");

    private static readonly IPAddress PrivateAddress = IPAddress.Parse("10.0.0.1");

    private static readonly ResolveHostDelegate RefusesToResolve = (host, _) => throw new NotSupportedException(
        $"This test resolved '{host}'; a unit test decides an address without leaving the process.");

    // The last answer repeats for every later question.
    private sealed class Resolver(params IPAddress[][] answers)
    {
        private int _asked;

        public List<string> Asked { get; } = [];

        public Task<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Asked.Add(host);
            var answer = answers[Math.Min(_asked++, answers.Length - 1)];
            return Task.FromResult(answer);
        }
    }

    // Records each address a connection is made to while reaching Origin instead, so an address that is not
    // reachable from a test can still be connected to.
    private sealed class Recording(ResolveHostDelegate? resolveHost, string? refusal = null, Uri? proxy = null)
        : AddressValidatingHttpMessageHandler(resolveHost, proxy)
    {
        public List<Uri> Judged { get; } = [];

        public CancellationToken Given { get; private set; }

        public OutboundAddressRule Rule { get; set; } = OutboundAddressRule.NoPrivateOrReserved;

        public List<IPEndPoint> Dialed { get; } = [];

        public LoopbackOrigin? Origin { get; init; }

        protected override Task GuardAsync(Uri requestUri, CancellationToken cancellationToken)
        {
            Judged.Add(requestUri);
            Given = cancellationToken;

            return refusal is null
                ? Task.CompletedTask
                : throw new HttpRequestException(refusal);
        }

        protected override OutboundAddressRule AddressRuleFor(Uri requestUri) => Rule;

        internal override async ValueTask<Stream> DialAsync(IPEndPoint endpoint, CancellationToken cancellationToken)
        {
            lock (Dialed)
                Dialed.Add(endpoint);

            var origin = Origin ?? throw new SocketException((int)SocketError.ConnectionRefused);
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, origin.Port), cancellationToken);
            return new NetworkStream(socket, ownsSocket: true);
        }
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

    private static (HttpClient Client, CountingTransport Transport) Sending(Recording handler)
    {
        var transport = new CountingTransport();
        Replacing(on: handler, with: transport);

        return (new HttpClient(handler), transport);
    }

    // Disposes the handler's own transport before the only reference is dropped. Whatever a row wraps the handler
    // in owns the new one, so a row disposes that and nothing else.
    private static void Replacing(Recording on, HttpMessageHandler with)
    {
        Assert.NotNull(on.InnerHandler);
        on.InnerHandler.Dispose();
        on.InnerHandler = with;
    }

    private static Task<HttpResponseMessage> GetAsync(HttpMessageInvoker invoker, string url)
        => invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, url), TestContext.Current.CancellationToken);

    // A followed 3xx re-sends to an address nothing vetted, and a proxy resolves the target itself. The other
    // settings are platform defaults, so this catches a wrong value but not a dropped line.
    [Theory]
    [InlineData(OutboundAddressRule.Unrestricted)]
    [InlineData(OutboundAddressRule.NoPrivateOrReserved)]
    [InlineData(OutboundAddressRule.NoSpecialPurpose)]
    [InlineData(OutboundAddressRule.NoSpecialPurposeButLoopback)]
    public void TheTransportItBuilds_FollowsNoRedirectAndCarriesNothingOfItsOwn(OutboundAddressRule rule)
    {
        using var handler = new Recording(RefusesToResolve);
        using var transport = handler.TransportFor(rule);

        Assert.False(transport.AllowAutoRedirect);
        Assert.Null(transport.Credentials);
        Assert.False(transport.UseCookies);
        Assert.Equal(DecompressionMethods.None, transport.AutomaticDecompression);
        Assert.False(transport.UseProxy);
        Assert.NotNull(transport.ConnectCallback);
    }

    [Fact]
    public void TheTransportItBuilds_GoesThroughTheProxyItWasGiven()
    {
        var proxy = new Uri("http://proxy.example.com:3128/");
        using var handler = new Recording(RefusesToResolve, proxy: proxy);
        using var transport = handler.TransportFor(OutboundAddressRule.NoPrivateOrReserved);

        Assert.True(transport.UseProxy);
        Assert.Equal(proxy, Assert.IsType<WebProxy>(transport.Proxy).Address);
    }

    [Fact]
    public async Task ThroughANamedProxy_APlainRequestReachesTheProxyNamingItsTarget()
    {
        using var proxy = new LoopbackOrigin();
        var handler = new Recording(
            new Resolver([PublicAddress]).ResolveAsync,
            proxy: new Uri($"http://127.0.0.1:{proxy.Port}/")) { Origin = proxy };
        using var invoker = new HttpMessageInvoker(handler);

        using var response = await GetAsync(invoker, "http://public.example.com/keys");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["GET http://public.example.com/keys HTTP/1.1"], proxy.RequestLines);
        Assert.Equal([new IPEndPoint(IPAddress.Loopback, proxy.Port)], handler.Dialed);
    }

    // The origin standing for the proxy answers the tunnel and then speaks no TLS, so the request fails after the
    // proxy was asked: only the asking is under test.
    [Fact]
    public async Task ThroughANamedProxy_AnHttpsRequestAsksTheProxyForATunnel()
    {
        using var proxy = new LoopbackOrigin();
        var handler = new Recording(
            new Resolver([PublicAddress]).ResolveAsync,
            proxy: new Uri($"http://127.0.0.1:{proxy.Port}/")) { Origin = proxy };
        using var invoker = new HttpMessageInvoker(handler);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));

        await Assert.ThrowsAnyAsync<Exception>(() => invoker.SendAsync(
            new HttpRequestMessage(HttpMethod.Get, "https://public.example.com/keys"), deadline.Token));

        Assert.Equal(["CONNECT public.example.com:443 HTTP/1.1"], proxy.RequestLines);
    }

    [Fact]
    public async Task ThroughANamedProxy_ARefusedAddressIsRefusedBeforeTheProxyIsContacted()
    {
        using var proxy = new LoopbackOrigin();
        var handler = new Recording(
            new Resolver([PrivateAddress]).ResolveAsync,
            proxy: new Uri($"http://127.0.0.1:{proxy.Port}/")) { Origin = proxy };
        using var invoker = new HttpMessageInvoker(handler);

        await Assert.ThrowsAsync<OutboundAddressRefusedException>(
            () => GetAsync(invoker, "http://internal.example.com/keys"));

        Assert.Equal(0, proxy.Connections);
        Assert.Empty(handler.Dialed);
    }

    [Fact]
    public async Task EverySend_IsJudgedOnItsOwnAddress()
    {
        var handler = new Recording(new Resolver([PublicAddress]).ResolveAsync);
        var (client, transport) = Sending(handler);

        using (client)
        {
            await client.GetAsync(new Uri("https://first.example.com/a"), TestContext.Current.CancellationToken);
            await client.GetAsync(new Uri("https://second.example.com/b"), TestContext.Current.CancellationToken);

            Assert.Equal(
                [new Uri("https://first.example.com/a"), new Uri("https://second.example.com/b")],
                handler.Judged);

            Assert.Equal(2, transport.Requests);
        }
    }

    // Through an invoker: a client hands its handler a token of its own that only follows the caller's, so the row
    // could not tell the caller's token from one this handler invented.
    [Fact]
    public async Task TheCheck_RunsUnderTheCallersCancellation()
    {
        var resolvedUnder = CancellationToken.None;
        var handler = new Recording((_, cancellationToken) =>
        {
            resolvedUnder = cancellationToken;
            return Task.FromResult<IPAddress[]>([PublicAddress]);
        });
        Replacing(on: handler, with: new CountingTransport());

        using var invoker = new HttpMessageInvoker(handler);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(
            TestContext.Current.CancellationToken);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("https://example.com/"));

        await invoker.SendAsync(request, cancellation.Token);

        Assert.Equal(cancellation.Token, handler.Given);
        Assert.Equal(cancellation.Token, resolvedUnder);
    }

    [Fact]
    public async Task ARefusedAddress_NeverReachesTheTransport()
    {
        var handler = new Recording(RefusesToResolve, "not this address");
        var (client, transport) = Sending(handler);

        using (client)
        {
            var refusal = await Assert.ThrowsAsync<HttpRequestException>(
                () => client.GetAsync(
                    new Uri("https://refused.example.com/"), TestContext.Current.CancellationToken));

            Assert.Equal("not this address", refusal.Message);
            Assert.Equal(0, transport.Requests);
        }
    }

    // Through an invoker: a client refuses a request with no address before any handler runs, so a row built on one
    // would stay green with this handler's check deleted.
    [Fact]
    public async Task ARequestWithNoAddress_IsRefusedWithoutBeingJudged()
    {
        var handler = new Recording(RefusesToResolve);
        var transport = new CountingTransport();
        Replacing(on: handler, with: transport);

        using var invoker = new HttpMessageInvoker(handler);
        using var request = new HttpRequestMessage { RequestUri = null };

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => invoker.SendAsync(request, TestContext.Current.CancellationToken));

        // The reason too: the two counters below hold for a handler that refuses for any other reason.
        Assert.Equal("A request through this handler must carry a target URI.", refusal.Message);
        Assert.Empty(handler.Judged);
        Assert.Equal(0, transport.Requests);
    }

    // A name answering one address to the check and another to the socket is how a rebinding gets past a check.
    [Fact]
    public async Task TheConnection_IsMadeToTheAnswerTheSendJudged_NotToASecondOne()
    {
        using var origin = new LoopbackOrigin();
        var resolver = new Resolver([PublicAddress], [OtherPublicAddress]);
        var handler = new Recording(resolver.ResolveAsync) { Origin = origin };
        using var invoker = new HttpMessageInvoker(handler);

        using var response = await GetAsync(invoker, $"http://rebind.example.com:{origin.Port}/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal([new IPEndPoint(PublicAddress, origin.Port)], handler.Dialed);
        Assert.Equal(["rebind.example.com"], resolver.Asked);
    }

    // One refused address among the answers refuses the send: the next connection to the same name may take another
    // of them.
    [Fact]
    public async Task OneRefusedAddressAmongTheAnswers_RefusesTheSendBeforeAnyConnection()
    {
        using var origin = new LoopbackOrigin();
        var handler = new Recording(new Resolver([PublicAddress, PrivateAddress]).ResolveAsync) { Origin = origin };
        using var invoker = new HttpMessageInvoker(handler);

        await Assert.ThrowsAsync<OutboundAddressRefusedException>(
            () => GetAsync(invoker, $"http://mixed.example.com:{origin.Port}/"));

        Assert.Empty(handler.Dialed);
        Assert.Equal(0, origin.Connections);
    }

    // The same private answer is connected to under a permissive rule, so a refusal of it is the rule's and not the
    // handler's own.
    [Fact]
    public async Task ADestinationPermittedOutright_IsConnectedToWhateverItResolvesTo()
    {
        using var origin = new LoopbackOrigin();
        var handler = new Recording(new Resolver([PrivateAddress]).ResolveAsync)
        {
            Origin = origin,
            Rule = OutboundAddressRule.Unrestricted,
        };
        using var invoker = new HttpMessageInvoker(handler);

        using var response = await GetAsync(invoker, $"http://permitted.example.com:{origin.Port}/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal([new IPEndPoint(PrivateAddress, origin.Port)], handler.Dialed);
    }

    // The second answer passes its own rule, so its send is not refused: what is read is whether it gets its own
    // connection instead of reusing one opened to an address its rule refuses.
    [Fact]
    public async Task AConnectionOpenedUnderOneRule_DoesNotCarryARequestJudgedByAnother()
    {
        using var origin = new LoopbackOrigin();
        var handler = new Recording(new Resolver([PrivateAddress], [PublicAddress]).ResolveAsync)
        {
            Origin = origin,
            Rule = OutboundAddressRule.Unrestricted,
        };
        using var invoker = new HttpMessageInvoker(handler);
        var url = $"http://shared.example.com:{origin.Port}/";

        (await GetAsync(invoker, url)).Dispose();

        handler.Rule = OutboundAddressRule.NoPrivateOrReserved;
        (await GetAsync(invoker, url)).Dispose();

        Assert.Equal(
            [new IPEndPoint(PrivateAddress, origin.Port), new IPEndPoint(PublicAddress, origin.Port)],
            handler.Dialed);
        Assert.Equal(2, origin.Connections);
    }

    // The control for AConnectionOpenedUnderOneRule_DoesNotCarryARequestJudgedByAnother: two connections there
    // mean the rules are kept apart, not that the transport never reuses one.
    [Fact]
    public async Task UnderOneRule_TheConnectionIsReused()
    {
        using var origin = new LoopbackOrigin();
        var handler = new Recording(new Resolver([PublicAddress]).ResolveAsync) { Origin = origin };
        using var invoker = new HttpMessageInvoker(handler);
        var url = $"http://shared.example.com:{origin.Port}/";

        (await GetAsync(invoker, url)).Dispose();

        (await GetAsync(invoker, url)).Dispose();

        Assert.Single(handler.Dialed);
        Assert.Equal(2, origin.Requests);
    }

    [Theory]
    [InlineData(OutboundAddressRule.Unrestricted)]
    [InlineData(OutboundAddressRule.NoPrivateOrReserved)]
    [InlineData(OutboundAddressRule.NoSpecialPurpose)]
    [InlineData(OutboundAddressRule.NoSpecialPurposeButLoopback)]
    public async Task TheTlsOptionsItIsGiven_ValidateTheServersCertificate(OutboundAddressRule rule)
    {
        using var certificate = SelfSignedCertificate("tls.example.com");
        using var origin = new LoopbackOrigin(certificate: certificate);
        var handler = new Recording(new Resolver([PublicAddress]).ResolveAsync) { Origin = origin, Rule = rule };
        var validated = new List<SslPolicyErrors>();
        handler.SslOptions.RemoteCertificateValidationCallback = (sender, presented, chain, errors) =>
        {
            validated.Add(errors);
            return AcceptingOnly(certificate)(sender, presented, chain, errors);
        };
        using var invoker = new HttpMessageInvoker(handler);

        using var response = await GetAsync(invoker, $"https://tls.example.com:{origin.Port}/keys");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.NotEqual(SslPolicyErrors.None, Assert.Single(validated));
        Assert.Equal([new IPEndPoint(PublicAddress, origin.Port)], handler.Dialed);
    }

    // The control for TheTlsOptionsItIsGiven_ValidateTheServersCertificate: passing there is the options taking
    // effect and not an origin any transport would accept.
    [Fact]
    public async Task WithoutTlsOptions_ASelfSignedCertificateIsRefused()
    {
        using var certificate = SelfSignedCertificate("tls.example.com");
        using var origin = new LoopbackOrigin(certificate: certificate);
        var handler = new Recording(new Resolver([PublicAddress]).ResolveAsync) { Origin = origin };
        using var invoker = new HttpMessageInvoker(handler);

        var failure = await Assert.ThrowsAsync<HttpRequestException>(
            () => GetAsync(invoker, $"https://tls.example.com:{origin.Port}/keys"));

        Assert.IsType<AuthenticationException>(failure.InnerException);
    }

    // A certificate's AIA address is chosen by the endpoint, so fetching it would be a request nothing vetted.
    [Fact]
    public async Task ValidatingACertificate_DoesNotFetchItsIssuerFromTheAddressItNames()
    {
        using var issuerLocation = new LoopbackOrigin();
        using var certificate = LeafNamingItsIssuerAt(issuerLocation);
        using var origin = new LoopbackOrigin(certificate: certificate);
        var originsOwnFetches = await FetchesOfTheOriginItselfAsync(origin, certificate, issuerLocation);
        var handler = new Recording(new Resolver([PublicAddress]).ResolveAsync) { Origin = origin };
        handler.SslOptions.RemoteCertificateValidationCallback = AcceptingOnly(certificate);
        using var invoker = new HttpMessageInvoker(handler);

        using var response = await GetAsync(invoker, $"https://tls.example.com:{origin.Port}/keys");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(originsOwnFetches, issuerLocation.Connections);
    }

    // Also the control for ValidatingACertificate_DoesNotFetchItsIssuerFromTheAddressItNames: no fetch there is the
    // default at work, not a certificate the platform would never fetch for.
    [Fact]
    public async Task AHostsOwnChainPolicy_IsKept_AndMayFetchTheIssuer()
    {
        using var issuerLocation = new LoopbackOrigin();
        using var certificate = LeafNamingItsIssuerAt(issuerLocation);
        using var origin = new LoopbackOrigin(certificate: certificate);
        var originsOwnFetches = await FetchesOfTheOriginItselfAsync(origin, certificate, issuerLocation);
        var handler = new Recording(new Resolver([PublicAddress]).ResolveAsync) { Origin = origin };
        handler.SslOptions.RemoteCertificateValidationCallback = AcceptingOnly(certificate);
        var hostsPolicy = new X509ChainPolicy
        {
            DisableCertificateDownloads = false,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        handler.SslOptions.CertificateChainPolicy = hostsPolicy;
        using var invoker = new HttpMessageInvoker(handler);

        using var response = await GetAsync(invoker, $"https://tls.example.com:{origin.Port}/keys");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(issuerLocation.Connections > originsOwnFetches);
        Assert.Same(hostsPolicy, handler.SslOptions.CertificateChainPolicy);
        Assert.False(hostsPolicy.DisableCertificateDownloads);
    }

    // Some platforms complete the server's chain on the server's side too, through the same AIA address, so the
    // client's fetches are counted from here.
    private static async Task<int> FetchesOfTheOriginItselfAsync(
        LoopbackOrigin origin,
        X509Certificate2 certificate,
        LoopbackOrigin issuerLocation)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, origin.Port, cancellationToken);
        await using var tls = new SslStream(tcp.GetStream());
        await tls.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions
            {
                TargetHost = "tls.example.com",
                RemoteCertificateValidationCallback = AcceptingOnly(certificate),
                CertificateChainPolicy = new X509ChainPolicy
                {
                    DisableCertificateDownloads = true,
                    RevocationMode = X509RevocationMode.NoCheck,
                },
            },
            cancellationToken);

        return issuerLocation.Connections;
    }

    // A fresh AIA path each time, so no fetch of the issuer is answered from a cache.
    private static X509Certificate2 LeafNamingItsIssuerAt(LoopbackOrigin issuerLocation)
    {
        var location = new Uri($"http://127.0.0.1:{issuerLocation.Port}/{Guid.NewGuid():N}.cer");
        using var issuerKey = RSA.Create(2048);
        var issuerRequest = new CertificateRequest(
            "CN=Missing Issuer", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuerRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        var issuerKeyId = new X509SubjectKeyIdentifierExtension(issuerRequest.PublicKey, false);
        issuerRequest.CertificateExtensions.Add(issuerKeyId);

        var now = TimeProvider.System.GetUtcNow();
        using var issuer = issuerRequest.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(2));

        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=tls.example.com", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("tls.example.com");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(issuerKeyId));
        request.CertificateExtensions.Add(
            new X509AuthorityInformationAccessExtension(null, [location.AbsoluteUri]));

        using var issued = request.Create(issuer, now.AddMinutes(-5), now.AddHours(1), [1, 2, 3, 4]);
        using var withKey = issued.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), password: null);
    }

    private static RemoteCertificateValidationCallback AcceptingOnly(X509Certificate2 expected)
        => (_, presented, _, _)
            => presented is not null && presented.GetRawCertData().AsSpan().SequenceEqual(expected.RawData);

    // Reloaded from PKCS#12 so a server can authenticate with it.
    private static X509Certificate2 SelfSignedCertificate(string host)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());

        var now = TimeProvider.System.GetUtcNow();
        using var created = request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), password: null);
    }

    [Fact]
    public async Task ARefusedLiteral_IsRefusedWithoutResolving()
    {
        var handler = new Recording(RefusesToResolve);
        using var invoker = new HttpMessageInvoker(handler);

        await Assert.ThrowsAsync<OutboundAddressRefusedException>(
            () => GetAsync(invoker, "http://169.254.169.254/latest/meta-data"));

        Assert.Empty(handler.Dialed);
    }

    // The transport names an IPv6 literal with brackets and the URI's address form without, and the connection must
    // still find the address its send judged.
    [Fact]
    [SuppressMessage("Minor Vulnerability", "S5332:Using clear-text protocols is security-sensitive",
        Justification = "The origin is a plain HTTP listener on the loopback, inside the test process.")]
    public async Task AnIPv6Literal_IsConnectedToWithoutResolving()
    {
        using var origin = new LoopbackOrigin();
        var handler = new Recording(RefusesToResolve)
        {
            Origin = origin,
            Rule = OutboundAddressRule.Unrestricted,
        };
        using var invoker = new HttpMessageInvoker(handler);

        using var response = await GetAsync(invoker, $"http://[::1]:{origin.Port}/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal([new IPEndPoint(IPAddress.IPv6Loopback, origin.Port)], handler.Dialed);
    }

    // The name is resolved in the form the transport connects by, or the connection would not find the judged
    // answer.
    [Fact]
    [SuppressMessage("Minor Vulnerability", "S5332:Using clear-text protocols is security-sensitive",
        Justification = "The origin is a plain HTTP listener on the loopback, inside the test process.")]
    public async Task AnInternationalizedName_IsResolvedInItsAsciiForm()
    {
        using var origin = new LoopbackOrigin();
        var resolver = new Resolver([PublicAddress]);
        var handler = new Recording(resolver.ResolveAsync) { Origin = origin };
        using var invoker = new HttpMessageInvoker(handler);

        using var response = await GetAsync(invoker, $"http://bücher.example:{origin.Port}/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["xn--bcher-kva.example"], resolver.Asked);
        Assert.Equal([new IPEndPoint(PublicAddress, origin.Port)], handler.Dialed);
    }

    [Theory]
    [InlineData(OutboundAddressRule.NoPrivateOrReserved, typeof(OutboundAddressRefusedException))]
    [InlineData(OutboundAddressRule.NoSpecialPurpose, typeof(OutboundAddressRefusedException))]
    [InlineData(OutboundAddressRule.NoSpecialPurposeButLoopback, typeof(OutboundAddressRefusedException))]
    [InlineData(OutboundAddressRule.Unrestricted, typeof(HttpRequestException))]
    public async Task ANameThatCannotBeResolved_IsRefused(OutboundAddressRule rule, Type thrown)
    {
        var handler = new Recording((_, _) => throw new SocketException((int)SocketError.HostNotFound)) { Rule = rule };
        using var invoker = new HttpMessageInvoker(handler);

        var failure = await Assert.ThrowsAnyAsync<HttpRequestException>(
            () => GetAsync(invoker, "http://nowhere.example.com/"));

        Assert.IsType(thrown, failure, exactMatch: true);
        Assert.IsType<SocketException>(failure.InnerException);
        Assert.Empty(handler.Dialed);
    }

    // The transport makes a QUIC connection without the step that connects to the judged address.
    [Theory]
    [InlineData(3, 0, HttpVersionPolicy.RequestVersionExact)]
    [InlineData(2, 0, HttpVersionPolicy.RequestVersionOrHigher)]
    public async Task ARequestThatMayGoOverHttp3_IsRefused(int major, int minor, HttpVersionPolicy policy)
    {
        using var origin = new LoopbackOrigin();
        var handler = new Recording(new Resolver([PublicAddress]).ResolveAsync) { Origin = origin };
        using var invoker = new HttpMessageInvoker(handler);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://quic.example.com:{origin.Port}/")
        {
            Version = new Version(major, minor),
            VersionPolicy = policy,
        };

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));

        await Assert.ThrowsAsync<OutboundAddressRefusedException>(
            () => invoker.SendAsync(request, deadline.Token));

        Assert.Empty(handler.Dialed);
    }
}
