// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Abblix.Jwt;
using Abblix.SecurityEvents;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Delivery;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.Validation;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Receiver.SecurityEvent;
using Abblix.SharedSignals.Transmitter;
using Abblix.SharedSignals.Events;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SecurityEvents.Subjects;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

public class SharedSignalsServiceCollectionTests
{
    private static SharedSignalsTransmitterOptions TransmitterOptions => new()
    {
        Issuer = "https://tr.example.com",
        PollEndpointFactory = streamId => new Uri($"https://tr.example.com/ssf/poll/{streamId}"),
    };

    private sealed class RecordingSigner : ISecurityEventTokenSigner
    {
        public List<SecurityEventToken> Signed { get; } = [];

        public Task<string> SignAsync(SecurityEventToken token, CancellationToken cancellationToken = default)
        {
            Signed.Add(token);
            return Task.FromResult($"signed.{token.JwtId}");
        }
    }

    // A host's options win (TryAddSingleton). Signing with the captured argument, a receiver checking "iss"
    // against the stream (SSF 1.0 Section 7.2.2) would refuse every token this side records as delivered.
    [Fact]
    public async Task TheIssuerIsResolved_NotCaptured()
    {
        const string hostIssuer = "https://tr.host.example.com";
        var cancellationToken = TestContext.Current.CancellationToken;

        var signer = new RecordingSigner();
        var services = SecurityEventsBase();
        services.AddSingleton<ISecurityEventTokenSigner>(signer);

        // Registered BEFORE the package call, which is what makes its TryAddSingleton a no-op and hands
        // the argument and the container two different answers about one value.
        services.AddSingleton(TransmitterOptions with { Issuer = hostIssuer });
        services.AddSharedSignalsTransmitter(
            TransmitterOptions with { Issuer = "https://placeholder.example.com" });

        await using var provider = services.BuildServiceProvider();

        var stream = new StreamState
        {
            ReceiverId = "receiver-a",
            Status = StreamStatuses.Enabled,
            SubjectsMode = StreamSubjectsMode.None,
            Configuration = new StreamConfiguration
            {
                StreamId = "s-1",
                Issuer = hostIssuer,
                Audiences = ["https://receiver.example.com"],
                EventsDelivered = [],
                Delivery = new PollDeliveryMethod(new Uri("https://tr.example.com/ssf/poll/s-1")),
            },
        };

        Assert.True(await provider.GetRequiredService<IStreamStore>()
            .TryCreateAsync(stream, cancellationToken));

        await provider.GetRequiredService<EventDispatcher>().DispatchToStreamAsync(
            stream,
            new SecurityEventDescriptor
            {
                EventType = SharedSignalsEventTypes.StreamUpdated,
                Subject = new OpaqueSubject(stream.Configuration.StreamId),
                Payload = new StreamUpdatedEventPayload { Status = StreamStatuses.Enabled },
            },
            asStatusAnnouncement: true,
            cancellationToken);

        // Queued unsigned, so the issuer is read off what the delivery signs.
        var queued = Assert.Single(await provider.GetRequiredService<IEventOutbox>().PendingAsync(
            stream.ReceiverId, stream.Configuration.StreamId, null, cancellationToken));
        await provider.GetRequiredService<QueuedEventSigner>().SignAsync(queued, cancellationToken);
        var minted = Assert.Single(signer.Signed);

        // Against the stream's own issuer as well as the literal: these two are the pair a receiver
        // compares, and the defect is precisely that they can differ.
        Assert.Equal(hostIssuer, minted.Issuer);
        Assert.Equal(stream.Configuration.Issuer, minted.Issuer);
    }

    [Theory]
    [InlineData("ftp://proxy.example.com", true)]
    [InlineData("http://proxy.example.com:3128", false)]
    public async Task AnUnusableOutboundProxy_IsRefusedAtStartup(string proxy, bool refused)
    {
        var services = SecurityEventsBase();
        services.AddSharedSignalsTransmitter(TransmitterOptions with { OutboundProxy = new Uri(proxy) });
        using var provider = services.BuildServiceProvider();

        var failure = await Record.ExceptionAsync(() => provider.GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken));

        Assert.Equal(refused, failure is OptionsValidationException);
        Assert.Equal(refused, failure is not null);
    }

    // The delivery guard uses the container's address policy, which a host may register with its own proxy.
    [Fact]
    public async Task AnUnusableProxyOfAHostsOwnAddressPolicy_IsRefusedAtStartup()
    {
        var services = SecurityEventsBase();
        services.AddSingleton(new ReceiverAddressPolicy(
            TransmitterOptions with { OutboundProxy = new Uri("ftp://proxy.example.com") }));
        services.AddSharedSignalsTransmitter(TransmitterOptions);
        using var provider = services.BuildServiceProvider();

        await Assert.ThrowsAsync<OptionsValidationException>(() => provider.GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken));
    }

    // The signer and key resolver a real host wires with keys are faked: these tests are about wiring.
    private static IServiceCollection SecurityEventsBase()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ISecurityEventTokenSigner, FakeSigner>();
        services.AddSingleton<IIssuerKeyResolver, EmptyKeyResolver>();
        return services.AddSecurityEvents();
    }

    [Fact]
    public void Transmitter_ResolvesWhole_AndAHostStoreWins()
    {
        var services = SecurityEventsBase();
        var hostStore = new InMemoryStreamStore();
        services.AddSingleton<IStreamStore>(hostStore);

        using var provider = services
            .AddSharedSignalsTransmitter(TransmitterOptions)
            .BuildServiceProvider();

        Assert.NotNull(provider.GetRequiredService<StreamManagementService>());
        Assert.NotNull(provider.GetRequiredService<EventDispatcher>());
        Assert.NotNull(provider.GetRequiredService<PollEndpointHandler>());
        Assert.NotNull(provider.GetRequiredService<PushDeliverySender>());
        Assert.Same(hostStore, provider.GetRequiredService<IStreamStore>());
    }

    // A scaled-out deployment MUST replace the default claim, so a host's own has to win.
    [Fact]
    public void Transmitter_ClaimsStreams_AndAHostLeaseWins()
    {
        var services = SecurityEventsBase();

        using var defaults = services
            .AddSharedSignalsTransmitter(TransmitterOptions)
            .BuildServiceProvider();

        Assert.IsType<ProcessLocalDeliveryLease>(defaults.GetRequiredService<IDeliveryLease>());

        var withHostLease = SecurityEventsBase();
        var hostLease = new ProcessLocalDeliveryLease(TimeProvider.System);
        withHostLease.AddSingleton<IDeliveryLease>(hostLease);

        using var provider = withHostLease
            .AddSharedSignalsTransmitter(TransmitterOptions)
            .BuildServiceProvider();

        Assert.Same(hostLease, provider.GetRequiredService<IDeliveryLease>());
    }

    // Refused before the service exists, so it writes nothing the receiver would never be told about.
    [Fact]
    public void AnEmptyIssuer_IsRefusedBeforeAnythingIsWritten()
    {
        var services = SecurityEventsBase();
        services.AddSingleton(TransmitterOptions with { Issuer = string.Empty });
        services.AddSharedSignalsTransmitter(TransmitterOptions);
        using var provider = services.BuildServiceProvider();

        var exception = Assert.Throws<ArgumentException>(() => provider.GetRequiredService<StreamManagementService>());

        Assert.Equal("options", exception.ParamName);
    }

    [Fact]
    public void WithoutTheSecurityEventsCore_TheRoleRefuses_NamingThePrerequisite()
    {
        var exception = Assert.Throws<InvalidOperationException>(
            () => new ServiceCollection().AddSharedSignalsTransmitter(TransmitterOptions));

        Assert.Contains("AddSecurityEvents", exception.Message);
    }

    [Fact]
    public async Task Receiver_RunsTheSharedSignalsSteps_InsideTheComposedPipeline()
    {
        // The token has no valid signature: a signature error would mean ForbidSubStep is ordered after that
        // work, success that it is not wired at all.
        var services = SecurityEventsBase().AddSharedSignalsReceiver(new SharedSignalsValidationOptions
        {
            StreamIssuer = "https://tr.example.com",
        });
        services.AddSingleton<ISecurityEventSink, NullSink>();

        await using var provider = services.BuildServiceProvider();

        var validator = provider.GetRequiredKeyedService<ISecurityEventTokenValidator>(
            ValidationProfileKeys.SecurityEvent);

        var verdict = await validator.ValidateAsync(
            UnsignedToken(payload: """{"sub": "user-1", "events": {"urn:example": {}}}"""),
            provider.GetRequiredService<SharedSignalsValidationOptions>(),
            TestContext.Current.CancellationToken);

        Assert.True(verdict.TryGetFailure(out var error));
        Assert.Equal(SecurityEventTokenErrorCode.TokenConfusion, error.Code);
        Assert.Contains("4.1.2", error.Description);
    }

    [Fact]
    public void Receiver_RegisteredTwice_AddsEachStepOnce()
    {
        var services = SecurityEventsBase();
        var options = new SharedSignalsValidationOptions();

        services.AddSharedSignalsReceiver(options).AddSharedSignalsReceiver(options);

        // The composed members are keyed descriptors, so the implementation type sits behind
        // the keyed property.
        Assert.Single(services, descriptor =>
            (descriptor.IsKeyedService
                ? descriptor.KeyedImplementationType
                : descriptor.ImplementationType) == typeof(ForbidSubStep));
    }

    private sealed class NullSink : ISecurityEventSink
    {
        public Task<DeliveryError?> ConsumeAsync(
            ValidatedSecurityEventToken token,
            CancellationToken cancellationToken = default)
            => Task.FromResult<DeliveryError?>(null);
    }

    private sealed class FakeSigner : ISecurityEventTokenSigner
    {
        public Task<string> SignAsync(SecurityEventToken token, CancellationToken cancellationToken = default)
            => Task.FromResult($"signed.{token.JwtId}");
    }

    private sealed class EmptyKeyResolver : IIssuerKeyResolver
    {
        public async IAsyncEnumerable<JsonWebKey> ResolveSigningKeysAsync(
            string issuer,
            string? keyId = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    // Enough for the parse and the unverified checks, nothing for the signature step.
    private static string UnsignedToken(string payload)
    {
        const string header = """{"typ": "secevent+jwt", "alg": "none"}""";
        return $"{Base64Url(header)}.{Base64Url(payload)}.";
    }

    private static string Base64Url(string json)
        => Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(
                JsonSerializer.Deserialize<JsonElement>(json))))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}
