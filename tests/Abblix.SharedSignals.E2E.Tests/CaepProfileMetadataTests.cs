// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.MinimalApi;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Receiver.SecurityEvent;
using Abblix.SharedSignals.Transmitter;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.SharedSignals.E2E.Tests;

// CAEP Interoperability Profile 1.0 Sections 2.3.3 and 2.3.7 require jwks_uri and an OAuth 2.0 scheme.
// SSF 1.0 Section 7.1 also requires jwks_uri of a signing Transmitter, and this package always signs.
public sealed class CaepProfileMetadataTests
{
    private const string Issuer = "https://transmitter.example";
    private const string SomeEvent = "https://tenant.example.com/events/membership-changed";
    private const string MutualTls = "urn:example:mutual-tls";

    [Fact]
    public async Task ATransmitterWithNothingButAnIssuer_AdvertisesOAuth()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(BaseOptions());

        var metadata = await ReadDocumentAsync(host, cancellationToken);

        Assert.NotNull(metadata.AuthorizationSchemes);
        Assert.Contains(metadata.AuthorizationSchemes, IsOAuth);
    }

    [Fact]
    public async Task AHostThatSuppliesItsOwnSchemes_GetsExactlyThose()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(BaseOptions() with
        {
            AuthorizationSchemes = [SchemeOf(MutualTls)],
        });

        var metadata = await ReadDocumentAsync(host, cancellationToken);

        var scheme = Assert.Single(metadata.AuthorizationSchemes!);
        Assert.Equal(MutualTls, SpecUrnOf(scheme));
    }

    [Fact]
    public async Task AHostThatDropsOAuth_IsWarnedAtStartup()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(
            BaseOptions() with
            {
                JwksUri = new Uri($"{Issuer}/jwks"),
                AuthorizationSchemes = [SchemeOf(MutualTls)],
            },
            recorder);

        Assert.Contains(recorder.Warnings, message => message.Contains(SchemeUrns.OAuth2));

        // The count is the message's only template argument, and nothing else here would notice it going
        // wrong: both other assertions match literals that live in the template itself.
        Assert.Contains(recorder.Warnings, message => message.Contains("The 1 configured"));
    }

    // The subjects-mode warning fires on the shipped default, deliberately, so this fixture overrides it.
    [Fact]
    public async Task AHostInsideTheProfile_IsNotWarned()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(
            BaseOptions() with
            {
                JwksUri = new Uri($"{Issuer}/jwks"),
                AuthorizationSchemes = [SchemeOf(SchemeUrns.OAuth2)],
                DefaultSubjectsMode = StreamSubjectsMode.All,
            },
            recorder,
            checksScopes: true);

        Assert.Empty(recorder.Warnings);
    }

    // CAEP Section 2.4.4 has receivers "assume that all subjects are implicitly included in a Stream", so a
    // None default matches no stream. The check reads the option only, not a declared stream's SubjectsMode.
    [Fact]
    public async Task ATransmitterWhoseNewStreamsWouldCoverNoSubject_IsWarnedAtStartup()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(BaseOptions(), recorder);

        Assert.Contains(recorder.Warnings, message => message.Contains("DefaultSubjectsMode"));
    }

    // No default for jwks_uri: only the host knows where its JWK Set is, and CAEP Section 2.4.2 sends
    // receivers there for the signing keys.
    [Fact]
    public async Task ATransmitterWithNoJwksUri_IsWarnedAtStartup()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(BaseOptions(), recorder);

        Assert.Contains(recorder.Warnings, message => message.Contains("jwks_uri"));
    }

    // An empty list is a decision to advertise no scheme: the member is omitted and nothing warns.
    [Fact]
    public async Task AHostThatAdvertisesNoScheme_PublishesNoMemberAndIsNotWarned()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(
            BaseOptions() with
            {
                JwksUri = new Uri($"{Issuer}/jwks"),
                AuthorizationSchemes = [],
                DefaultSubjectsMode = StreamSubjectsMode.All,
            },
            recorder,
            checksScopes: true);

        var metadata = await ReadDocumentAsync(host, cancellationToken);

        Assert.Null(metadata.AuthorizationSchemes);
        Assert.Empty(recorder.Warnings);
    }

    // The scheme is raw JSON whose shape belongs to the host, so a non-string spec_urn must not throw.
    [Fact]
    public async Task AHostWithANonStringSpecUrn_StartsAndIsWarned()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(
            BaseOptions() with
            {
                JwksUri = new Uri($"{Issuer}/jwks"),
                AuthorizationSchemes = [new JsonObject { ["spec_urn"] = 123 }],
            },
            recorder);

        Assert.Contains(recorder.Warnings, message => message.Contains(SchemeUrns.OAuth2));
    }

    // CAEP Section 2.7.2 makes checking token sufficiency a MUST. A host without GrantedScopesSelector
    // skips it and no receiver can tell, so the startup log is the only place to say it.
    [Fact]
    public async Task AHostThatChecksNoScope_IsWarnedAtStartup()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(
            BaseOptions() with { JwksUri = new Uri($"{Issuer}/jwks") },
            recorder);

        Assert.Contains(recorder.Warnings, message => message.Contains("GrantedScopesSelector"));
    }

    private static SharedSignalsTransmitterOptions BaseOptions() => new()
    {
        Issuer = Issuer,
        EventsSupported = [SomeEvent],
    };

    private static JsonObject SchemeOf(string specUrn)
        => new() { [TransmitterConfiguration.ParameterNames.SpecUrn] = specUrn };

    private static string? SpecUrnOf(JsonObject scheme)
        => scheme[TransmitterConfiguration.ParameterNames.SpecUrn]?.GetValue<string>();

    private static bool IsOAuth(JsonObject scheme) => SpecUrnOf(scheme) == SchemeUrns.OAuth2;

    private static async Task<WebApplication> StartAsync(
        SharedSignalsTransmitterOptions options,
        ILoggerProvider? recorder = null,
        bool checksScopes = false)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();

        if (recorder is not null)
        {
            builder.Logging.AddProvider(recorder);
        }

        builder.Services.AddSecurityEvents(o =>
            o.SigningKeySource = _ => Task.FromResult<JsonWebKey>(
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)));
        builder.Services.AddSharedSignalsTransmitter(options);

        // The startup check looks at scope checking too, so a fixture asserting NO warning must enable it.
        if (checksScopes)
        {
            builder.Services.AddSingleton(new SharedSignalsEndpointOptions
            {
                GrantedScopesSelector = _ => [SsfScopes.Manage],
            });
        }

        var app = builder.Build();
        // Maps the well-known configuration document too, which is where the profile check runs.
        app.MapSharedSignalsTransmitterEndpoints();
        await app.StartAsync();
        return app;
    }

    private static Task<TransmitterConfiguration> ReadDocumentAsync(
        WebApplication host, CancellationToken cancellationToken)
        => new TransmitterConfigurationClient(host.GetTestClient())
            .GetAsync(new Uri(Issuer), cancellationToken);

    private static class SchemeUrns
    {
        public const string OAuth2 = TransmitterConfiguration.AuthorizationSchemeUrns.OAuth2;
    }

    // Hand-written rather than mocked: the assertions are on the RENDERED text, template plus arguments.
    private sealed class RecordingProvider : ILoggerProvider
    {
        public List<string> Warnings { get; } = [];

        public ILogger CreateLogger(string categoryName) => new Recorder(Warnings);

        public void Dispose()
        {
            // Nothing to release: the recorders hold only the list of warnings the test reads.
        }

        private sealed class Recorder(List<string> warnings) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                if (logLevel >= LogLevel.Warning)
                {
                    warnings.Add(formatter(state, exception));
                }
            }
        }
    }
}
