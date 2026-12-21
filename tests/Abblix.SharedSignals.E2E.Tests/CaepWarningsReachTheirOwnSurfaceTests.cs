// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.MinimalApi;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Transmitter;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.SharedSignals.E2E.Tests;

// The document and the management routes are mapped by separate calls and a host may map either alone:
// configured streams need only the document, and a gateway may serve it while the routes are mapped.
public sealed class CaepWarningsReachTheirOwnSurfaceTests
{
    private const string Issuer = "https://transmitter.example";

    [Fact]
    public async Task AHostMappingOnlyTheDocument_IsNotWarnedAboutTheManagementApi()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(recorder, app => app.MapSharedSignalsConfigurationDocument());

        Assert.DoesNotContain(recorder.Warnings, message => message.Contains("GrantedScopesSelector"));
        Assert.DoesNotContain(recorder.Warnings, message => message.Contains("DefaultSubjectsMode"));
    }

    [Fact]
    public async Task AHostMappingOnlyTheDocument_IsStillWarnedAboutTheDocument()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(recorder, app => app.MapSharedSignalsConfigurationDocument());

        Assert.Contains(recorder.Warnings, message => message.Contains("jwks_uri"));
    }

    [Fact]
    public async Task AHostMappingTheManagementApiWithoutTheDocument_IsWarnedAboutScopeChecking()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(
            recorder,
            app => app.MapSharedSignalsTransmitterEndpoints(),
            new SharedSignalsEndpointOptions { MapWellKnownConfiguration = false });

        Assert.Contains(recorder.Warnings, message => message.Contains("GrantedScopesSelector"));
        Assert.Contains(recorder.Warnings, message => message.Contains("DefaultSubjectsMode"));
    }

    [Fact]
    public async Task AHostMappingBothSurfaces_HearsEachWarningOnce()
    {
        var recorder = new RecordingProvider();

        await using var host = await StartAsync(recorder, app => app.MapSharedSignalsTransmitterEndpoints());

        Assert.Equal(1, recorder.Warnings.Count(message => message.Contains("jwks_uri")));
        Assert.Equal(1, recorder.Warnings.Count(message => message.Contains("GrantedScopesSelector")));
        Assert.Equal(1, recorder.Warnings.Count(message => message.Contains("DefaultSubjectsMode")));
    }

    private static async Task<WebApplication> StartAsync(
        ILoggerProvider recorder,
        Action<WebApplication> map,
        SharedSignalsEndpointOptions? endpointOptions = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(recorder);

        builder.Services.AddSecurityEvents(o =>
            o.SigningKeySource = _ => Task.FromResult<JsonWebKey>(
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)));

        // Outside the profile on every count the checks look at, so each row asserts which warning ARRIVES:
        // no jwks_uri, no scope selector, and new streams covering no subject.
        builder.Services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = Issuer,
            DefaultSubjectsMode = StreamSubjectsMode.None,
        });

        if (endpointOptions is not null)
        {
            builder.Services.AddSingleton(endpointOptions);
        }

        var app = builder.Build();
        map(app);
        await app.StartAsync();
        return app;
    }

    private sealed class RecordingProvider : ILoggerProvider
    {
        private readonly List<string> _warnings = [];

        public IReadOnlyList<string> Warnings
        {
            get
            {
                lock (_warnings) return _warnings.ToArray();
            }
        }

        public ILogger CreateLogger(string categoryName) => new Recorder(_warnings);

        public void Dispose()
        {
            // Nothing to release: the recorders hold only the list of warnings the test reads.
        }

        private sealed class Recorder(List<string> warnings) : ILogger
        {
            public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;

            public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                if (!IsEnabled(logLevel))
                    return;

                lock (warnings) warnings.Add(formatter(state, exception));
            }
        }

        private sealed class NullScope : IDisposable
        {
            public static readonly NullScope Instance = new();

            public void Dispose()
            {
            }
        }
    }
}
