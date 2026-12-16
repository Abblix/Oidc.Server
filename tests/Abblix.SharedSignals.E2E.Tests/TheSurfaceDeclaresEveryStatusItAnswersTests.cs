// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Mime;
using System.Text;
using System.Net.Http.Json;
using Abblix.Jwt;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.MinimalApi;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Transmitter;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Mvc.ApiExplorer;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.SharedSignals.E2E.Tests;

// A generated client needs a branch for every status a route sends, framework 415 and 400 included, and
// none for unsent ones. A 405 matches no endpoint, so no operation could declare it.
public sealed class TheSurfaceDeclaresEveryStatusItAnswersTests
{
    private const string Issuer = "https://transmitter.example";
    private const string SomeEvent = "https://tenant.example.com/events/membership-changed";
    private const string Receiver = "receiver-1";
    private const string PushMethod = "urn:ietf:rfc:8935";

    private static readonly object PushDelivery = new
    {
        method = PushMethod,
        endpoint_url = "https://receiver.example/events",
    };

    [Fact]
    public async Task EveryRoute_DeclaresExactlyTheStatusesItAnswers()
    {
        var answered = await DriveEveryOutcomeAsync();

        // A route that answered nothing satisfies "declared covers answered" vacuously, so every route in
        // MappedRoutes must have been reached before anything is judged.
        var routes = MappedRoutes();
        var reached = answered.Select(answer => (answer.Method, answer.Pattern)).ToHashSet();
        Assert.True(
            routes.All(reached.Contains),
            "the drive never reached: "
                + string.Join(", ", routes.Where(route => !reached.Contains(route))
                    .Select(route => $"{route.Method} {route.Pattern}")));

        var disagreements = new List<string>();
        foreach (var (method, pattern) in routes)
        {
            var sent = answered
                .Where(answer => answer.Method == method && answer.Pattern == pattern)
                .Select(answer => answer.StatusCode)
                .ToHashSet();

            var declared = DeclaredBy(method, pattern);
            var published = PublishedBy(method, pattern);

            // Attached and published are two facts: the description pipeline can throw a declaration away.
            var swallowed = declared.Except(published).Order().ToList();
            if (swallowed.Count > 0)
            {
                disagreements.Add(
                    $"{method} {pattern} declares {string.Join(", ", swallowed)} and publishes "
                        + $"{string.Join(", ", published.Order())}");
            }

            // The other direction: an operation publishing a status nobody declared, INFERRED by the pipeline
            // when it has thrown the declarations away.
            var invented = published.Except(declared).Order().ToList();
            if (invented.Count > 0)
            {
                disagreements.Add(
                    $"{method} {pattern} publishes {string.Join(", ", invented)} and declares no such thing");
            }

            var undeclared = sent.Except(declared).Order().ToList();
            if (undeclared.Count > 0)
            {
                disagreements.Add(
                    $"{method} {pattern} answers {string.Join(", ", undeclared)} without declaring it");
            }

            var unsent = declared.Except(sent).Order().ToList();
            if (unsent.Count > 0)
            {
                disagreements.Add(
                    $"{method} {pattern} declares {string.Join(", ", unsent)} and this suite never saw it");
            }
        }

        Assert.True(
            disagreements.Count == 0,
            $"routes {routes.Count}, answers driven {answered.Count}, disagreements "
                + $"{disagreements.Count}:{Environment.NewLine}"
                + string.Join(Environment.NewLine, disagreements));
    }

    // Nothing is asserted on the statuses here: they are measured, so a wrong expectation cannot fail.
    private async Task<List<Answer>> DriveEveryOutcomeAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var answers = new List<Answer>();

        await using var host = await StartAsync(_ => Receiver);
        var store = Assert.IsType<RefusingUpdates>(host.Services.GetRequiredService<IStreamStore>());
        var client = host.GetTestClient();

        async Task Record(string method, string pattern, string path, object? body = null)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), path);
            if (body is not null)
            {
                request.Content = JsonContent.Create(body);
            }

            using var response = await client.SendAsync(request, ct);
            answers.Add(new Answer(method, pattern, (int)response.StatusCode));
        }

        // Created, and the identifier (_streamId) every request on the existing stream names.
        using (var created = await client.PostAsJsonAsync(
            StreamRoute, new { delivery = PushDelivery, events_requested = new[] { SomeEvent } }, ct))
        {
            answers.Add(new Answer(HttpMethods.Post, StreamRoute, (int)created.StatusCode));
            var configuration = await created.Content.ReadFromJsonAsync<StreamConfiguration>(ct);
            Assert.NotNull(configuration);
            _streamId = configuration.StreamId;
        }

        // A second stream for a receiver this transmitter allows one stream: 409 by policy.
        await Record(HttpMethods.Post, StreamRoute, StreamRoute,
            new { delivery = PushDelivery, events_requested = new[] { SomeEvent } });

        // A delivery method this transmitter does not serve: refused where the proposal is read.
        await Record(HttpMethods.Post, StreamRoute, StreamRoute,
            new { delivery = new { method = "urn:example:carrier-pigeon" } });

        await Record(HttpMethods.Get, StreamRoute, StreamRoute);
        await Record(HttpMethods.Get, StreamRoute, $"{StreamRoute}?stream_id={MissingStream}");

        await Record(HttpMethods.Patch, StreamRoute, StreamRoute,
            new { stream_id = _streamId, events_requested = new[] { SomeEvent } });
        await Record(HttpMethods.Patch, StreamRoute, StreamRoute, new { stream_id = MissingStream });
        await Record(HttpMethods.Patch, StreamRoute, StreamRoute,
            new { stream_id = _streamId, delivery = new { method = "urn:example:carrier-pigeon" } });

        await Record(HttpMethods.Put, StreamRoute, StreamRoute,
            new { stream_id = _streamId, delivery = PushDelivery, events_requested = new[] { SomeEvent } });
        await Record(HttpMethods.Put, StreamRoute, StreamRoute, new { stream_id = MissingStream, delivery = PushDelivery });

        // Replace with no delivery at all: a replacement states the whole configuration, so an absent
        // member is a request to serve nothing rather than a member left as it was.
        await Record(HttpMethods.Put, StreamRoute, StreamRoute, new { stream_id = _streamId });

        await Record(HttpMethods.Get, StatusRoute, $"{StatusRoute}?stream_id={_streamId}");
        await Record(HttpMethods.Get, StatusRoute, $"{StatusRoute}?stream_id={MissingStream}");
        await Record(HttpMethods.Get, StatusRoute, StatusRoute);

        await Record(HttpMethods.Post, StatusRoute, StatusRoute, new { stream_id = _streamId, status = "paused" });
        await Record(HttpMethods.Post, StatusRoute, StatusRoute, new { stream_id = MissingStream, status = "paused" });
        await Record(HttpMethods.Post, StatusRoute, StatusRoute, new { stream_id = _streamId, status = "asleep" });

        // Back to enabled: verification below dispatches an event, and a paused stream is a different
        // question from the one this row asks.
        await Record(HttpMethods.Post, StatusRoute, StatusRoute, new { stream_id = _streamId, status = "enabled" });

        var subject = new { format = "opaque", id = "subject-1" };
        await Record(HttpMethods.Post, AddSubjectRoute, AddSubjectRoute, new { stream_id = _streamId, subject });
        await Record(HttpMethods.Post, AddSubjectRoute, AddSubjectRoute,
            new { stream_id = MissingStream, subject });

        // A complex subject naming no member agrees with every event, so it is refused where it arrives.
        await Record(HttpMethods.Post, AddSubjectRoute, AddSubjectRoute,
            new { stream_id = _streamId, subject = new { format = "complex" } });

        await Record(HttpMethods.Post, RemoveSubjectRoute, RemoveSubjectRoute, new { stream_id = _streamId, subject });
        await Record(HttpMethods.Post, RemoveSubjectRoute, RemoveSubjectRoute,
            new { stream_id = MissingStream, subject });

        await Record(HttpMethods.Post, VerifyRoute, VerifyRoute, new { stream_id = MissingStream });

        // Verification contention goes FIRST: once the stream has been verified, the throttle refuses every
        // later request before it reaches the write.
        store.Refuse = true;
        await Record(HttpMethods.Post, VerifyRoute, VerifyRoute, new { stream_id = _streamId });
        store.Refuse = false;

        await Record(HttpMethods.Post, VerifyRoute, VerifyRoute, new { stream_id = _streamId });

        // The second request inside the stream's minimum interval is the throttle.
        await Record(HttpMethods.Post, VerifyRoute, VerifyRoute, new { stream_id = _streamId });

        await Record(HttpMethods.Post, PollRoute, $"{PollPathPrefix}/{_streamId}", new { maxEvents = 1, returnImmediately = true });
        await Record(HttpMethods.Post, PollRoute, $"{PollPathPrefix}/{MissingStream}", new { maxEvents = 1, returnImmediately = true });

        // A refused conditional write answers 202 where repeating the call is the way forward, and 409 where
        // the caller is told someone else is changing the stream.
        store.Refuse = true;

        await Record(HttpMethods.Patch, StreamRoute, StreamRoute,
            new { stream_id = _streamId, events_requested = new[] { SomeEvent } });
        await Record(HttpMethods.Put, StreamRoute, StreamRoute,
            new { stream_id = _streamId, delivery = PushDelivery, events_requested = new[] { SomeEvent } });
        await Record(HttpMethods.Post, StatusRoute, StatusRoute, new { stream_id = _streamId, status = "paused" });
        await Record(HttpMethods.Post, AddSubjectRoute, AddSubjectRoute, new { stream_id = _streamId, subject });
        await Record(HttpMethods.Post, RemoveSubjectRoute, RemoveSubjectRoute, new { stream_id = _streamId, subject });

        store.Refuse = false;

        // Without a stream the poll path collapses to /ssf/poll/, whose 404 the route already declares, so
        // its wrong-media-type and malformed-body answers would vanish with the suite still green.
        Assert.NotEmpty(_streamId);

        foreach (var (method, pattern, path) in BodyBoundRoutes())
        {
            using (var wrongType = new HttpRequestMessage(new HttpMethod(method), path)
            {
                Content = new StringContent("{}", Encoding.UTF8, MediaTypeNames.Text.Plain),
            })
            {
                using var refused = await client.SendAsync(wrongType, ct);
                answers.Add(new Answer(method, pattern, (int)refused.StatusCode));
            }

            using (var malformed = new HttpRequestMessage(new HttpMethod(method), path)
            {
                Content = new StringContent("{", Encoding.UTF8, MediaTypeNames.Application.Json),
            })
            {
                using var refused = await client.SendAsync(malformed, ct);
                answers.Add(new Answer(method, pattern, (int)refused.StatusCode));
            }
        }

        // Deletion last: every other request on _streamId needs the stream.
        await Record(HttpMethods.Delete, StreamRoute, $"{StreamRoute}?stream_id={MissingStream}");
        await Record(HttpMethods.Delete, StreamRoute, StreamRoute);
        await Record(HttpMethods.Delete, StreamRoute, $"{StreamRoute}?stream_id={_streamId}");

        await Record(HttpMethods.Get, DocumentRoute, DocumentRoute);

        answers.AddRange(await DriveEveryRouteAsync(receiverId: null));
        answers.AddRange(await DriveEveryRouteAsync(receiverId: _ => Receiver, grantedScopes: _ => []));
        answers.AddRange(await DriveEveryRouteAsync(receiverId: _ => Receiver, identity: new NoTransmitter()));

        return answers;
    }

    // Group-level refusals are driven over every route. The configuration document is mapped outside the
    // group: discovery answers 200 without identity or scope, and 404 where no transmitter serves.
    private async Task<List<Answer>> DriveEveryRouteAsync(
        Func<HttpContext, string?>? receiverId,
        Func<HttpContext, IReadOnlyCollection<string>>? grantedScopes = null,
        ITransmitterIdentity? identity = null)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(receiverId, grantedScopes, identity);
        var client = host.GetTestClient();
        var answers = new List<Answer>();

        foreach (var (method, pattern) in MappedRoutes())
        {
            var path = pattern.Replace("{streamId}", "some-stream", StringComparison.Ordinal);
            using var request = new HttpRequestMessage(new HttpMethod(method), path);

            // A body every bodied route will BIND, since the framework refuses a malformed one before this
            // package runs. Routes that bind no body ignore it.
            request.Content = JsonContent.Create(new
            {
                stream_id = "some-stream",
                status = "enabled",
                subject = new { format = "opaque", id = "subject-1" },
            });

            using var response = await client.SendAsync(request, ct);
            answers.Add(new Answer(method, pattern, (int)response.StatusCode));
        }

        return answers;
    }

    private const string StreamRoute = "/ssf/stream";
    private const string StatusRoute = "/ssf/status";
    private const string AddSubjectRoute = "/ssf/subjects:add";
    private const string RemoveSubjectRoute = "/ssf/subjects:remove";
    private const string VerifyRoute = "/ssf/verify";
    private const string PollRoute = $"{PollPathPrefix}/{{streamId}}";
    private const string DocumentRoute = "/.well-known/ssf-configuration";
    private const string PollPathPrefix = "/ssf/poll";

    // A stream identifier this receiver has none of, so every lookup under it misses.
    private const string MissingStream = "no-such-stream";

    private string _streamId = string.Empty;

    // The routes that bind a body, which is where the framework's own refusals live.
    private List<(string Method, string Pattern, string Path)> BodyBoundRoutes() =>
    [
        (HttpMethods.Post, StreamRoute, StreamRoute),
        (HttpMethods.Patch, StreamRoute, StreamRoute),
        (HttpMethods.Put, StreamRoute, StreamRoute),
        (HttpMethods.Post, StatusRoute, StatusRoute),
        (HttpMethods.Post, AddSubjectRoute, AddSubjectRoute),
        (HttpMethods.Post, RemoveSubjectRoute, RemoveSubjectRoute),
        (HttpMethods.Post, VerifyRoute, VerifyRoute),
        (HttpMethods.Post, PollRoute, $"{PollPathPrefix}/{_streamId}"),
    ];

    // Written out rather than read off the endpoint table: the table is one of the two sides compared.
    private static List<(string Method, string Pattern)> MappedRoutes() =>
    [
        (HttpMethods.Post, StreamRoute),
        (HttpMethods.Get, StreamRoute),
        (HttpMethods.Patch, StreamRoute),
        (HttpMethods.Put, StreamRoute),
        (HttpMethods.Delete, StreamRoute),
        (HttpMethods.Get, StatusRoute),
        (HttpMethods.Post, StatusRoute),
        (HttpMethods.Post, AddSubjectRoute),
        (HttpMethods.Post, RemoveSubjectRoute),
        (HttpMethods.Post, VerifyRoute),
        (HttpMethods.Post, PollRoute),

        // Mapped by the same call but OUTSIDE the group, because discovery must answer before a receiver has
        // credentials. Compared too, or its published statuses go unchecked.
        (HttpMethods.Get, DocumentRoute),
    ];

    // Read from the API description, which OpenAPI documents are generated from, not the endpoint metadata:
    // the pipeline may discard a response type the endpoint still carries.
    private HashSet<int> PublishedBy(string method, string pattern)
    {
        var described = _descriptions
            .SelectMany(group => group.Items)
            .Where(item =>
                string.Equals("/" + item.RelativePath?.Split('?')[0], pattern, StringComparison.Ordinal)
                && string.Equals(item.HttpMethod, method, StringComparison.Ordinal))
            .ToList();

        // Not described is a failure: an empty set would pass the "answers what it declares" half.
        Assert.NotEmpty(described);

        return [.. described.SelectMany(item => item.SupportedResponseTypes)
            .Select(response => response.StatusCode)];
    }

    private HashSet<int> DeclaredBy(string method, string pattern)
    {
        var endpoint = _endpoints.OfType<RouteEndpoint>().FirstOrDefault(candidate =>
            string.Equals(candidate.RoutePattern.RawText, pattern, StringComparison.Ordinal)
            && candidate.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods
                .Contains(method, StringComparer.Ordinal) is true);

        // Not found is a failure rather than an empty answer: an empty set would satisfy the
        // "answers what it declares" half exactly as a correct declaration does.
        Assert.NotNull(endpoint);

        return [.. endpoint.Metadata.OfType<IProducesResponseTypeMetadata>().Select(one => one.StatusCode)];
    }

    private IReadOnlyList<Endpoint> _endpoints = [];

    private IReadOnlyList<ApiDescriptionGroup> _descriptions = [];

    private sealed record Answer(string Method, string Pattern, int StatusCode);

    private async Task<WebApplication> StartAsync(
        Func<HttpContext, string?>? receiverId = null,
        Func<HttpContext, IReadOnlyCollection<string>>? grantedScopes = null,
        ITransmitterIdentity? identity = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddEndpointsApiExplorer();

        builder.Services.AddSecurityEvents(o =>
            o.SigningKeySource = _ => Task.FromResult<JsonWebKey>(
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)));

        builder.Services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = Issuer,
            EventsSupported = [SomeEvent],
            JwksUri = new Uri($"{Issuer}/jwks"),

            // Long enough that the second verification request inside one test run is throttled by
            // the clock rather than by luck.
            MinVerificationInterval = TimeSpan.FromHours(1),
        });

        builder.Services.Replace(ServiceDescriptor.Singleton<IStreamStore>(
            _ => new RefusingUpdates(new InMemoryStreamStore())));

        if (identity is not null)
            builder.Services.Replace(ServiceDescriptor.Singleton(identity));

        builder.Services.AddSingleton(new SharedSignalsEndpointOptions
        {
            ReceiverIdSelector = receiverId ?? (_ => null),
            GrantedScopesSelector = grantedScopes,
        });

        var app = builder.Build();
        app.MapSharedSignalsTransmitterEndpoints();
        await app.StartAsync();

        _endpoints = app.Services.GetRequiredService<EndpointDataSource>().Endpoints;
        _descriptions = app.Services
            .GetRequiredService<IApiDescriptionGroupCollectionProvider>().ApiDescriptionGroups.Items;
        return app;
    }

    // Refuses only the conditional write, so the retry loop ends with nothing written: the one way to reach
    // the contention answers through a real request.
    private sealed class RefusingUpdates(IStreamStore inner) : IStreamStore
    {
        public bool Refuse { get; set; }

        public Task<bool> TryCreateAsync(StreamState stream, CancellationToken cancellationToken = default)
            => inner.TryCreateAsync(stream, cancellationToken);

        public Task<StreamState?> FindAsync(
            string receiverId, string streamId, CancellationToken cancellationToken = default)
            => inner.FindAsync(receiverId, streamId, cancellationToken);

        public Task<IReadOnlyList<StreamState>> ListAsync(
            string receiverId, CancellationToken cancellationToken = default)
            => inner.ListAsync(receiverId, cancellationToken);

        public Task<IReadOnlyList<StreamState>> ListAllAsync(CancellationToken cancellationToken = default)
            => inner.ListAllAsync(cancellationToken);

        public Task<bool> UpdateAsync(StreamState stream, CancellationToken cancellationToken = default)
            => Refuse ? Task.FromResult(false) : inner.UpdateAsync(stream, cancellationToken);

        public Task<bool> DeleteAsync(
            string receiverId, string streamId, CancellationToken cancellationToken = default)
            => inner.DeleteAsync(receiverId, streamId, cancellationToken);
    }
}
