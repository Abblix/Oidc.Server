// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Text.Json.Nodes;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;
using Abblix.Jwt;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenDiscoveryTests
{
    private const string Identifier = "https://example.org/pdp";
    private const string Evaluation = "https://api.example.org/check";
    private const string SignedEvaluation = "https://signed.example.org/check";
    private const string Issuer = "https://issuer.example.org";
    private const string Permitted = """{"decision": true}""";

    private static readonly JsonWebKey Trusted = NewKey();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("https://example.org/pdp", "https://example.org/.well-known/authzen-configuration/pdp")]
    [InlineData("https://example.org", "https://example.org/.well-known/authzen-configuration")]
    [InlineData("https://example.org/", "https://example.org/.well-known/authzen-configuration")]
    [InlineData("https://example.org:8443/a/b", "https://example.org:8443/.well-known/authzen-configuration/a/b")]
    public async Task Document_IsReadFromItsWellKnownAddress(string identifier, string address)
    {
        var server = new ScriptedDecisionPoint().Answers(Document(identifier).ToJsonString());

        var outcome = await DiscoverAsync(server, options => options.PolicyDecisionPoint = identifier);

        Assert.IsType<AuthZenMetadata>(outcome.Value);
        Assert.Equal(address, Assert.Single(server.Received).Address?.AbsoluteUri);
    }

    [Fact]
    public async Task Client_CallsTheAddressOfTheDocument_AndReadsTheDocumentOnce()
    {
        var server = new ScriptedDecisionPoint()
            .Answers(Document().ToJsonString()).Answers(Permitted).Answers(Permitted);
        await using var services = server.Services(Configured);
        var client = services.GetRequiredService<IAuthZenClient>();

        Assert.IsType<AuthZenOutcome<AuthZenDecision>.Answered>((await EvaluateAsync(client)).Value);
        Assert.IsType<AuthZenOutcome<AuthZenDecision>.Answered>((await EvaluateAsync(client)).Value);
        Assert.IsType<AuthZenUnsupported>(
            (await client.SearchSubjectsAsync(SampleRequests.Subjects, cancellationToken: Cancellation)).Value);

        Assert.Equal([HttpMethod.Get, HttpMethod.Post, HttpMethod.Post], server.Methods);
        Assert.Equal([Evaluation, Evaluation], server.Received.Skip(1).Select(one => one.Address?.AbsoluteUri));
    }

    [Fact]
    public async Task Document_IsReadAgain_OnceItsLifetimePassed()
    {
        var time = new FakeTimeProvider();
        var server = new ScriptedDecisionPoint()
            .Answers(Document().ToJsonString()).Answers(Document().ToJsonString());
        await using var services = server.Services(Configured, time);
        var discovery = services.GetRequiredService<IAuthZenDiscovery>();

        await discovery.DiscoverAsync(Cancellation);
        time.Advance(TimeSpan.FromMinutes(59));
        await discovery.DiscoverAsync(Cancellation);
        Assert.Single(server.Received);

        time.Advance(TimeSpan.FromMinutes(1));
        await discovery.DiscoverAsync(Cancellation);
        Assert.Equal(2, server.Received.Count);
    }

    [Theory]
    [InlineData("max-age=60", 1)]
    [InlineData("max-age=30", 2)]
    [InlineData("max-age=60, no-cache", 2)]
    [InlineData("no-store", 2)]
    public async Task CacheControl_DecidesHowLongTheDocumentIsUsed(string cacheControl, int fetches)
    {
        var time = new FakeTimeProvider();
        var server = new ScriptedDecisionPoint();
        for (var fetch = 0; fetch < fetches; fetch++)
        {
            server.Does(_ =>
            {
                var response = new HttpResponseMessage { Content = new StringContent(Document().ToJsonString()) };
                response.Headers.TryAddWithoutValidation("Cache-Control", cacheControl);
                return Task.FromResult(response);
            });
        }

        await using var services = server.Services(Configured, time);
        var discovery = services.GetRequiredService<IAuthZenDiscovery>();

        Assert.IsType<AuthZenMetadata>((await discovery.DiscoverAsync(Cancellation)).Value);
        time.Advance(TimeSpan.FromSeconds(45));
        Assert.IsType<AuthZenMetadata>((await discovery.DiscoverAsync(Cancellation)).Value);

        Assert.Equal(fetches, server.Received.Count);
    }

    [Fact]
    public async Task SignedDocument_IsNotUsedPastItsExpiry()
    {
        var time = new FakeTimeProvider();
        var document = await SignedAsync(
            Trusted, Changed("exp", time.GetUtcNow().AddMinutes(5).ToUnixTimeSeconds()));
        var server = new ScriptedDecisionPoint().Answers(document.ToJsonString()).Answers(document.ToJsonString());
        await using var services = server.Services(
            options =>
            {
                Configured(options);
                Trusting(required: true)(options);
            },
            time);
        var discovery = services.GetRequiredService<IAuthZenDiscovery>();

        Assert.IsType<AuthZenMetadata>((await discovery.DiscoverAsync(Cancellation)).Value);
        time.Advance(TimeSpan.FromMinutes(4));
        Assert.IsType<AuthZenMetadata>((await discovery.DiscoverAsync(Cancellation)).Value);
        Assert.Single(server.Received);

        time.Advance(TimeSpan.FromMinutes(20));
        Assert.IsType<AuthZenUndiscovered>((await discovery.DiscoverAsync(Cancellation)).Value);
        Assert.Equal(2, server.Received.Count);
    }

    [Fact]
    public async Task ZeroLifetime_ReadsTheDocumentEveryTime()
    {
        var server = new ScriptedDecisionPoint()
            .Answers(Document().ToJsonString()).Answers(Document().ToJsonString());
        await using var services = server.Services(
            options =>
            {
                Configured(options);
                options.MetadataLifetime = TimeSpan.Zero;
            },
            new FakeTimeProvider());
        var discovery = services.GetRequiredService<IAuthZenDiscovery>();

        Assert.IsType<AuthZenMetadata>((await discovery.DiscoverAsync(Cancellation)).Value);
        Assert.IsType<AuthZenMetadata>((await discovery.DiscoverAsync(Cancellation)).Value);

        Assert.Equal(2, server.Received.Count);
    }

    [Fact]
    public async Task Failure_IsNotKept_AndSendsNoAuthorizationRequest()
    {
        var server = new ScriptedDecisionPoint()
            .Answers("down", HttpStatusCode.ServiceUnavailable)
            .Answers(Document().ToJsonString())
            .Answers(Permitted);
        await using var services = server.Services(Configured);
        var client = services.GetRequiredService<IAuthZenClient>();

        Assert.IsType<AuthZenUndiscovered>((await EvaluateAsync(client)).Value);
        Assert.Single(server.Received);
        Assert.IsType<AuthZenOutcome<AuthZenDecision>.Answered>((await EvaluateAsync(client)).Value);
    }

    [Fact]
    public async Task CallersAtOnce_ShareOneFetch_AndItsFailure()
    {
        var answer = new TaskCompletionSource<HttpResponseMessage>();
        var server = new ScriptedDecisionPoint().Does(_ => answer.Task);
        await using var services = server.Services(Configured);
        var discovery = services.GetRequiredService<IAuthZenDiscovery>();
        using var impatient = new CancellationTokenSource();

        var canceled = discovery.DiscoverAsync(impatient.Token);
        var first = discovery.DiscoverAsync(Cancellation);
        var second = discovery.DiscoverAsync(Cancellation);
        await impatient.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);
        answer.SetResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));

        Assert.IsType<AuthZenUndiscovered>((await first).Value);
        Assert.IsType<AuthZenUndiscovered>((await second).Value);
        Assert.Single(server.Received);
    }

    [Fact]
    public async Task SilentServer_IsUndiscovered()
    {
        var time = new FakeTimeProvider();
        var server = new ScriptedDecisionPoint().Does(async cancellation =>
        {
            time.Advance(TimeSpan.FromSeconds(10));
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellation);
            return new HttpResponseMessage();
        });
        await using var services = server.Services(Configured, time);

        var outcome = await services.GetRequiredService<IAuthZenDiscovery>().DiscoverAsync(Cancellation);

        Assert.IsType<AuthZenUndiscovered>(outcome.Value);
    }

    public static TheoryData<string> Unusable() =>
    [
        "<html>",
        "[]",
        "null",
        "{}",
        Document("https://example.org/other").ToJsonString(),
        Document("https://EXAMPLE.org/pdp").ToJsonString(),
        With("access_evaluation_endpoint", null).ToJsonString(),
        With("access_evaluation_endpoint", "/check").ToJsonString(),
        With("search_action_endpoint", "http://example.org/actions").ToJsonString(),
        With("capabilities", "urn:one").ToJsonString(),
        """{"Policy_decision_point": "https://example.org/pdp", "access_evaluation_endpoint": "https://api.example.org/check"}""",
        """{"policy_decision_point": "https://example.org/other", "policy_decision_point": "https://example.org/pdp", "access_evaluation_endpoint": "https://api.example.org/check"}""",
    ];

    [Theory]
    [MemberData(nameof(Unusable))]
    public async Task UnusableDocument_IsRefused_BeforeAnyAuthorizationRequest(string document)
    {
        var server = new ScriptedDecisionPoint().Answers(document);
        await using var services = server.Services(Configured);

        var outcome = await EvaluateAsync(services.GetRequiredService<IAuthZenClient>());

        Assert.IsType<AuthZenUndiscovered>(outcome.Value);
        Assert.Single(server.Received);
    }

    [Theory]
    [InlineData]
    [InlineData("urn:ietf:params:authzen:capability:one", "urn:example:unknown")]
    public async Task Capabilities_AreRead_AndDecideNoAddress(params string[] capabilities)
    {
        var document = Document();
        document["search_resource_endpoint"] = "https://api.example.org/resources";
        document["unknown"] = new JsonObject { ["any"] = 1 };
        if (capabilities.Length > 0)
            document["capabilities"] = new JsonArray([.. capabilities.Select(one => JsonValue.Create(one))]);

        var outcome = await DiscoverAsync(new ScriptedDecisionPoint().Answers(document.ToJsonString()));

        var metadata = Assert.IsType<AuthZenMetadata>(outcome.Value);
        Assert.Equal(capabilities, metadata.Capabilities ?? []);
        Assert.Equal("https://api.example.org/resources", metadata.SearchResourceEndpoint);
        Assert.Null(metadata.SearchSubjectEndpoint);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SignedValues_TakePrecedence(bool required)
    {
        var document = await SignedAsync(Trusted, Claims());
        document["search_action_endpoint"] = "https://api.example.org/actions";

        var outcome = await DiscoverAsync(new ScriptedDecisionPoint().Answers(document.ToJsonString()), Trusting(required));

        var metadata = Assert.IsType<AuthZenMetadata>(outcome.Value);
        Assert.Equal(SignedEvaluation, metadata.AccessEvaluationEndpoint);
        // Required, the signature must cover every value used, and it does not cover this address.
        Assert.Equal(required ? null : "https://api.example.org/actions", metadata.SearchActionEndpoint);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnsignedDocument_IsRefused_OnlyWhereSignatureIsRequired(bool required)
    {
        var outcome = await DiscoverAsync(
            new ScriptedDecisionPoint().Answers(Document().ToJsonString()), Trusting(required));

        Assert.Equal(required ? typeof(AuthZenUndiscovered) : typeof(AuthZenMetadata), outcome.Value?.GetType());
    }

    // Trust configured with nothing more said: stripping the signature must not get a document through.
    [Fact]
    public async Task UnsignedDocument_IsRefused_WhereTrustSaysNothingAboutIt()
    {
        var outcome = await DiscoverAsync(
            new ScriptedDecisionPoint().Answers(Document().ToJsonString()),
            options => options.SignedMetadata = new SignedMetadataTrust
            {
                Issuer = Identifier,
                Keys = [Trusted.Sanitize(includePrivateKeys: false)],
            });

        Assert.IsType<AuthZenUndiscovered>(outcome.Value);
    }

    [Fact]
    public async Task SignatureNobodyIsTrustedFor_IsIgnored()
    {
        var document = await SignedAsync(NewKey(), Claims());

        var outcome = await DiscoverAsync(new ScriptedDecisionPoint().Answers(document.ToJsonString()));

        Assert.Equal(Evaluation, Assert.IsType<AuthZenMetadata>(outcome.Value).AccessEvaluationEndpoint);
    }

    public static TheoryData<string> Forgeries() => ["key", "payload", "issuer", "identifier", "nested", "expired", "none", "kind"];

    [Theory]
    [MemberData(nameof(Forgeries))]
    public async Task SignatureThatDoesNotHold_IsRefused_ThoughNoneIsRequired(string forgery)
    {
        var document = await ForgedAsync(forgery);

        var outcome = await DiscoverAsync(
            new ScriptedDecisionPoint().Answers(document.ToJsonString()), Trusting(required: false));

        Assert.IsType<AuthZenUndiscovered>(outcome.Value);
    }

    [Theory]
    [InlineData(null, false, false)]
    [InlineData(Identifier, true, false)]
    [InlineData(Identifier, false, true)]
    [InlineData("http://example.org", false, false)]
    [InlineData("https://example.org?org=1", false, false)]
    [InlineData("https://example.org#one", false, false)]
    public void Options_NameTheDecisionPointInOneWay(string? identifier, bool endpoints, bool accepted)
    {
        using var services = new ScriptedDecisionPoint().Services(options =>
        {
            options.PolicyDecisionPoint = identifier;
            options.Endpoints = endpoints ? AuthZenEndpoints.AtDefaultPaths(new Uri(Identifier)) : null;
        });

        var failure = Record.Exception(() => services.GetRequiredService<IOptions<AuthZenClientOptions>>().Value);

        Assert.Equal(accepted ? null : typeof(OptionsValidationException), failure?.GetType());
    }

    private static async Task<JsonObject> ForgedAsync(string forgery)
    {
        switch (forgery)
        {
            case "key":
                return await SignedAsync(NewKey(), Claims());
            case "payload":
                var document = await SignedAsync(Trusted, Claims());
                var parts = document["signed_metadata"]!.GetValue<string>().Split('.');
                var other = (await SignedAsync(Trusted, With("iss", Issuer)))["signed_metadata"]!.GetValue<string>().Split('.');
                document["signed_metadata"] = $"{parts[0]}.{other[1]}.{parts[2]}";
                return document;
            case "issuer":
                return await SignedAsync(Trusted, Changed("iss", "https://stranger.example.org"));
            case "identifier":
                return await SignedAsync(Trusted, Changed("policy_decision_point", "https://example.org/other"));
            case "nested":
                return await SignedAsync(Trusted, Changed("signed_metadata", "one"));
            case "expired":
                return await SignedAsync(Trusted, Changed("exp", 1));
            case "none":
                return await SignedAsync(key: null, Claims());
            case "kind":
                return With("signed_metadata", 1);
            default:
                throw new ArgumentOutOfRangeException(nameof(forgery), forgery, null);
        }
    }

    private static JsonWebKey NewKey() => JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);

    private static JsonObject Document(string identifier = Identifier) => new()
    {
        ["policy_decision_point"] = identifier,
        ["access_evaluation_endpoint"] = Evaluation,
    };

    private static JsonObject With(string name, JsonNode? value)
    {
        var document = Document();
        document[name] = value;
        return document;
    }

    private static JsonObject Claims() => new()
    {
        ["iss"] = Issuer,
        ["policy_decision_point"] = Identifier,
        ["access_evaluation_endpoint"] = SignedEvaluation,
    };

    private static JsonObject Changed(string name, JsonNode? value)
    {
        var claims = Claims();
        claims[name] = value;
        return claims;
    }

    private static async Task<JsonObject> SignedAsync(JsonWebKey? key, JsonObject claims)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);
        services.AddJsonWebTokens();
        await using var provider = services.BuildServiceProvider();

        var token = new JsonWebToken { Payload = new JsonWebTokenPayload(claims) };
        token.Header.Algorithm = key is null ? SigningAlgorithms.None : SigningAlgorithms.RS256;

        return With("signed_metadata", await provider.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key));
    }

    private static void Configured(AuthZenClientOptions options) => options.PolicyDecisionPoint = Identifier;

    private static Action<AuthZenClientOptions> Trusting(bool required) => options => options.SignedMetadata =
        new SignedMetadataTrust
        {
            Issuer = Issuer,
            Keys = [Trusted.Sanitize(includePrivateKeys: false)],
            Required = required,
        };

    private static async Task<AuthZenDiscoveryOutcome> DiscoverAsync(
        ScriptedDecisionPoint server, Action<AuthZenClientOptions>? configure = null)
    {
        await using var services = server.Services(options =>
        {
            Configured(options);
            configure?.Invoke(options);
        });

        return await services.GetRequiredService<IAuthZenDiscovery>().DiscoverAsync(Cancellation);
    }

    private static Task<AuthZenOutcome<AuthZenDecision>> EvaluateAsync(IAuthZenClient client)
        => client.EvaluateAsync(SampleRequests.Evaluation, cancellationToken: Cancellation);
}
