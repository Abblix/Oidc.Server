// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Runtime.CompilerServices;
using Abblix.Jwt;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Delivery;
using Abblix.SecurityEvents.Events;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.Validation;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

public class SigningAlgorithmPolicyTests
{
    private const string Issuer = "https://tenant.example.com";
    private const string Audience = "https://receiver.example.com/ssf/events";

    private const string SomeEvent = "https://tenant.example.com/events/something-happened";

    // The smallest payload a SET can carry: RFC 8417 requires the events object to be there.
    private sealed class SomethingHappened : IEventPayload;

    private sealed class FixedKeyResolver(params JsonWebKey[] keys) : IIssuerKeyResolver
    {
        public async IAsyncEnumerable<JsonWebKey> ResolveSigningKeysAsync(
            string issuer,
            string? keyId = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            foreach (var key in keys)
            {
                yield return key;
            }
        }
    }

    // The default is RS256, so a policy silently ignoring the configured set would still pass a round trip on it:
    // the PS256 and ES256 rows are what catch that.
    [Theory]
    [InlineData(SigningAlgorithms.RS256)]
    [InlineData(SigningAlgorithms.PS256)]
    [InlineData(SigningAlgorithms.ES256)]
    public async Task AnAllowedAlgorithm_SignsAndVerifies(string algorithm)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var key = KeyFor(algorithm);
        var pair = BuildPair(key, [algorithm]);

        var compact = await SignAsync(pair, cancellationToken);
        var verified = await pair.GetRequiredService<ISecurityEventTokenVerifier>()
            .VerifyAsync(compact, TokenTypePolicy.CheckedByCaller, cancellationToken: cancellationToken);

        Assert.True(verified.TryGetSuccess(out _), "A token signed with an allowed algorithm did not verify.");
    }

    // A policy and a key that disagree are reported at signing: a receiver could only say the signature is not one
    // it accepts.
    [Fact]
    public async Task AKeyOutsideTheAllowlist_IsRefusedBeforeSigning()
    {
        var pair = BuildPair(KeyFor(SigningAlgorithms.PS256), [SigningAlgorithms.RS256]);

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => SignAsync(pair, TestContext.Current.CancellationToken));

        Assert.Contains(SigningAlgorithms.PS256, refusal.Message, StringComparison.Ordinal);
        Assert.Contains(SigningAlgorithms.RS256, refusal.Message, StringComparison.Ordinal);
    }

    // The core resolves the algorithm as the key's, then the header's, then "none", so a key declaring nothing
    // could yield an unsigned event while a signing key sits right there.
    [Fact]
    public async Task AKeyNamingNoAlgorithm_IsRefused()
    {
        var pair = BuildPair(
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), [SigningAlgorithms.RS256]);

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => SignAsync(pair, TestContext.Current.CancellationToken));

        Assert.Contains("no algorithm", refusal.Message, StringComparison.Ordinal);
    }

    // The transmitter allows what the receiver does not, so the answer turns on the receiver's accepted set alone.
    [Fact]
    public async Task ASignatureOutsideTheReceiversAllowlist_IsRefused()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var key = KeyFor(SigningAlgorithms.PS256);

        var transmitter = BuildPair(key, [SigningAlgorithms.PS256]);
        var compact = await SignAsync(transmitter, cancellationToken);

        var receiver = BuildPair(key, [SigningAlgorithms.RS256]);
        var verified = await receiver.GetRequiredService<ISecurityEventTokenVerifier>()
            .VerifyAsync(compact, TokenTypePolicy.CheckedByCaller, cancellationToken: cancellationToken);

        Assert.False(verified.TryGetSuccess(out _), "A signature outside the accepted set was verified.");
    }

    // An unsigned event is the absence of a signature, not a weaker one, so "none" is refused at the assignment,
    // the only point that can name the line at fault.
    [Theory]
    [InlineData(SigningAlgorithms.None)]
    [InlineData(SigningAlgorithms.RS256, SigningAlgorithms.None)]
    public void AnAllowlistNamingNone_IsRefused(params string[] algorithms)
        => Assert.Throws<ArgumentException>(
            () => new SecurityEventsOptions
            {
                AllowedSigningAlgorithms = algorithms,
            });

    [Fact]
    public void AnEmptyAllowlist_IsRefused()
        => Assert.Throws<ArgumentException>(
            () => new SecurityEventsOptions
            {
                AllowedSigningAlgorithms = [],
            });


    // RS256 is what the CAEP Interoperability Profile requires of security events and what Back-Channel Logout 1.0
    // defaults to. The verifier is shared, so a host whose provider signs otherwise widens the set here.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, true)]
    [InlineData(SigningAlgorithms.PS256, false)]
    [InlineData(SigningAlgorithms.ES256, false)]
    public async Task TheDefaultSet_IsRS256Alone(string algorithm, bool acceptedByDefault)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var key = KeyFor(algorithm);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IIssuerKeyResolver>(new FixedKeyResolver(key));
        services.AddSecurityEvents(options =>
        {
            options.SigningKeySource = _ => Task.FromResult(key);
            options.Events.Register<SomethingHappened>(SomeEvent);
        });

        await using var host = services.BuildServiceProvider();

        // Signed by a transmitter that allows this algorithm, so what the row measures is the RECEIVING
        // half alone: the signer's own policy would otherwise refuse before anything reached a verifier.
        await using var transmitter = BuildPair(key, [algorithm]);
        var compact = await SignAsync(transmitter, cancellationToken);

        var verified = await host.GetRequiredService<ISecurityEventTokenVerifier>()
            .VerifyAsync(compact, TokenTypePolicy.CheckedByCaller, cancellationToken: cancellationToken);

        Assert.Equal(acceptedByDefault, verified.TryGetSuccess(out _));

        await using var widened = BuildPair(key, [algorithm]);
        var accepted = await widened.GetRequiredService<ISecurityEventTokenVerifier>()
            .VerifyAsync(compact, TokenTypePolicy.CheckedByCaller, cancellationToken: cancellationToken);

        Assert.True(accepted.TryGetSuccess(out _), $"{algorithm} was refused after widening.");
    }

    // The core reports a missing "alg", one outside RFC 7518, the allowlist refusal and an unsigned token under one
    // category, and only the allowlist refusal may advise widening the set.
    [Theory]
    [InlineData("""{"alg":"none","typ":"secevent+jwt"}""", "")]
    [InlineData("""{"typ":"secevent+jwt"}""", "AAAA")]
    [InlineData("""{"alg":"RS999","typ":"secevent+jwt"}""", "AAAA")]
    public async Task AnAlgorithmFailureThatIsNotAPolicyRefusal_DoesNotAdviseWidening(
        string header,
        string signature)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var receiver = BuildPair(KeyFor(SigningAlgorithms.RS256), [SigningAlgorithms.RS256]);

        var payload = """{"iss":"https://transmitter.example.com","aud":"https://receiver.example.com"}""";
        var compact = $"{Base64UrlOf(header)}.{Base64UrlOf(payload)}.{signature}";

        var verified = await receiver.GetRequiredService<ISecurityEventTokenVerifier>()
            .VerifyAsync(compact, TokenTypePolicy.CheckedByCaller, cancellationToken: cancellationToken);

        Assert.True(verified.TryGetFailure(out var error));
        Assert.DoesNotContain("allowed signing algorithms", error.Description, StringComparison.Ordinal);
        Assert.DoesNotContain(
            nameof(SecurityEventsOptions.AllowedSigningAlgorithms),
            error.Description,
            StringComparison.Ordinal);
    }

    // SignatureInvalid, invalid_key on the wire, covers a policy refusal as well as a bad signature, since
    // refetching keys heals neither: only the description tells a host which it met.
    [Fact]
    public async Task AnAlgorithmOutsideTheSet_IsRefusedAsAPolicyDecision()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var key = KeyFor(SigningAlgorithms.ES256);

        await using var transmitter = BuildPair(key, [SigningAlgorithms.ES256]);
        var compact = await SignAsync(transmitter, cancellationToken);
        await using var receiver = BuildPair(key, [SigningAlgorithms.RS256]);

        var verified = await receiver.GetRequiredService<ISecurityEventTokenVerifier>()
            .VerifyAsync(compact, TokenTypePolicy.CheckedByCaller, cancellationToken: cancellationToken);

        Assert.True(verified.TryGetFailure(out var error));

        // Named, not "anything but SignatureInvalid": a negative assertion is satisfied by every other
        // member of the enum.
        Assert.Equal(SecurityEventTokenErrorCode.SignatureInvalid, error.Code);
        Assert.Equal(DeliveryErrorCodes.InvalidKey, DeliveryErrorCodes.FromValidationError(error.Code));

        // Both halves of an actionable refusal: what was offered, and what would have been taken.
        Assert.Contains(SigningAlgorithms.ES256, error.Description, StringComparison.Ordinal);
        Assert.Contains(SigningAlgorithms.RS256, error.Description, StringComparison.Ordinal);
    }

    // An invariant a caller can break after assignment is not one, and the refusal in the setter is the only thing
    // keeping an unsigned event out.
    [Fact]
    public void TheAllowlist_IsCopiedFromTheCaller()
    {
        // The assigned array must be the one mutated below, or the test passes with the copy deleted.
        var caller = new[] { SigningAlgorithms.RS256 };
        var options = new SecurityEventsOptions { AllowedSigningAlgorithms = caller };

        caller[0] = SigningAlgorithms.None;

        Assert.DoesNotContain(SigningAlgorithms.None, options.GetEffectiveSigningAlgorithms());

        // The getter hands back a copy too, which the inbound copy alone would not give.
        options.AllowedSigningAlgorithms[0] = SigningAlgorithms.None;

        Assert.DoesNotContain(SigningAlgorithms.None, options.GetEffectiveSigningAlgorithms());
    }

    // The default lives outside the property because the configuration binder reads what is there, adds the
    // configured values and writes the result back, for an array as for a set.
    [Fact]
    public void TheAllowlist_BoundFromConfiguration_ReplacesTheDefault()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AllowedSigningAlgorithms:0"] = SigningAlgorithms.ES256,
            })
            .Build();

        var options = new SecurityEventsOptions();
        configuration.Bind(options);

        Assert.Equal([SigningAlgorithms.ES256], options.AllowedSigningAlgorithms!);
        Assert.Equal([SigningAlgorithms.ES256], options.GetEffectiveSigningAlgorithms());
    }

    // The signer does not write the resolved algorithm into the header: that would make the core's refusal of a
    // header and key mismatch unreachable.
    [Fact]
    public async Task AHeaderAndAKeyNamingDifferentAlgorithms_IsStillRefusedByTheCore()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var key = KeyFor(SigningAlgorithms.RS256);
        var pair = BuildPair(key, [SigningAlgorithms.RS256]);

        var token = new SecurityEventTokenBuilder()
            .WithIssuer(Issuer)
            .WithAudience(Audience)
            .WithJwtId("evt-1")
            .WithIssuedAt(DateTimeOffset.FromUnixTimeSeconds(1754040000))
            .WithEvent(SomeEvent, new SomethingHappened())
            .Build();

        token.Token.Header.Algorithm = SigningAlgorithms.PS256;

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => pair.GetRequiredService<ISecurityEventTokenSigner>().SignAsync(token, cancellationToken));

        Assert.Contains("mismatch", refusal.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static string Base64UrlOf(string json)
        => System.Buffers.Text.Base64Url.EncodeToString(System.Text.Encoding.UTF8.GetBytes(json));

    private static JsonWebKey KeyFor(string algorithm) => algorithm switch
    {
        SigningAlgorithms.ES256 => JsonWebKeyFactory.CreateEllipticCurve(
            EllipticCurveTypes.P256, SigningAlgorithms.ES256),
        _ => JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, algorithm),
    };

    private static ServiceProvider BuildPair(JsonWebKey key, string[] allowed)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IIssuerKeyResolver>(new FixedKeyResolver(key));
        services.AddSecurityEvents(options =>
        {
            options.SigningKeySource = _ => Task.FromResult(key);
            options.AllowedSigningAlgorithms = allowed;
            options.Events.Register<SomethingHappened>(SomeEvent);
        });

        return services.BuildServiceProvider();
    }

    private static Task<string> SignAsync(IServiceProvider transmitter, CancellationToken cancellationToken)
        => new SecurityEventTokenBuilder()
            .WithIssuer(Issuer)
            .WithAudience(Audience)
            .WithJwtId("evt-1")
            .WithIssuedAt(DateTimeOffset.FromUnixTimeSeconds(1754040000))
            .WithEvent(SomeEvent, new SomethingHappened())
            .SignAsync(transmitter.GetRequiredService<ISecurityEventTokenSigner>(), cancellationToken);
}
