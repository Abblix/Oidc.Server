// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.AuthZen;
using Abblix.AuthZen.Server;
using Abblix.Jwt;
using Abblix.Jwt.Signing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenServerOptionsTests
{
    [Theory]
    [InlineData("http://pdp.example.com")]
    [InlineData("https://pdp.example.com?environment=staging")]
    [InlineData("https://pdp.example.com#top")]
    // Section 9.1.1 allows a trailing slash; the library refuses it, because it appends the default paths as they are.
    [InlineData("https://pdp.example.com/")]
    [InlineData("pdp.example.com")]
    [InlineData("")]
    public void IdentifierThatCannotBePublished_IsRefusedAtStart(string identifier)
    {
        var exception = Assert.Throws<OptionsValidationException>(() => Resolve(identifier, maxEvaluations: 10));

        Assert.Equal(typeof(AuthZenServerOptions), exception.OptionsType);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void CeilingOfNothing_IsRefusedAtStart(int maxEvaluations)
    {
        var exception = Assert.Throws<OptionsValidationException>(
            () => Resolve("https://pdp.example.com", maxEvaluations));

        Assert.Equal(typeof(AuthZenServerOptions), exception.OptionsType);
    }

    [Theory]
    [InlineData("search_subject")]
    [InlineData("https://pdp.example.com/capability")]
    public void CapabilityThatIsNoUrn_IsRefusedAtStart(string capability)
    {
        var exception = Assert.Throws<OptionsValidationException>(
            () => Resolve("https://pdp.example.com", maxEvaluations: 10, capability));

        Assert.Equal(typeof(AuthZenServerOptions), exception.OptionsType);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData(SigningAlgorithms.RS256, true)]
    public void SigningKey_MustNameItsAlgorithm(string? algorithm, bool accepted)
    {
        var services = new ServiceCollection();
        services.AddAuthZen<NobodyDecides>().Configure(options =>
        {
            options.PolicyDecisionPoint = "https://pdp.example.com";
            options.MetadataSigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, algorithm);
        });
        using var provider = services.BuildServiceProvider();

        var failure = Record.Exception(() => provider.GetRequiredService<IOptions<AuthZenServerOptions>>().Value);

        Assert.Equal(accepted ? null : typeof(OptionsValidationException), failure?.GetType());
    }

    [Fact]
    public void KeyOfNoAlgorithm_IsRefusedAtStart()
    {
        var failure = SigningKeyFailure(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.None));

        Assert.IsType<OptionsValidationException>(failure);
    }

    [Fact]
    public void KeyWithoutItsPrivateHalf_IsRefusedAtStart()
    {
        var failure = SigningKeyFailure(PublicHalf());

        Assert.IsType<OptionsValidationException>(failure);
    }

    // A custodian signs with a public key alone, so what decides is whether anything can sign with it.
    [Fact]
    public void KeyWithoutItsPrivateHalf_ThatABackendSigns_IsAccepted()
    {
        var failure = SigningKeyFailure(PublicHalf(), services => services.AddSingleton<IDataSigner, AnyKeySigner>());

        Assert.Null(failure);
    }

    private static JsonWebKey PublicHalf()
        => JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            .Sanitize(includePrivateKeys: false);

    private static Exception? SigningKeyFailure(JsonWebKey key, Action<IServiceCollection>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddAuthZen<NobodyDecides>().Configure(options =>
        {
            options.PolicyDecisionPoint = "https://pdp.example.com";
            options.MetadataSigningKey = key;
        });
        configure?.Invoke(services);
        using var provider = services.BuildServiceProvider();

        return Record.Exception(() => provider.GetRequiredService<IOptions<AuthZenServerOptions>>().Value);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(200)]
    [InlineData(302)]
    [InlineData(399)]
    [InlineData(600)]
    public void RefusalThatIsNoError_IsRefusedWhereItIsMade(int status)
        => Assert.Throws<ArgumentOutOfRangeException>(() => new PdpRefusal(status, "no"));

    [Theory]
    [InlineData(400)]
    [InlineData(403)]
    [InlineData(599)]
    public void RefusalWithAnErrorStatus_IsMade(int status)
        => Assert.Equal(status, new PdpRefusal(status, "no").StatusCode);

    [Fact]
    public void HostsOwnIdentifier_IsAccepted_AndNoKeyIsRequired()
    {
        var options = Resolve("https://pdp.example.com", maxEvaluations: 10);

        Assert.Equal("https://pdp.example.com", options.PolicyDecisionPoint);
        Assert.Null(options.MetadataSigningKey);
    }

    private static AuthZenServerOptions Resolve(string identifier, int maxEvaluations, params string[] capabilities)
    {
        var services = new ServiceCollection();
        services.AddAuthZen<NobodyDecides>().Configure(options =>
        {
            options.PolicyDecisionPoint = identifier;
            options.MaxEvaluations = maxEvaluations;
            foreach (var capability in capabilities)
                options.Capabilities.Add(capability);
        });

        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<AuthZenServerOptions>>().Value;
    }

    private sealed class AnyKeySigner : IDataSigner
    {
        public bool CanSign(JsonWebKey key) => true;

        public Task<byte[]> SignAsync(JsonWebKey key, string algorithm, byte[] data, CancellationToken cancellationToken)
            => Task.FromResult(Array.Empty<byte>());
    }

    private sealed class NobodyDecides : IPolicyDecisionPoint
    {
        public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(NobodyDecides)} is not asked.");

        public Task<AuthZenDecision> EvaluateAsync(AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(NobodyDecides)} is not asked.");

        public Task<ActionSearchAnswer> SearchActionsAsync(AuthZenQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(NobodyDecides)} is not asked.");

        public ValueTask<PdpRefusal?> ScreenResourceSearchAsync(ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(NobodyDecides)} is not asked.");

        public Task<ResourceSearchAnswer> SearchResourcesAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(NobodyDecides)} is not asked.");
    }
}
