// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// Tokens carry a real RSA signature, so no case can be refused for its signature.
public class CriticalHeaderTests
{
    private const string IssuerUri = "https://issuer.example.com";
    private const string TestAudience = "test-audience";
    private const string ExtensionName = "b64";

    private static readonly JsonWebKey SigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    [Fact]
    public async Task TokenWithoutCrit_Validates()
    {
        var sp = CreateServiceProvider();
        var jwt = await IssueTokenWithHeader(sp, criticalNode: null, extensionValue: null);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetSuccess(out _));
    }

    // RFC 7515 section 4.1.11: producers MUST NOT send an empty crit list; recipients may reject it.
    [Fact]
    public async Task TokenWithEmptyCrit_FailsValidation()
    {
        var sp = CreateServiceProvider();
        var jwt = await IssueTokenWithHeader(sp, criticalNode: new JsonArray(), extensionValue: null);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    // RFC 7515 section 4.1.11: crit must not name parameters that RFC 7515 or JWA define.
    [Theory]
    [InlineData(JwtClaimTypes.Algorithm)]
    [InlineData(JwtClaimTypes.KeyId)]
    [InlineData(JwtClaimTypes.Type)]
    [InlineData(JwtClaimTypes.Critical)]
    [InlineData(JwtClaimTypes.X509Sha256Thumbprint)]
    public async Task TokenWithReservedNameInCrit_FailsValidation(string reservedName)
    {
        var sp = CreateServiceProvider();
        var jwt = await IssueTokenWithHeader(
            sp,
            criticalNode: new JsonArray((JsonNode)reservedName),
            extensionValue: null);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    [Fact]
    public async Task TokenWithDuplicateNamesInCrit_FailsValidation()
    {
        var sp = CreateServiceProvider();
        var jwt = await IssueTokenWithHeader(
            sp,
            criticalNode: new JsonArray((JsonNode)ExtensionName, (JsonNode)ExtensionName),
            extensionValue: null);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    // The unknown-extension check would refuse this too, with the same error code.
    [Fact]
    public async Task TokenWithCritNameNotPresentInHeader_FailsValidation()
    {
        var sp = CreateServiceProvider();
        var jwt = await IssueTokenWithHeader(
            sp,
            criticalNode: new JsonArray((JsonNode)ExtensionName),
            extensionValue: null);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    // RFC 7515 section 4.1.11: a JWS naming an extension the recipient does not understand is invalid.
    [Fact]
    public async Task TokenWithUnknownExtensionInCrit_FailsValidation()
    {
        var sp = CreateServiceProvider();
        var jwt = await IssueTokenWithHeader(
            sp,
            criticalNode: new JsonArray((JsonNode)ExtensionName),
            extensionValue: false);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    [Fact]
    public async Task TokenWithCritNotAnArray_FailsValidation()
    {
        var sp = CreateServiceProvider();
        var jwt = await IssueTokenWithHeader(sp, criticalNode: 42, extensionValue: null);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    [Fact]
    public async Task TokenWithCritContainingNonString_FailsValidation()
    {
        var sp = CreateServiceProvider();
        var jwt = await IssueTokenWithHeader(
            sp,
            criticalNode: new JsonArray((JsonNode)ExtensionName, 42),
            extensionValue: null);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    [Fact]
    public async Task TokenWithRegisteredHandlerInCrit_Validates()
    {
        var sp = CreateServiceProvider(services =>
            services.AddCriticalHeaderHandler<NoopB64Handler>(ExtensionName));
        var jwt = await IssueTokenWithHeader(
            sp,
            criticalNode: new JsonArray((JsonNode)ExtensionName),
            extensionValue: false);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task HandlerReturningError_PropagatesAsValidationFailure()
    {
        var sp = CreateServiceProvider(services =>
            services.AddCriticalHeaderHandler<RejectingB64Handler>(ExtensionName));
        var jwt = await IssueTokenWithHeader(
            sp,
            criticalNode: new JsonArray((JsonNode)ExtensionName),
            extensionValue: false);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
        Assert.Equal(RejectingB64Handler.RejectionReason, error.ErrorDescription);
    }

    // Handlers are routed by their DI registration name, not by their type.
    [Fact]
    public async Task HandlerRegisteredUnderDifferentName_DoesNotRouteCritName()
    {
        const string otherName = "ppt";
        var sp = CreateServiceProvider(services =>
            services.AddCriticalHeaderHandler<NoopB64Handler>(otherName));
        var jwt = await IssueTokenWithHeader(
            sp,
            criticalNode: new JsonArray((JsonNode)ExtensionName),
            extensionValue: false);

        var result = await Validate(sp, jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    private static IServiceProvider CreateServiceProvider(Action<IServiceCollection>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        configure?.Invoke(services);
        return services.BuildServiceProvider();
    }

    // Borrows RFC 7797's b64 name without its signature-input change; answers to its DI key.
    private sealed class NoopB64Handler : ICriticalHeaderHandler
    {
        public Task<JwtValidationError?> HandleAsync(CriticalHeaderContext context, CancellationToken cancellationToken)
            => Task.FromResult<JwtValidationError?>(null);
    }

    private sealed class RejectingB64Handler : ICriticalHeaderHandler
    {
        public const string RejectionReason = "test-double handler rejection";

        public Task<JwtValidationError?> HandleAsync(CriticalHeaderContext context, CancellationToken cancellationToken)
            => Task.FromResult<JwtValidationError?>(
                new JwtValidationError(JwtError.InvalidHeader, RejectionReason));
    }

    private static async Task<string> IssueTokenWithHeader(
        IServiceProvider sp,
        JsonNode? criticalNode,
        JsonNode? extensionValue)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                Issuer = IssuerUri,
                Audiences = [TestAudience],
                ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
            },
        };

        if (criticalNode is not null)
            token.Header.Json[JwtClaimTypes.Critical] = criticalNode;
        if (extensionValue is not null)
            token.Header.Json[ExtensionName] = extensionValue;

        var creator = sp.GetRequiredService<IJsonWebTokenCreator>();
        return await creator.IssueAsync(token, SigningKey);
    }

    private static async Task<Result<JsonWebToken, JwtValidationError>> Validate(IServiceProvider sp, string jwt)
    {
        var validator = sp.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveIssuerSigningKeys = _ => SigningKey.ToAsync(),
            Options = ValidationOptions.Default,
        };
        return await validator.ValidateAsync(jwt, parameters);
    }

}
