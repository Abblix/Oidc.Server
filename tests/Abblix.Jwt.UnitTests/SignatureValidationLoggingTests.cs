// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.Jwt.UnitTests;

/// <summary>
/// The header of a token is its sender's text, and reaches the record of a refused signature on one line.
/// </summary>
public class SignatureValidationLoggingTests
{
    [Theory]
    [InlineData(true, "KeyId")]
    [InlineData(true, "Algorithm")]
    [InlineData(false, "KeyId")]
    [InlineData(false, "Algorithm")]
    public async Task AHeaderNoKeyAnswers_ReachesTheRecordWithoutItsLineBreaks(bool issuerHasAKey, string value)
    {
        var logger = new RecordingLogger<JsonWebTokenSigner>();
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton<ILogger<JsonWebTokenSigner>>(logger);
        var signer = services.BuildServiceProvider().GetRequiredService<IJsonWebTokenSigner>();
        var header = new JsonWebTokenHeader(new JsonObject
        {
            ["alg"] = "sent\r\nsecond line",
            ["kid"] = "sent\r\nsecond line",
        });
        var issuerKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

        var error = await signer.ValidateAsync(
            ["header", "payload", "signature"],
            header,
            issuerHasAKey ? issuerKey.ToAsync() : AsyncEnumerable.Empty<JsonWebKey>(),
            TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(issuerHasAKey ? LogEvents.Jwt.NoMatchingKey : LogEvents.Jwt.NoSigningKeys, entry.EventId);
        var recorded = Assert.IsType<Sanitized>(entry.Value(value)).ToString();
        Assert.DoesNotContain(recorded, char.IsControl);
        Assert.StartsWith("sent", recorded);
    }
}
