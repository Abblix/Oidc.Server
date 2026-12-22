// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;
using Abblix.Jwt;

namespace Abblix.AuthZen.Client;

internal union SignedMetadataVerdict(JsonObject, AuthZenUndiscovered, SignedMetadataVerdict.Absent)
{
    /// <summary>The document carries no signed metadata, and the host does not require any.</summary>
    public sealed record Absent;
}

internal sealed class SignedMetadataVerifier(IJsonWebTokenValidator validator)
{
    private const string SignedKey = "signed_metadata";

    /// <summary>Judges the signed metadata of a document against the issuer the host trusts.</summary>
    public async Task<SignedMetadataVerdict> VerifyAsync(JsonObject document, SignedMetadataTrust trust)
    {
        if (document[SignedKey] is not { } signed)
        {
            return trust.Required ? new AuthZenUndiscovered("The metadata is not signed.") : new SignedMetadataVerdict.Absent();
        }

        if (signed is not JsonValue value || !value.TryGetValue(out string? jwt))
            return new AuthZenUndiscovered("The signed metadata is not a string.");

        var result = await validator.ValidateAsync(jwt, new ValidationParameters
        {
            Options = ValidationOptions.RequireValidIssuer
                | ValidationOptions.RequireValidSignedTokens
                | ValidationOptions.ValidateLifetime,
            // The specification gives this token no type.
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateIssuer = issuer => Task.FromResult(string.Equals(issuer, trust.Issuer, StringComparison.Ordinal)),
            ResolveIssuerSigningKeys = _ => trust.Keys.ToAsyncEnumerable(),
        });

        if (result.TryGetFailure(out var error))
            return new AuthZenUndiscovered($"The signed metadata is refused: {error.ErrorDescription}");

        var claims = result.GetSuccess().Payload.Json;

        return claims.ContainsKey(SignedKey)
            ? new AuthZenUndiscovered($"The signed metadata carries a {SignedKey} claim of its own.")
            : claims;
    }
}
