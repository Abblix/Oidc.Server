// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Microsoft.Extensions.Options;

namespace Abblix.AuthZen.Client;

/// <summary>Metadata that may be used.</summary>
/// <param name="Metadata">The metadata itself.</param>
/// <param name="ExpiresAt">When the signature over it expires, null when nothing says so.</param>
internal sealed record UsableMetadata(AuthZenMetadata Metadata, DateTimeOffset? ExpiresAt);

internal union MetadataReading(UsableMetadata, AuthZenUndiscovered);

/// <summary>Turns a metadata document into metadata that may be used, or says why it may not.</summary>
internal sealed class MetadataReader(SignedMetadataVerifier verifier, IOptions<AuthZenClientOptions> options)
{
    private const string IdentifierKey = "policy_decision_point";

    public async Task<MetadataReading> ReadAsync(byte[] body)
    {
        try
        {
            return JsonSerializer.Deserialize<JsonObject>(body, AuthZenJson.Options) is { } document
                ? await ReadAsync(document)
                : new AuthZenUndiscovered("The metadata is null.");
        }
        // JsonObject refuses a value of another kind with InvalidOperationException, a repeated name with
        // ArgumentException.
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or ArgumentException)
        {
            return new AuthZenUndiscovered("The metadata cannot be read.", exception);
        }
    }

    private async Task<MetadataReading> ReadAsync(JsonObject document)
    {
        // Section 9.2.3: another decision point's document must not be used, whatever else it says.
        if (!NamesThisDecisionPoint(document))
            return new AuthZenUndiscovered("The metadata names another decision point.");

        if (options.Value.SignedMetadata is { } trust)
        {
            return await verifier.VerifyAsync(document, trust) switch
            {
                AuthZenUndiscovered refused => refused,
                SignedMetadataVerdict.Absent => Bind(document),
                // Also what tells signed metadata from any other token of the same issuer.
                JsonObject claims when !NamesThisDecisionPoint(claims) => new AuthZenUndiscovered(
                    "The signed metadata names another decision point."),
                JsonObject claims => Bind(
                    trust.Required ? claims : Overlaid(document, claims), new JsonWebTokenPayload(claims).ExpiresAt),
            };
        }

        return Bind(document);
    }

    private MetadataReading Bind(JsonObject document, DateTimeOffset? expiresAt = null)
    {
        var metadata = document.Deserialize<AuthZenMetadata>(AuthZenJson.Options);

        return metadata switch
        {
            { AccessEvaluationEndpoint: null } or null => new AuthZenUndiscovered(
                "The metadata lacks access_evaluation_endpoint."),
            _ when !AuthZenEndpoints.TryRead(metadata, options.Value.AllowHttp, out _) => new AuthZenUndiscovered(
                "The metadata names an address that is not an absolute https URL."),
            _ => new UsableMetadata(metadata, expiresAt),
        };
    }

    private bool NamesThisDecisionPoint(JsonObject document)
        => document[IdentifierKey] is JsonValue value
            && value.TryGetValue(out string? identifier)
            && string.Equals(identifier, options.Value.PolicyDecisionPoint, StringComparison.Ordinal);

    // Section 9.1.3: the signed values take precedence over the plain ones.
    private static JsonObject Overlaid(JsonObject document, JsonObject claims)
    {
        var overlaid = document.DeepClone().AsObject();
        foreach (var (name, value) in claims)
            overlaid[name] = value?.DeepClone();

        return overlaid;
    }
}
