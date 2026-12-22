// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using Abblix.Jwt;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Abblix.AuthZen.Server;

/// <summary>The metadata this decision point publishes (section 9.1), signed where the host gave a key.</summary>
internal sealed class MetadataDocument(
    IOptions<AuthZenServerOptions> options,
    IServiceProviderIsService registered,
    IJsonWebTokenCreator tokens)
{
    private AuthZenMetadata? _signed;

    public async Task<AuthZenMetadata> ReadAsync()
    {
        if (options.Value.MetadataSigningKey is not { } key)
            return Describe();

        // The document is the same for every caller, so one signature serves them all.
        return _signed ??= await SignAsync(Describe(), key);
    }

    /// <summary>The plain metadata: the identifier and the addresses under it.</summary>
    /// <remarks>
    /// The identifier is published VERBATIM: section 9.2.3 has the caller compare it with the value it
    /// inserted the well-known path into and discard the document on any difference, so a value
    /// normalised here - a trailing slash trimmed, say - would be a document nobody may use, refused
    /// at the caller where nobody here sees it. The start-up validation is what keeps the value one
    /// that can be appended to. The endpoints are the identifier with the default PATHS appended, the
    /// same paths a caller forms on its own when it skips this document (section 10.1) - on its own
    /// base address, which need not be this identifier.
    /// </remarks>
    private AuthZenMetadata Describe()
    {
        var identifier = options.Value.PolicyDecisionPoint;

        return new AuthZenMetadata(
            identifier,
            identifier + AuthZenPaths.Evaluation,
            identifier + AuthZenPaths.Evaluations,
            registered.IsService(typeof(ISubjectSearch)) ? identifier + AuthZenPaths.SearchSubject : null,
            identifier + AuthZenPaths.SearchResource,
            identifier + AuthZenPaths.SearchAction,
            options.Value.Capabilities is { Count: > 0 } capabilities ? [.. capabilities] : null);
    }

    private async Task<AuthZenMetadata> SignAsync(AuthZenMetadata metadata, JsonWebKey key)
    {
        var claims = JsonSerializer.SerializeToNode(metadata, JsonSerializerOptions.Web)!.AsObject();

        var token = new JsonWebToken { Payload = new JsonWebTokenPayload(claims) { Issuer = metadata.PolicyDecisionPoint } };
        token.Header.Algorithm = key.Algorithm;

        return metadata with { SignedMetadata = await tokens.IssueAsync(token, key) };
    }
}
