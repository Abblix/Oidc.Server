// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;

namespace Abblix.AuthZen.Client;

/// <summary>Where a decision point serves its APIs; an operation without an address is one it does not serve.</summary>
public sealed record AuthZenEndpoints
{
    /// <summary>The Access Evaluation API, the one every decision point serves.</summary>
    public required Uri Evaluation { get; init; }

    /// <summary>The Access Evaluations API.</summary>
    public Uri? Evaluations { get; init; }

    /// <summary>The Subject Search API.</summary>
    public Uri? SearchSubject { get; init; }

    /// <summary>The Resource Search API.</summary>
    public Uri? SearchResource { get; init; }

    /// <summary>The Action Search API.</summary>
    public Uri? SearchAction { get; init; }

    /// <summary>All five APIs at their default paths under the decision point's base URL (section 10.1, table 1).</summary>
    public static AuthZenEndpoints AtDefaultPaths(Uri baseAddress)
    {
        var root = baseAddress.AbsoluteUri.TrimEnd('/');

        return new AuthZenEndpoints
        {
            Evaluation = new Uri(root + AuthZenPaths.Evaluation),
            Evaluations = new Uri(root + AuthZenPaths.Evaluations),
            SearchSubject = new Uri(root + AuthZenPaths.SearchSubject),
            SearchResource = new Uri(root + AuthZenPaths.SearchResource),
            SearchAction = new Uri(root + AuthZenPaths.SearchAction),
        };
    }

    /// <summary>The addresses the metadata names; false when one of them cannot be called.</summary>
    internal static bool TryRead(AuthZenMetadata metadata, bool allowHttp, [NotNullWhen(true)] out AuthZenEndpoints? endpoints)
    {
        endpoints = null;
        string?[] named =
        [
            metadata.AccessEvaluationEndpoint,
            metadata.AccessEvaluationsEndpoint,
            metadata.SearchSubjectEndpoint,
            metadata.SearchResourceEndpoint,
            metadata.SearchActionEndpoint,
        ];
        if (named.Any(address => address is not null && !IsReachable(address, allowHttp)))
            return false;

        endpoints = new AuthZenEndpoints
        {
            Evaluation = new Uri(metadata.AccessEvaluationEndpoint),
            Evaluations = Parse(metadata.AccessEvaluationsEndpoint),
            SearchSubject = Parse(metadata.SearchSubjectEndpoint),
            SearchResource = Parse(metadata.SearchResourceEndpoint),
            SearchAction = Parse(metadata.SearchActionEndpoint),
        };
        return true;
    }

    internal bool AreReachable(bool allowHttp)
        => new[] { Evaluation, Evaluations, SearchSubject, SearchResource, SearchAction }
            .OfType<Uri>()
            .All(address => IsReachable(address, allowHttp));

    internal static bool IsReachable(Uri address, bool allowHttp)
        => address.IsAbsoluteUri
            && (address.Scheme == Uri.UriSchemeHttps || (allowHttp && address.Scheme == Uri.UriSchemeHttp));

    internal static bool IsReachable(string address, bool allowHttp)
        => Uri.TryCreate(address, UriKind.Absolute, out var parsed) && IsReachable(parsed, allowHttp);

    private static Uri? Parse(string? address) => address is null ? null : new Uri(address);
}
