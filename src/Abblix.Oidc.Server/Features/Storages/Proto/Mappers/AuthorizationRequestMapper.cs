// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Globalization;
using System.Text.Json.Nodes;
using Google.Protobuf.WellKnownTypes;

namespace Abblix.Oidc.Server.Features.Storages.Proto.Mappers;

/// <summary>
/// Maps between AuthorizationRequest C# record and protobuf message.
/// </summary>
internal static class AuthorizationRequestMapper
{
    /// <summary>
    /// The longest duration a protobuf message holds.
    /// </summary>
    private static readonly TimeSpan LongestDuration = TimeSpan.FromSeconds(Duration.MaxSeconds);

    /// <summary>
    /// Converts a C# AuthorizationRequest record to a protobuf message.
    /// </summary>
    public static AuthorizationRequest ToProto(this Model.AuthorizationRequest source)
    {
        var proto = new AuthorizationRequest();

        proto.Scope.AddRange(source.Scope);
        proto.ResponseType.AddIfNotNull(source.ResponseType);
        proto.AcrValues.AddIfNotNull(source.AcrValues);

        proto.Claims = source.Claims?.ToProto();

        CopyOptionalScalars(source, proto);

        // A stored duration ends at about 10,000 years, and a max_age beyond that limits no more than one at that end
        if (source.MaxAge is { } maxAge)
            proto.MaxAge = Duration.FromTimeSpan(maxAge < LongestDuration ? maxAge : LongestDuration);

        proto.UiLocales.AddIfNotNull(source.UiLocales, c => c.Name);
        proto.ClaimsLocales.AddIfNotNull(source.ClaimsLocales, c => c.Name);
        proto.Resources.AddIfNotNull(source.Resources, u => u.OriginalString);

        // RFC 9396 authorization_details persisted as the raw JsonArray's JSON string -
        // byte-exact preservation for PAR storage between /par submission and the
        // front-channel /authorize redemption.
        if (source.AuthorizationDetails is { Count: > 0 } authorizationDetails)
            proto.AuthorizationDetailsJson = authorizationDetails.ToJsonString();

        foreach (var (prompt, sentAt) in source.Prompted ?? new Dictionary<string, DateTimeOffset>())
            proto.Prompted.Add(prompt, sentAt.ToTimestamp());

        return proto;
    }

    // Lifted out of ToProto so its cognitive complexity stays in budget - each
    // if-not-null scalar copy adds 1 by Sonar's counting; with fourteen of them
    // in the parent method the rule's threshold tripped (S3776).
    private static void CopyOptionalScalars(Model.AuthorizationRequest source, AuthorizationRequest proto)
    {
        if (source.ClientId != null) proto.ClientId = source.ClientId;
        if (source.RedirectUri != null) proto.RedirectUri = source.RedirectUri.OriginalString;
        if (source.State != null) proto.State = source.State;
        if (source.ResponseMode != null) proto.ResponseMode = source.ResponseMode;
        if (source.Nonce != null) proto.Nonce = source.Nonce;
        if (source.Display != null) proto.Display = source.Display;
        if (source.Prompt != null) proto.Prompt = source.Prompt;
        if (source.IdTokenHint != null) proto.IdTokenHint = source.IdTokenHint;
        if (source.LoginHint != null) proto.LoginHint = source.LoginHint;
        if (source.CodeChallenge != null) proto.CodeChallenge = source.CodeChallenge;
        if (source.CodeChallengeMethod != null) proto.CodeChallengeMethod = source.CodeChallengeMethod;
        if (source.Request != null) proto.Request = source.Request;
        if (source.RequestUri != null) proto.RequestUri = source.RequestUri.OriginalString;
        if (source.ProofKeyThumbprint != null) proto.ProofKeyThumbprint = source.ProofKeyThumbprint;
        if (source.OriginRequestUri != null) proto.OriginRequestUri = source.OriginRequestUri.OriginalString;
    }

    /// <summary>
    /// Converts a protobuf AuthorizationRequest message to a C# record.
    /// </summary>
    public static Model.AuthorizationRequest FromProto(this AuthorizationRequest source)
    {
        return new Model.AuthorizationRequest
        {
            Scope = source.Scope.ToArray(),
            Claims = source.Claims?.FromProto(),
            ResponseType = source.ResponseType.GetArray(),
            ClientId = ProtoMapper.GetString(source.ClientId, source.HasClientId),
            RedirectUri = ProtoMapper.GetUri(source.RedirectUri, source.HasRedirectUri),
            State = ProtoMapper.GetString(source.State, source.HasState),
            ResponseMode = ProtoMapper.GetString(source.ResponseMode, source.HasResponseMode),
            Nonce = ProtoMapper.GetString(source.Nonce, source.HasNonce),
            Display = ProtoMapper.GetString(source.Display, source.HasDisplay),
            Prompt = ProtoMapper.GetString(source.Prompt, source.HasPrompt),
            MaxAge = source.MaxAge?.ToTimeSpan(),
            UiLocales = source.UiLocales.GetArray(name => new CultureInfo(name)),
            ClaimsLocales = source.ClaimsLocales.GetArray(name => new CultureInfo(name)),
            IdTokenHint = ProtoMapper.GetString(source.IdTokenHint, source.HasIdTokenHint),
            LoginHint = ProtoMapper.GetString(source.LoginHint, source.HasLoginHint),
            AcrValues = source.AcrValues.GetArray(),
            CodeChallenge = ProtoMapper.GetString(source.CodeChallenge, source.HasCodeChallenge),
            CodeChallengeMethod = ProtoMapper.GetString(source.CodeChallengeMethod, source.HasCodeChallengeMethod),
            Request = ProtoMapper.GetString(source.Request, source.HasRequest),
            RequestUri = ProtoMapper.GetUri(source.RequestUri, source.HasRequestUri),
            Resources = source.Resources.GetArray(r => new Uri(r, UriKind.RelativeOrAbsolute)),
            ProofKeyThumbprint = ProtoMapper.GetString(source.ProofKeyThumbprint, source.HasProofKeyThumbprint),
            AuthorizationDetails = source.HasAuthorizationDetailsJson
                ? JsonNode.Parse(source.AuthorizationDetailsJson) as JsonArray
                : null,
            Prompted = source.Prompted.Count > 0
                ? source.Prompted.ToDictionary(entry => entry.Key, entry => entry.Value.ToDateTimeOffset())
                : null,
            OriginRequestUri = ProtoMapper.GetUri(source.OriginRequestUri, source.HasOriginRequestUri),
        };
    }
}
