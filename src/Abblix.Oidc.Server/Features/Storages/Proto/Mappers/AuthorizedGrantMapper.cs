// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Utils;
using Google.Protobuf.WellKnownTypes;

namespace Abblix.Oidc.Server.Features.Storages.Proto.Mappers;

/// <summary>
/// Maps between AuthorizedGrant C# record and protobuf message.
/// </summary>
internal static class AuthorizedGrantMapper
{
    /// <summary>
    /// Converts a C# AuthorizedGrant record to a protobuf message.
    /// </summary>
    public static AuthorizedGrant ToProto(this Endpoints.Token.Interfaces.AuthorizedGrant source)
    {
        var proto = new AuthorizedGrant
        {
            AuthSession = source.AuthSession.ToProto(),
            Context = source.Context.ToProto(),

            // Absent and empty are the same statement here - a grant exercising no family's authority - so the
            // proto3 default stands in for both rather than each needing a case of its own.
            GrantId = source.GrantId ?? string.Empty,
        };

        proto.IssuedTokens.AddIfNotNull(source.IssuedTokens, TokenInfoMapper.ToProto);

        if (source.AuthorizedAt.HasValue)
            proto.AuthorizedAt = source.AuthorizedAt.Value.ToTimestamp();

        return proto;
    }

    /// <summary>
    /// Whether two grants are stored alike: every member the storage keeps holds the same value in both.
    /// </summary>
    public static bool IsStoredAlike(
        this Endpoints.Token.Interfaces.AuthorizedGrant source,
        Endpoints.Token.Interfaces.AuthorizedGrant other)
        => source.ToProto().Equals(other.ToProto());

    /// <summary>
    /// Converts a protobuf AuthorizedGrant message to a C# record.
    /// </summary>
    public static Endpoints.Token.Interfaces.AuthorizedGrant FromProto(this AuthorizedGrant source)
    {
        return new Endpoints.Token.Interfaces.AuthorizedGrant(
            source.AuthSession.FromProto(),
            AuthorizationContextMapper.FromProto(source.Context))
        {
            IssuedTokens = source.IssuedTokens.GetArray(TokenInfoMapper.FromProto),
            GrantId = source.GrantId.HasValue() ? source.GrantId : null,
            AuthorizedAt = source.AuthorizedAt?.ToDateTimeOffset(),
        };
    }
}
