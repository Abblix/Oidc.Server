// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.Tokens.Revocation;

partial class TokenRevoker
{
    // The principal is deliberately absent: it is a subject or a session identifier, and this line is
    // written on every suspension. What an operator needs from it is that a revocation was requested, how
    // far back and for how long - the identity is in whatever asked for the revocation.
    [LoggerMessage(
        EventId = LogEvents.Revocation.TokenRevoker.CutoffRecorded,
        Level = LogLevel.Information,
        Message = "Requested a {Scope} revocation cutoff at {Cutoff}, to be kept until {ExpiresAt}")]
    private partial void LogCutoffRecorded(RevocationScope Scope, DateTimeOffset Cutoff, DateTimeOffset ExpiresAt);
}
