// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Utils;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;

partial class AuthenticationCompletionRouter
{
    [LoggerMessage(
        EventId = LogEvents.Device.AuthenticationCompletionRouter.ClientNotFound,
        Level = LogLevel.Error,
        Message = "Client not found for auth_req_id: {AuthReqId}, ClientId: {ClientId}")]
    private partial void LogClientNotFound(Fingerprint AuthReqId, string ClientId);
}
