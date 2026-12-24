// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Endpoints.Token.Validation;

partial class DPoPBindingValidator
{
    [LoggerMessage(
        EventId = LogEvents.DPoP.DPoPTokenEndpointValidator.ProofRequiredButMissing,
        Level = LogLevel.Information,
        Message = "DPoP proof required at token endpoint but missing ({TriggerReason}).")]
    private partial void LogProofRequiredButMissing(string triggerReason);

    [LoggerMessage(
        EventId = LogEvents.DPoP.DPoPTokenEndpointValidator.ProofKeyMismatch,
        Level = LogLevel.Information,
        Message = "DPoP proof key thumbprint {ActualThumbprint} does not match {CommittedThumbprint}, the key the grant is bound to.")]
    private partial void LogProofKeyMismatch(string committedThumbprint, string actualThumbprint);
}
