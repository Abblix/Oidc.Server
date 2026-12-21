// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Conformance.TestHost;

// The mutual-TLS flags mirror the plan variants client_auth_type=mtls and sender_constrain=mtls, the latter
// set for every FAPI 1.0 and FAPI-CIBA plan.
public sealed record SuitePlan(
    string Alias,
    bool AuthenticatesByMutualTls,
    bool BindsTokensByMutualTls,
    string? CibaDeliveryMode = null);
