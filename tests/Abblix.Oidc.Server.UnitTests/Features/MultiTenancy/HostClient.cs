// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;

// A namespace of a host's own, outside the server's
namespace HostApplication.Clients;

public sealed record HostClient(string ClientId) : ClientInfo(ClientId)
{
    public string? Department { get; set; }

    public HostClient? ActsFor { get; set; }
}
