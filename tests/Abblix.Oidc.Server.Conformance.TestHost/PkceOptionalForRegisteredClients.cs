// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// The Core plans send a plain code request, and registration metadata has no standard member to ask for PKCE,
// so a confidential client that states nothing goes without it.
public sealed class PkceOptionalForRegisteredClients(IClientInfoManager inner) : IClientInfoManager
{
    public Task AddClientAsync(ClientInfo clientInfo)
    {
        clientInfo.PkceRequired ??= false;
        return inner.AddClientAsync(clientInfo);
    }

    public Task UpdateClientAsync(ClientInfo clientInfo)
    {
        clientInfo.PkceRequired ??= false;
        return inner.UpdateClientAsync(clientInfo);
    }

    public Task RemoveClientAsync(string clientId) => inner.RemoveClientAsync(clientId);
}
