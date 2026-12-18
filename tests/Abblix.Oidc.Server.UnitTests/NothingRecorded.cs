// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Moq;

namespace Abblix.Oidc.Server.UnitTests;

internal static class NothingRecorded
{
    public const string RegistrationAccessTokenId = "registration-access-token";

    // Refuses no token: every client has a registration managed by the token RegistrationAccessTokenId identifies
    public static TokenStatusCheck StatusCheck
    {
        get
        {
            var registry = new Mock<ITokenRegistry>();
            registry
                .Setup(r => r.GetStatusAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()))
                .ReturnsAsync(JsonWebTokenStatus.Unknown);

            var cutoffs = new Mock<IRevocationCutoffChecker>();
            cutoffs
                .Setup(c => c.CheckAsync(It.IsAny<TenantDefinition>(), It.IsAny<IClientInfoProvider>(), It.IsAny<JsonWebTokenPayload>()))
                .ReturnsAsync((JwtValidationError?)null);

            var registrations = new Mock<IClientInfoManager>();
            registrations
                .Setup(m => m.TryFindRegisteredClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()))
                .ReturnsAsync((TenantDefinition _, string clientId) =>
                    new RegisteredClient(new ClientInfo(clientId), RegistrationAccessTokenId));

            return new TokenStatusCheck(
                registry.Object,
                cutoffs.Object,
                new GrantRevocation(registry.Object),
                new RegistrationAccessTokenBinding(registrations.Object));
        }
    }
}
