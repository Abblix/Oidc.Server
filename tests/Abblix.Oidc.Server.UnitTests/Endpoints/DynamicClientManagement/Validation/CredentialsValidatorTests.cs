// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class CredentialsValidatorTests
{
    private readonly CredentialsValidator _validator = new();

    private static readonly ClientSecret HashOnly = new() { Sha512Hash = new byte[64] };

    private static readonly ClientSecret ValueAndHash = new() { Value = "secret", Sha512Hash = new byte[64] };

    private static readonly ClientSecret EncryptedAndHash = new() { EncryptedValue = [1, 2, 3], Sha512Hash = new byte[64] };

    public enum StoredSecret
    {
        None,
        HashOnly,
        ValueAndHash,
        EncryptedAndHash,
    }

    private static ClientRegistrationValidationContext UpdateTo(string method, StoredSecret stored)
        => new(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = method,
        })
        {
            Operation = DynamicClientOperation.Update,
            StoredClient = new ClientInfo("client")
            {
                ClientSecrets = stored switch
                {
                    StoredSecret.None => null,
                    StoredSecret.HashOnly => [HashOnly],
                    StoredSecret.ValueAndHash => [ValueAndHash],
                    StoredSecret.EncryptedAndHash => [EncryptedAndHash],
                    _ => throw new System.ArgumentOutOfRangeException(nameof(stored), stored, null),
                },
            },
        };

    // This server issues no secret on an RFC 7592 update, so a method the held secrets cannot serve is invalid:
    // client_secret_jwt signs with the secret's value, client_secret_basic and post compare against a stored hash.
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt, StoredSecret.HashOnly)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt, StoredSecret.None)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, StoredSecret.None)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, StoredSecret.None)]
    public async Task UpdateToAMethodTheStoredSecretsCannotServe_IsRefused(string method, StoredSecret stored)
    {
        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, UpdateTo(method, stored));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // The controls: a method whose secret is held is accepted, and a method reading no secret needs none.
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, StoredSecret.ValueAndHash)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, StoredSecret.ValueAndHash)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt, StoredSecret.ValueAndHash)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt, StoredSecret.EncryptedAndHash)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, StoredSecret.EncryptedAndHash)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, StoredSecret.HashOnly)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, StoredSecret.HashOnly)]
    [InlineData(ClientAuthenticationMethods.None, StoredSecret.HashOnly)]
    [InlineData(ClientAuthenticationMethods.None, StoredSecret.None)]
    public async Task UpdateToAMethodTheStoredSecretsServe_IsAccepted(string method, StoredSecret stored)
    {
        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, UpdateTo(method, stored)));
    }

    // A new registration is issued the secret its method needs, so it is not judged by stored secrets.
    [Fact]
    public async Task RegistrationForASecretMethod_IsAccepted()
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
        });

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }
}
