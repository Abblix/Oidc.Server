// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure.Builders;

public class ClientInfoBuilder
{
    private string _clientId = TestConstants.DefaultClientId;
    private string[] _clientSecrets = [TestConstants.DefaultClientSecret];
    private string _authMethod = ClientAuthenticationMethods.ClientSecretPost;
    private string[] _grantTypes = [GrantTypes.AuthorizationCode];
    private Uri[] _redirectUris = [TestConstants.DefaultRedirectUri];
    private TimeSpan _accessTokenExpiresIn = TestConstants.DefaultAccessTokenLifetime;
    private TimeSpan _authorizationCodeExpiresIn = TestConstants.DefaultAuthorizationCodeLifetime;
    private bool? _pkceRequired;
    private string? _clientName;
    private Uri? _clientUri;
    private Uri? _logoUri;
    private string[]? _contacts;
    private Uri[]? _postLogoutRedirectUris;
    private Uri? _jwksUri;
    private string? _backchannelTokenDeliveryMode;
    private Uri? _backchannelClientNotificationEndpoint;
    private string? _backchannelAuthenticationRequestSigningAlg;
    private bool? _backchannelUserCodeParameter;

    public ClientInfoBuilder WithClientId(string clientId)
    {
        _clientId = clientId;
        return this;
    }

    public ClientInfoBuilder WithSecret(string secret)
    {
        _clientSecrets = [secret];
        return this;
    }

    public ClientInfoBuilder WithSecrets(params string[] secrets)
    {
        _clientSecrets = secrets;
        return this;
    }

    public ClientInfoBuilder WithAuthMethod(string method)
    {
        _authMethod = method;
        return this;
    }

    public ClientInfoBuilder WithGrantTypes(params string[] grantTypes)
    {
        _grantTypes = grantTypes;
        return this;
    }

    public ClientInfoBuilder WithRedirectUri(string uri)
    {
        _redirectUris = [new Uri(uri)];
        return this;
    }

    public ClientInfoBuilder WithRedirectUri(Uri uri)
    {
        _redirectUris = [uri];
        return this;
    }

    public ClientInfoBuilder WithRedirectUris(params string[] uris)
    {
        _redirectUris = uris.Select(u => new Uri(u)).ToArray();
        return this;
    }

    public ClientInfoBuilder WithRedirectUris(params Uri[] uris)
    {
        _redirectUris = uris;
        return this;
    }

    public ClientInfoBuilder WithAccessTokenExpiration(TimeSpan expiresIn)
    {
        _accessTokenExpiresIn = expiresIn;
        return this;
    }

    public ClientInfoBuilder WithAuthorizationCodeExpiration(TimeSpan expiresIn)
    {
        _authorizationCodeExpiresIn = expiresIn;
        return this;
    }

    public ClientInfoBuilder WithPkce(bool required = true)
    {
        _pkceRequired = required;
        return this;
    }

    public ClientInfoBuilder WithClientName(string name)
    {
        _clientName = name;
        return this;
    }

    public ClientInfoBuilder WithClientUri(string uri)
    {
        _clientUri = new Uri(uri);
        return this;
    }

    public ClientInfoBuilder WithLogoUri(string uri)
    {
        _logoUri = new Uri(uri);
        return this;
    }

    public ClientInfoBuilder WithContacts(params string[] contacts)
    {
        _contacts = contacts;
        return this;
    }

    public ClientInfoBuilder WithPostLogoutRedirectUris(params string[] uris)
    {
        _postLogoutRedirectUris = uris.Select(u => new Uri(u)).ToArray();
        return this;
    }

    public ClientInfoBuilder WithJwksUri(string uri)
    {
        _jwksUri = new Uri(uri);
        return this;
    }

    public ClientInfoBuilder WithCiba(
        string deliveryMode,
        Uri? notificationEndpoint = null,
        string? signingAlg = null,
        bool? userCodeParameter = null)
    {
        _backchannelTokenDeliveryMode = deliveryMode;
        _backchannelClientNotificationEndpoint = notificationEndpoint;
        _backchannelAuthenticationRequestSigningAlg = signingAlg;
        _backchannelUserCodeParameter = userCodeParameter;
        return this;
    }

    public ClientInfo Build()
    {
        var clientInfo = new ClientInfo(_clientId)
        {
            ClientSecrets = _clientSecrets
                .Select(secret => new ClientSecret
                {
                    Sha512Hash = TestSecretHasher.HashSecret(secret)
                })
                .ToArray(),
            TokenEndpointAuthMethod = _authMethod,
            AllowedGrantTypes = _grantTypes,
            RedirectUris = _redirectUris,
            AccessTokenExpiresIn = _accessTokenExpiresIn,
            AuthorizationCodeExpiresIn = _authorizationCodeExpiresIn,
            ClientName = _clientName,
            ClientUri = _clientUri,
            LogoUri = _logoUri,
            Contacts = _contacts,
            PostLogoutRedirectUris = _postLogoutRedirectUris ?? [],
            JwksUri = _jwksUri,
            BackChannelTokenDeliveryMode = _backchannelTokenDeliveryMode,
            BackChannelClientNotificationEndpoint = _backchannelClientNotificationEndpoint,
            BackChannelAuthenticationRequestSigningAlg = _backchannelAuthenticationRequestSigningAlg,
        };

        if (_pkceRequired.HasValue)
        {
            clientInfo.PkceRequired = _pkceRequired.Value;
        }

        if (_backchannelUserCodeParameter.HasValue)
        {
            clientInfo.BackChannelUserCodeParameter = _backchannelUserCodeParameter.Value;
        }

        return clientInfo;
    }

    public static ClientInfo Default() => new ClientInfoBuilder().Build();

    public static ClientInfo ForAuthorizationCodeFlow() => new ClientInfoBuilder()
        .WithGrantTypes(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken)
        .WithPkce()
        .Build();

    public static ClientInfo ForClientCredentials() => new ClientInfoBuilder()
        .WithGrantTypes(GrantTypes.ClientCredentials)
        .WithAuthMethod(ClientAuthenticationMethods.ClientSecretPost)
        .Build();

    public static ClientInfo ForCibaPushMode(Uri notificationEndpoint) => new ClientInfoBuilder()
        .WithGrantTypes(GrantTypes.Ciba)
        .WithCiba(BackchannelTokenDeliveryModes.Push, notificationEndpoint)
        .Build();

    public static ClientInfo ForCibaPollMode() => new ClientInfoBuilder()
        .WithGrantTypes(GrantTypes.Ciba)
        .WithCiba(BackchannelTokenDeliveryModes.Poll)
        .Build();

    public static ClientInfo ForCibaPingMode(Uri notificationEndpoint) => new ClientInfoBuilder()
        .WithGrantTypes(GrantTypes.Ciba)
        .WithCiba(BackchannelTokenDeliveryModes.Ping, notificationEndpoint)
        .Build();
}
