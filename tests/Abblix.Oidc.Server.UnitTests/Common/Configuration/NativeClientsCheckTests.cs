// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class NativeClientsCheckTests
{
    private const string ClientId = "desktop-app";

    [Fact]
    public void APublicNativeApp_UsingEachRedirectOption_Starts()
        => Assert.Empty(Check(NativeApp()));

    // RFC 8252 section 8.4 has private-use schemes without a period rejected, and section 7.3 has
    // loopback redirects use http. Both rules cover the post-logout URIs too.
    [Theory]
    [InlineData("myapp:/oauth2redirect", false)]
    [InlineData("myapp:/oauth2redirect", true)]
    [InlineData("http://app.example.com/oauth2redirect", false)]
    [InlineData("http://app.example.com/signed-out", true)]
    public void ANativeApp_RedirectingToASchemeWithoutAPeriodOrToRemoteHttp_IsRefused(string uri, bool postLogout)
    {
        var client = NativeApp();
        if (postLogout)
            client.PostLogoutRedirectUris = [new Uri(uri)];
        else
            client.RedirectUris = [.. client.RedirectUris, new Uri(uri)];

        Assert.Contains($"'{ClientId}'", Assert.Single(Check(client)));
    }

    // RFC 8252 section 8.2 and RFC 9700 section 2.1.2: the implicit flow cannot be protected by PKCE,
    // so a native app may be allowed only response types that carry a code and no token.
    [Theory]
    [InlineData(ResponseTypes.Token)]
    [InlineData(ResponseTypes.IdToken)]
    [InlineData(ResponseTypes.IdToken, ResponseTypes.Token)]
    [InlineData(ResponseTypes.Code, ResponseTypes.Token)]
    [InlineData(ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token)]
    public void ANativeApp_AllowedAResponseTypeWithoutACodeOrWithAToken_IsRefused(params string[] responseType)
    {
        var client = NativeApp();
        client.AllowedResponseTypes = [[ResponseTypes.Code], responseType];

        Assert.Contains($"'{ClientId}'", Assert.Single(Check(client)));
    }

    [Fact]
    public void ANativeApp_AllowedAResponseTypeWithACode_Starts()
    {
        var client = NativeApp();
        client.AllowedResponseTypes = [[ResponseTypes.Code], [ResponseTypes.Code, ResponseTypes.IdToken]];

        Assert.Empty(Check(client));
    }

    [Fact]
    public void ANativeApp_AllowedTheResponseTypeNone_Starts()
    {
        var client = NativeApp();
        client.AllowedResponseTypes = [[ResponseTypes.Code], [ResponseTypes.None]];

        Assert.Empty(Check(client));
    }

    // RFC 8252 Appendix A item 4: "Not assume that native app clients can keep a secret"; one
    // declaration serves every installation, so it authenticates with none.
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth)]
    public void ANativeApp_AuthenticatingWithAnyCredential_IsRefused(string method)
    {
        var client = NativeApp();
        client.TokenEndpointAuthMethod = method;

        Assert.Contains($"'{ClientId}'", Assert.Single(Check(client)));
    }

    [Fact]
    public void AConfidentialWebClient_RedirectingToAPrivateUseScheme_Starts()
    {
        var client = NativeApp();
        client.ApplicationType = ApplicationTypes.Web;
        client.TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic;
        client.RedirectUris = [new Uri("myapp:/oauth2redirect")];

        Assert.Empty(Check(client));
    }

    private static ClientInfo NativeApp() => new(ClientId)
    {
        ApplicationType = ApplicationTypes.Native,
        TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        RedirectUris =
        [
            new Uri("com.example.app:/oauth2redirect"),
            new Uri("https://app.example.com/oauth2redirect"),
            new Uri("http://127.0.0.1/oauth2redirect"),
            new Uri("http://[::1]/oauth2redirect"),
        ],
        PostLogoutRedirectUris = [new Uri("com.example.app:/signed-out")],
    };

    private static string[] Check(ClientInfo client)
    {
        var tenant = new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com"), Clients = [client] };
        return new NativeClientsCheck().Check([tenant], new OidcOptions()).Select(refusal => refusal.Message).ToArray();
    }
}
