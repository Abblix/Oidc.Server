// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class RedirectUrisCheckTests
{
    private const string ClientId = "script-redirect";

    [Theory]
    [InlineData("javascript:alert(1)", ApplicationTypes.Web, false)]
    [InlineData("data:text/html,callback", ApplicationTypes.Web, false)]
    [InlineData("VBScript:msgbox(1)", ApplicationTypes.Web, false)]
    [InlineData("javascript:alert(1)", ApplicationTypes.Native, false)]
    [InlineData("javascript:alert(1)", ApplicationTypes.Web, true)]
    [InlineData("data:text/html,signed-out", ApplicationTypes.Native, true)]
    public void AClient_RedirectingToAScriptScheme_IsRefused(string uri, string applicationType, bool postLogout)
    {
        var client = new ClientInfo(ClientId) { ApplicationType = applicationType };
        if (postLogout)
            client.PostLogoutRedirectUris = [new Uri(uri)];
        else
            client.RedirectUris = [new Uri(uri)];

        Assert.Contains($"'{ClientId}'", Assert.Single(Check(client)));
    }

    // RFC 9700 section 2.6 bans http redirects "except for native clients that use loopback interface
    // redirection"; a private-use scheme is a native app's (RFC 8252 section 7.1).
    [Theory]
    [InlineData("http://app.example.com/cb")]
    [InlineData("http://127.0.0.1/cb")]
    [InlineData("http://localhost:5000/cb")]
    [InlineData("com.example.app:/cb")]
    public void AWebClient_RedirectingElsewhereThanHttps_IsRefused(string uri)
    {
        var client = Bound(uri, ApplicationTypes.Web, postLogout: false);

        var refusal = Assert.Single(Check(client));
        Assert.Contains($"'{ClientId}'", refusal);
        Assert.Equal(refusal, Assert.Single(AllChecks(client)).Message);
    }

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 2.3 bans authorization response parameters in a
    // redirect URI's query; a post-logout redirect URI carries no such response.
    [Theory]
    [InlineData("https://app.example.com/cb?code=1", ApplicationTypes.Web, "code")]
    [InlineData("https://app.example.com/cb?tenant=a&iss=x", ApplicationTypes.Web, "iss")]
    [InlineData("com.example.app:/cb?state", ApplicationTypes.Native, "state")]
    public void AClient_RedirectingToAUriNamingAResponseParameter_IsRefused(
        string uri, string applicationType, string parameter)
    {
        var refusal = Assert.Single(AllChecks(Bound(uri, applicationType, postLogout: false))).Message;

        Assert.Contains($"'{ClientId}'", refusal);
        Assert.Contains($"'{parameter}'", refusal);
    }

    [Fact]
    public void AClient_SignedOutToAUriNamingAResponseParameter_Starts()
        => Assert.Empty(AllChecks(Bound("https://app.example.com/signed-out?state=1", ApplicationTypes.Web, postLogout: true)));

    [Theory]
    [InlineData("https://app.example.com/cb?code=1", ApplicationTypes.Web)]
    [InlineData("com.example.app:/cb?error=x", ApplicationTypes.Native)]
    public async Task Registration_OfAUriNamingAResponseParameter_IsRefused(string uri, string applicationType)
    {
        var error = await new RedirectUrisValidator().ValidateAsync(
            SingleIssuer.Tenant, RegistrationOf(uri, applicationType, postLogout: false));

        Assert.Equal(ErrorCodes.InvalidRedirectUri, Assert.IsType<OidcError>(error).Error);
    }

    // A web client may redirect to https on a loopback host while developed: registration refuses
    // that, the settings do not.
    [Theory]
    [InlineData("http://127.0.0.1/cb", ApplicationTypes.Native)]
    [InlineData("http://[::1]:8080/cb", ApplicationTypes.Native)]
    [InlineData("com.example.app:/cb", ApplicationTypes.Native)]
    [InlineData("https://localhost:5001/cb", ApplicationTypes.Web)]
    [InlineData("https://app.example.com/cb", ApplicationTypes.Web)]
    public void AClient_RedirectingWhereItsTypeMay_Starts(string uri, string applicationType)
        => Assert.Empty(AllChecks(Bound(uri, applicationType, postLogout: false)));

    // A browser's URL parser drops tabs and newlines anywhere and a leading control character, which
    // turns such values into javascript URIs.
    public static TheoryData<string, string, bool> NotAbsoluteUris()
    {
        var data = new TheoryData<string, string, bool>();
        var rows =
            from uri in (string[])["java\tscript:alert(1)", "java\nscript:alert(1)", "\u0001javascript:alert(1)", "/callback"]
            from applicationType in (string[])[ApplicationTypes.Web, ApplicationTypes.Native]
            from postLogout in (bool[])[false, true]
            select (uri, applicationType, postLogout);

        foreach (var (uri, applicationType, postLogout) in rows)
            data.Add(uri, applicationType, postLogout);

        return data;
    }

    // RFC 6749 section 3.1.2 requires an absolute URI; post-logout ones are held to it, as the user
    // agent is sent to them too. The binder reads each of these values as a relative URI.
    [Theory]
    [MemberData(nameof(NotAbsoluteUris))]
    public void AClient_RedirectingToAUriThatIsNotAbsolute_IsRefusedOnceByThisCheck(
        string uri,
        string applicationType,
        bool postLogout)
    {
        var client = Bound(uri, applicationType, postLogout);

        var bound = Assert.Single(postLogout ? client.PostLogoutRedirectUris : client.RedirectUris);
        Assert.False(bound.IsAbsoluteUri);
        Assert.Contains($"'{ClientId}'", Assert.Single(Check(client)));
        Assert.Empty(NativeCheck(client));
    }

    public static TheoryData<string, string, bool> UrisWithAFragment()
    {
        var data = new TheoryData<string, string, bool>();
        var rows =
            from applicationType in (string[])[ApplicationTypes.Web, ApplicationTypes.Native]
            from postLogout in (bool[])[false, true]
            let uri = applicationType == ApplicationTypes.Web
                ? "https://app.example.com/cb#section"
                : "com.example.app:/cb#section"
            select (uri, applicationType, postLogout);

        foreach (var (uri, applicationType, postLogout) in rows)
            data.Add(uri, applicationType, postLogout);

        return data;
    }

    // RFC 6749 section 3.1.2 forbids a fragment; post-logout redirect URIs are held to it too.
    [Theory]
    [MemberData(nameof(UrisWithAFragment))]
    public void AClient_RedirectingToAUriWithAFragment_IsRefusedOnceByThisCheck(
        string uri,
        string applicationType,
        bool postLogout)
    {
        var client = Bound(uri, applicationType, postLogout);

        Assert.Contains($"'{ClientId}'", Assert.Single(Check(client)));
        Assert.Empty(NativeCheck(client));
    }

    // A tenant read from a store with such a URI is dropped with the refusal logged, so no check may
    // throw on it.
    [Theory]
    [MemberData(nameof(NotAbsoluteUris))]
    [MemberData(nameof(UrisWithAFragment))]
    public void EverySettingsCheck_OnARefusedUri_RefusesOnceWithoutFailing(
        string uri,
        string applicationType,
        bool postLogout)
    {
        Assert.Empty(AllChecks(Bound("https://app.example.com/cb", applicationType, postLogout)));

        var client = Bound(uri, applicationType, postLogout);
        Assert.Equal(Assert.Single(Check(client)), Assert.Single(AllChecks(client)).Message);
    }

    [Theory]
    [MemberData(nameof(NotAbsoluteUris))]
    [MemberData(nameof(UrisWithAFragment))]
    public async Task Registration_OfARefusedUri_IsRefused(
        string uri,
        string applicationType,
        bool postLogout)
    {
        var context = RegistrationOf(uri, applicationType, postLogout);

        var error = postLogout
            ? await new PostLogoutRedirectUrisValidator().ValidateAsync(SingleIssuer.Tenant, context)
            : await new RedirectUrisValidator().ValidateAsync(SingleIssuer.Tenant, context);

        var expected = postLogout ? ErrorCodes.InvalidClientMetadata : ErrorCodes.InvalidRedirectUri;
        Assert.Equal(expected, Assert.IsType<OidcError>(error).Error);
    }

    [Theory]
    [MemberData(nameof(NotAbsoluteUris))]
    public async Task Registration_OfAUriThatIsNotAbsolute_IsRefusedAsAStoredUri(
        string uri,
        string applicationType,
        bool postLogout)
    {
        var context = RegistrationOf(uri, applicationType, postLogout);

        Assert.Equal(ErrorCodes.InvalidClientMetadata,
            Assert.IsType<OidcError>(await new StoredUriValidator().ValidateAsync(SingleIssuer.Tenant, context)).Error);
    }

    // Control, format and whitespace characters but a space are percent-encoded, so a value cannot
    // break or hide inside the logged line.
    [Theory]
    [InlineData("java\tscript:alert(1)", ApplicationTypes.Web)]
    [InlineData("java\nscript:alert(1)", ApplicationTypes.Web)]
    [InlineData("\u0001javascript:alert(1)", ApplicationTypes.Web)]
    [InlineData("javascript:alert(1)\ny", ApplicationTypes.Web)]
    [InlineData("javascript:alert(1)\u200By", ApplicationTypes.Web)]
    [InlineData("https://app.example.com/cb#a\nb", ApplicationTypes.Web)]
    [InlineData("myapp:/cb\ny", ApplicationTypes.Native)]
    [InlineData("myapp:/cb\u200By", ApplicationTypes.Native)]
    [InlineData("javascript:alert(1)\u2028y", ApplicationTypes.Web)]
    [InlineData("javascript:alert(1)\u00A0y", ApplicationTypes.Web)]
    [InlineData("myapp:/cb\u2029y", ApplicationTypes.Native)]
    public void ARefusal_ShowsNoInvisibleCharacter(string uri, string applicationType)
    {
        var client = Bound(uri, applicationType, postLogout: false);

        var refusal = Assert.Single(AllChecks(client)).Message;

        Assert.DoesNotContain(refusal, IsInvisible);
    }

    [Theory]
    [InlineData("/callback")]
    [InlineData("HTTPS://App.Example.com/cb#section")]
    [InlineData("JavaScript:alert(1)")]
    public void ARefusal_ShowsAPlainValueAsWritten(string uri)
        => Assert.Contains($"'{uri}'", Assert.Single(Check(Bound(uri, ApplicationTypes.Web, postLogout: false))));

    // A percent sign is encoded too, so a spelled-out %0A is not shown like an encoded raw newline.
    [Fact]
    public void ARefusal_TellsAnEncodedNewlineFromARawOne()
    {
        var spelled = Assert.Single(Check(Bound("/cb%0Ax", ApplicationTypes.Web, postLogout: false)));
        var raw = Assert.Single(Check(Bound("/cb\nx", ApplicationTypes.Web, postLogout: false)));

        Assert.Contains("'/cb%250Ax'", spelled);
        Assert.Contains("'/cb%0Ax'", raw);
    }

    private static bool IsInvisible(char character)
        => char.IsControl(character)
           || char.GetUnicodeCategory(character) == UnicodeCategory.Format
           || (char.IsWhiteSpace(character) && character != ' ');

    private static ClientRegistrationValidationContext RegistrationOf(string uri, string applicationType, bool postLogout)
    {
        var member = postLogout
            ? ClientRegistrationRequest.Parameters.PostLogoutRedirectUris
            : ClientRegistrationRequest.Parameters.RedirectUris;
        var other = postLogout
            ? ClientRegistrationRequest.Parameters.RedirectUris
            : ClientRegistrationRequest.Parameters.PostLogoutRedirectUris;
        var body = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            [ClientRegistrationRequest.Parameters.ApplicationType] = applicationType,
            [member] = new[] { uri },
            [other] = new[] { applicationType == ApplicationTypes.Web ? "https://app.example.com/cb" : "com.example.app:/cb" },
        });
        var request = JsonSerializer.Deserialize<ClientRegistrationRequest>(body)!;
        return new ClientRegistrationValidationContext(request);
    }

    // A web client's post-logout redirect carries no authorization response, so any scheme that runs
    // no script starts there.
    [Theory]
    [InlineData("https://app.example.com/cb")]
    [InlineData("myapp:/cb")]
    [InlineData("com.example.app:/cb")]
    [InlineData("http://app.example.com/signed-out")]
    public void AWebClient_ReturningAfterLogoutToAnotherScheme_Starts(string uri)
        => Assert.Empty(Check(new ClientInfo(ClientId)
        {
            RedirectUris = [new Uri("https://app.example.com/cb")],
            PostLogoutRedirectUris = [new Uri(uri)],
        }));

    // The native redirect rule leaves script schemes to this check, so they are refused once.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ANativeApp_RedirectingToAScriptScheme_IsRefusedOnceByThisCheck(bool postLogout)
    {
        var client = new ClientInfo(ClientId)
        {
            ApplicationType = ApplicationTypes.Native,
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };
        if (postLogout)
            client.PostLogoutRedirectUris = [new Uri("javascript:alert(1)")];
        else
            client.RedirectUris = [new Uri("javascript:alert(1)")];

        Assert.Contains($"'{ClientId}'", Assert.Single(Check(client)));
        Assert.Empty(NativeCheck(client));
    }

    private static ClientInfo Bound(string uri, string applicationType, bool postLogout)
    {
        var member = postLogout ? nameof(ClientInfo.PostLogoutRedirectUris) : nameof(ClientInfo.RedirectUris);
        var other = postLogout ? nameof(ClientInfo.RedirectUris) : nameof(ClientInfo.PostLogoutRedirectUris);
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [nameof(ClientInfo.ClientId)] = ClientId,
                [nameof(ClientInfo.ApplicationType)] = applicationType,
                [nameof(ClientInfo.TokenEndpointAuthMethod)] = ClientAuthenticationMethods.None,
                [$"{member}:0"] = uri,
                [$"{other}:0"] = "https://app.example.com/other",
            })
            .Build();

        var client = new ClientInfo(ClientId);
        configuration.Bind(client);
        return client;
    }

    private static TenantDefinition Tenant(ClientInfo client)
        => new() { Id = "acme", Issuer = new Uri("https://auth.example.com"), Clients = [client] };

    private static string[] Check(ClientInfo client)
        => new RedirectUrisCheck().Check([Tenant(client)], new OidcOptions())
            .Select(refusal => refusal.Message).ToArray();

    private static TenantRefusal[] NativeCheck(ClientInfo client)
        => new NativeClientsCheck().Check([Tenant(client)], new OidcOptions()).ToArray();

    private static TenantRefusal[] AllChecks(ClientInfo client)
    {
        var services = new ServiceCollection().AddLogging();
        services.AddOidcServices(_ => { });
        using var provider = services.BuildServiceProvider();
        var tenant = new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri("https://auth.example.com"),
            Clients = [client],
            SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)],
        };
        return provider.GetServices<ITenantsCheck>()
            .SelectMany(check => check.Check([tenant], new OidcOptions()))
            .ToArray();
    }
}
