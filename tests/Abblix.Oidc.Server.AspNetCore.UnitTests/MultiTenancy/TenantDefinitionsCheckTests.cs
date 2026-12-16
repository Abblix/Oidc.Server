// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;


namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

public class TenantDefinitionsCheckTests
{
    private static string? FailureOf(params TenantDefinition[] tenants) => FailureOf(allowHttp: false, tenants);

    private static string? FailureOf(bool allowHttp, params TenantDefinition[] tenants)
    {
        var result = ValidatorOf(new TenantDefinitionsCheck())
            .Validate(null, new OidcOptions { AllowHttpIssuer = allowHttp, Tenants = [..tenants] });
        return result.Failed ? result.FailureMessage : null;
    }

    private static TenantListValidator ValidatorOf(params ITenantsCheck[] checks) => new(checks);

    private static TenantDefinition Tenant(string id, string issuer)
        => new() { Id = id, Issuer = new Uri(issuer, UriKind.RelativeOrAbsolute) };

    [Fact]
    public void TenantsAtTheirOwnHostsAndUnderPathsOfOneHost_AreAccepted()
        => Assert.Null(FailureOf(
            Tenant("acme", "https://acme.example.com"),
            Tenant("globex", "https://auth.example.com/tenants/globex"),
            Tenant("initech", "https://auth.example.com/tenants/initech")));

    [Fact]
    public void ATenantWithNoId_IsRefused()
        => Assert.Contains("has no id", FailureOf(Tenant(string.Empty, "https://acme.example.com")),
            StringComparison.Ordinal);

    [Theory]
    [InlineData("acme.example.com")]
    [InlineData("/tenants/acme")]
    [InlineData("https://auth.example.com/tenants/acme?x=1")]
    [InlineData("https://auth.example.com/tenants/acme#x")]
    [InlineData("urn:acme")]
    [InlineData("file:///tenants/acme")]
    [InlineData("ftp://auth.example.com/tenants/acme")]
    public void AnIssuerThatIsNotAnHttpAddressWithoutQueryOrFragment_IsRefused(string issuer)
        => Assert.NotNull(FailureOf(allowHttp: true, Tenant("acme", issuer)));

    // A Host header is ASCII, so a host with no IDNA form, here one with a zero-width joiner, is unreachable.
    [Fact]
    public void AnIssuerHostWithNoAsciiForm_IsRefused()
        => Assert.Contains("no ASCII form", FailureOf(Tenant("acme", "https://a\u200Db.example.com/")),
            StringComparison.Ordinal);

    // Plain http is let through only for a server run locally for development.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public void AnHttpIssuer_IsAccepted_OnlyWhenTheDeploymentAllowsIt(bool allowHttp, bool accepted)
        => Assert.Equal(accepted, FailureOf(allowHttp, Tenant("acme", "http://localhost:5000/tenants/acme")) is null);

    [Fact]
    public void ATenantIdDeclaredTwice_IsRefused()
        => Assert.Contains("declared more than once", FailureOf(
            Tenant("acme", "https://acme.example.com"),
            Tenant("acme", "https://auth.example.com/tenants/acme")), StringComparison.Ordinal);

    // Requests resolve by host and path alone, and a relying party comparing loosely would accept either's tokens.
    [Theory]
    [InlineData("https://auth.example.com/tenants/acme", "https://auth.example.com/tenants/acme")]
    [InlineData("https://auth.example.com/tenants/acme", "https://auth.example.com/tenants/acme/")]
    [InlineData("https://auth.example.com/tenants/acme", "https://AUTH.example.com/tenants/acme")]
    [InlineData("https://auth.example.com/tenants/acme", "https://auth.example.com./tenants/acme")]
    [InlineData("https://auth.example.com/tenants/acme", "http://auth.example.com/tenants/acme")]
    [InlineData("https://auth.example.com/tenants/acme", "https://auth.example.com:8443/tenants/acme")]
    [InlineData("https://münchen.example.com", "https://xn--mnchen-3ya.example.com")]
    [InlineData("https://auth.example.com/tenants/a%2fb", "https://auth.example.com/tenants/a%2Fb")]
    public void TwoIssuersAtOneAddress_AreRefused(string first, string second)
        => Assert.Contains("served at the same address",
            FailureOf(allowHttp: true, Tenant("acme", first), Tenant("globex", second)), StringComparison.Ordinal);

    // A browser sends the outer tenant's sign-in cookie to every path below it, signing its user in there.
    [Theory]
    [InlineData("https://auth.example.com", "https://auth.example.com/tenants/acme")]
    [InlineData("https://auth.example.com/tenants/acme", "https://auth.example.com/tenants/acme/eu")]
    [InlineData("https://auth.example.com/tenants/acme/eu", "https://auth.example.com/tenants/acme")]
    [InlineData("https://auth.example.com/tenants/acme", "https://AUTH.example.com/tenants/acme/eu")]
    public void AnIssuerUnderAnothersPath_IsRefused(string first, string second)
        => Assert.Contains("lies under", FailureOf(Tenant("acme", first), Tenant("globex", second)),
            StringComparison.Ordinal);

    // A shared text prefix is not a path prefix, and tenants on other hosts share no cookie.
    [Theory]
    [InlineData("https://auth.example.com/tenants/acme", "https://auth.example.com/tenants/acme2")]
    [InlineData("https://auth.example.com/tenants/acme", "https://other.example.com/tenants/acme/eu")]
    public void IssuersBesideEachOther_AreAccepted(string first, string second)
        => Assert.Null(FailureOf(Tenant("acme", first), Tenant("globex", second)));

    // Both tenants are named, outer first in either order, so a list read from a store leaves both out.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ANestedIssuer_IsRefusedNamingTheOuterTenantAndTheInnerOne(bool innerFirst)
    {
        var outer = Tenant("acme", "https://auth.example.com/tenants/acme");
        var inner = Tenant("globex", "https://auth.example.com/tenants/acme/eu");

        var refusal = Assert.Single(new TenantDefinitionsCheck().Check(innerFirst ? [inner, outer] : [outer, inner], new OidcOptions()));

        Assert.Equal(["acme", "globex"], refusal.TenantIds);
    }

    // The mutual-TLS host takes no end user's sign-in, so paths there do not nest.
    [Fact]
    public void TenantsSharingAMutualTlsHost_AreNotNested()
    {
        var mtls = new Uri("https://mtls.example.com");

        Assert.Null(FailureOf(
            new TenantDefinition { Id = "acme", Issuer = new Uri("https://acme.example.com"), MtlsBaseUri = mtls },
            new TenantDefinition { Id = "globex", Issuer = new Uri("https://globex.example.com/eu"), MtlsBaseUri = mtls }));
    }

    // The store is read again by a timer, so a period it cannot keep is refused at startup.
    [Theory]
    [InlineData(0)]
    // Longer than the timer reading the store accepts
    [InlineData(60)]
    public void ARefreshPeriodTheTimerCannotKeep_IsRefused(int days)
    {
        var result = ValidatorOf()
            .Validate(null, new OidcOptions { RefreshTenantsEvery = TimeSpan.FromDays(days) });

        Assert.Contains(nameof(OidcOptions.RefreshTenantsEvery), result.FailureMessage, StringComparison.Ordinal);
    }

    // Naming exactly the tenants at fault lets a list read from a store leave those out.
    [Fact]
    public void ARefusal_NamesTheTenantsItIsAbout()
    {
        var refusals = new TenantDefinitionsCheck().Check(
        [
            Tenant("acme", "https://auth.example.com/tenants/x"),
            Tenant("globex", "https://auth.example.com/tenants/x"),
            Tenant("initech", "https://init\u200Dech.example.com"),
            Tenant("umbrella", "https://umbrella.example.com"),
        ], new OidcOptions()).ToArray();

        Assert.Contains(refusals, refusal => refusal.TenantIds.SequenceEqual(["acme", "globex"]));
        Assert.Contains(refusals, refusal => refusal.TenantIds.SequenceEqual(["initech"]));
        Assert.DoesNotContain(refusals, refusal => refusal.TenantIds.Contains("umbrella"));
    }

    // Aliases keep the issuer's path, so a mutual-TLS address with a path, query or fragment cannot be honoured.
    [Theory]
    [InlineData("https://mtls.example.com/base")]
    [InlineData("http://mtls.example.com")]
    [InlineData("https://mtls.example.com/?x=1")]
    [InlineData("/mtls")]
    public void AMutualTlsAddressThatIsNotAnHttpsHost_IsRefused(string mtls)
        => Assert.Contains("must be an absolute https URL with no path", FailureOf(new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri("https://auth.example.com/tenants/acme"),
            MtlsBaseUri = new Uri(mtls, UriKind.RelativeOrAbsolute),
        }), StringComparison.Ordinal);

    // The mutual-TLS host under the issuer path is one of the tenant's addresses too.
    [Fact]
    public void AMutualTlsAddressAnotherTenantIsServedAt_IsRefused()
        => Assert.Contains("served at the same address mtls.example.com/tenants/acme", FailureOf(
            new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri("https://auth.example.com/tenants/acme"),
                MtlsBaseUri = new Uri("https://mtls.example.com"),
            },
            new TenantDefinition { Id = "globex", Issuer = new Uri("https://mtls.example.com/tenants/acme") }),
            StringComparison.Ordinal);

    [Fact]
    public void TenantsSharingAMutualTlsHost_UnderPathsOfTheirOwn_AreAccepted()
        => Assert.Null(FailureOf(
            new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri("https://auth.example.com/tenants/acme"),
                MtlsBaseUri = new Uri("https://mtls.example.com"),
            },
            new TenantDefinition
            {
                Id = "globex",
                Issuer = new Uri("https://auth.example.com/tenants/globex"),
                MtlsBaseUri = new Uri("https://mtls.example.com"),
            }));

    // A request's path is compared exactly.
    [Fact]
    public void IssuersDifferingInTheCaseOfTheirPaths_AreTwoAddresses()
        => Assert.Null(FailureOf(
            Tenant("acme", "https://auth.example.com/tenants/acme"),
            Tenant("globex", "https://auth.example.com/Tenants/acme")));

    // Refused at startup as for a configured client, rather than failing every request of that client.
    [Fact]
    public void ATenantClientWithAnUnnamedOfflineAccess_IsRefused_AndTheOthersAreNot()
    {
        var acme = new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri("https://acme.example.com"),
            Clients = [new ClientInfo("mistyped") { OfflineAccess = (OfflineAccess)7 }],
        };
        var globex = new TenantDefinition
        {
            Id = "globex",
            Issuer = new Uri("https://globex.example.com"),
            Clients = [new ClientInfo("named") { OfflineAccess = OfflineAccess.Allowed }],
        };

        var refusals = new ClientOfflineAccessCheck().Check([acme, globex], new OidcOptions()).ToArray();

        Assert.Contains(refusals, refusal => refusal.TenantIds.SequenceEqual(["acme"]));
        Assert.DoesNotContain(refusals, refusal => refusal.TenantIds.Contains("globex"));
    }

    // Id and generation name a tenant's data and keys, so other characters could spell another's; refused even
    // when the host has replaced every check of the tenant list.
    [Theory]
    [InlineData("acme:eu", "")]
    [InlineData("acme~eu", "")]
    [InlineData("acme.eu", "")]
    [InlineData("acme/eu", "")]
    [InlineData("acme eu", "")]
    [InlineData("münchen", "")]
    [InlineData("acme", "g:1")]
    [InlineData("acme", "g~1")]
    public void ATenantThatCannotNameItsData_IsRefused_WithoutAnyCheck(string id, string generation)
    {
        var result = ValidatorOf().Validate(null, new OidcOptions
        {
            Tenants =
            [
                new TenantDefinition { Id = id, Issuer = new Uri("https://auth.example.com"), Generation = generation },
            ],
        });

        Assert.True(result.Failed);
    }

    [Theory]
    [InlineData("acme", "")]
    [InlineData("Acme-EU_2", "")]
    [InlineData("acme", "7f3c-Gen_2")]
    public void ATenantNamedWithLettersDigitsHyphensAndUnderscores_IsAccepted(string id, string generation)
        => Assert.Null(FailureOf(new TenantDefinition
        {
            Id = id,
            Issuer = new Uri("https://auth.example.com"),
            Generation = generation,
        }));
}
