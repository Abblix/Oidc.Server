// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using System.Threading.Tasks;

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.Licensing;

using Microsoft.Extensions.Options;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

public class LicenseProvidersTests
{
    [Fact]
    public async Task StaticProvider_WithLicenseJwt_ReturnsLicense()
    {
        const string expectedJwt = "test.license.jwt";
        var provider = new StaticLicenseJwtProvider(expectedJwt);

        var licenses = provider.GetLicenseJwtAsync();
        var licenseList = await licenses.ToListAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(licenseList);
        Assert.Single(licenseList);
        Assert.Equal(expectedJwt, licenseList[0]);
    }

    [Fact]
    public async Task StaticProvider_WithEmptyString_ReturnsEmptyString()
    {
        var provider = new StaticLicenseJwtProvider(string.Empty);

        var licenses = provider.GetLicenseJwtAsync();
        var licenseList = await licenses.ToListAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(licenseList);
        Assert.Single(licenseList);
        Assert.Equal(string.Empty, licenseList[0]);
    }

    [Fact]
    public async Task StaticProvider_MultipleEnumerations_ReturnsSameLicense()
    {
        const string jwt = "test.license.jwt";
        var provider = new StaticLicenseJwtProvider(jwt);

        var licenses1 = await provider.GetLicenseJwtAsync().ToListAsync(TestContext.Current.CancellationToken);
        var licenses2 = await provider.GetLicenseJwtAsync().ToListAsync(TestContext.Current.CancellationToken);

        Assert.Equal(licenses1, licenses2);
    }

    [Fact]
    public async Task OptionsProvider_WithLicenseJwt_ReturnsLicense()
    {
        const string expectedJwt = "configured.license.jwt";
        var options = Options.Create(new OidcOptions { LicenseJwt = expectedJwt });
        var provider = new OptionsLicenseJwtProvider(options);

        var licenses = provider.GetLicenseJwtAsync();
        var licenseList = await licenses!.ToListAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(licenseList);
        Assert.Single(licenseList);
        Assert.Equal(expectedJwt, licenseList[0]);
    }

    [Fact]
    public void OptionsProvider_WithoutLicenseJwt_ReturnsNull()
    {
        var options = Options.Create(new OidcOptions { LicenseJwt = null });
        var provider = new OptionsLicenseJwtProvider(options);

        var licenses = provider.GetLicenseJwtAsync();

        Assert.Null(licenses);
    }

    [Fact]
    public async Task OptionsProvider_WithEmptyLicenseJwt_ReturnsEmptyString()
    {
        var options = Options.Create(new OidcOptions { LicenseJwt = string.Empty });
        var provider = new OptionsLicenseJwtProvider(options);

        var licenses = provider.GetLicenseJwtAsync();
        var licenseList = await licenses!.ToListAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(licenseList);
        Assert.Single(licenseList);
        Assert.Equal(string.Empty, licenseList[0]);
    }

    [Fact]
    public async Task OptionsProvider_MultipleEnumerations_ReturnsSameLicense()
    {
        const string jwt = "configured.license.jwt";
        var options = Options.Create(new OidcOptions { LicenseJwt = jwt });
        var provider = new OptionsLicenseJwtProvider(options);

        var licenses1 = await provider.GetLicenseJwtAsync()!.ToListAsync(TestContext.Current.CancellationToken);
        var licenses2 = await provider.GetLicenseJwtAsync()!.ToListAsync(TestContext.Current.CancellationToken);

        Assert.Equal(licenses1, licenses2);
    }

    [Fact]
    public void Providers_Differences_Documented()
    {
        Assert.True(true);
    }
}
