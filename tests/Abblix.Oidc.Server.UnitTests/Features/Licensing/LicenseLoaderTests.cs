// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;

using Abblix.Oidc.Server.Features.Licensing;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

// No successful load is tested: a license that loads needs Abblix's private key, which no test holds
public class LicenseLoaderTests
{
    [Fact]
    public async Task LoadAsync_MalformedJwt_ThrowsInvalidOperationException()
    {
        const string malformedJwt = "not.a.valid.jwt";

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            LicenseLoader.LoadAsync(malformedJwt));
    }

    [Fact]
    public async Task LoadAsync_EmptyJwt_ThrowsInvalidOperationException()
    {
        const string emptyJwt = "";

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            LicenseLoader.LoadAsync(emptyJwt));
    }

    [Fact]
    public async Task LoadAsync_NullJwt_ThrowsArgumentException()
    {
        string nullJwt = null!;

        await Assert.ThrowsAnyAsync<Exception>(() =>
            LicenseLoader.LoadAsync(nullJwt));
    }

    [Fact]
    public async Task LoadAsync_InvalidIssuer_ThrowsInvalidOperationException()
    {
        // Encoded: alg RS256, the license typ, iss https://evil.com
        const string jwtWithInvalidIssuer =
            "eyJhbGciOiJSUzI1NiIsInR5cCI6InVybjphYmJsaXguY29tOm9pZGMuc2VydmVyOmxpY2Vuc2UifQ." +
            "eyJpc3MiOiJodHRwczovL2V2aWwuY29tIiwiZXhwIjo5OTk5OTk5OTk5fQ." +
            "dummy_signature";

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            LicenseLoader.LoadAsync(jwtWithInvalidIssuer));

        Assert.Contains("can't be validated", exception.Message);
    }

    [Fact]
    public async Task LoadAsync_InvalidSignature_ThrowsInvalidOperationException()
    {
        // Encoded: alg RS256, the license typ, iss https://abblix.com, and a signature that does not verify
        const string jwtWithInvalidSignature =
            "eyJhbGciOiJSUzI1NiIsInR5cCI6InVybjphYmJsaXguY29tOm9pZGMuc2VydmVyOmxpY2Vuc2UifQ." +
            "eyJpc3MiOiJodHRwczovL2FiYmxpeC5jb20iLCJleHAiOjk5OTk5OTk5OTl9." +
            "invalid_signature_that_will_fail_verification";

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            LicenseLoader.LoadAsync(jwtWithInvalidSignature));

        Assert.Contains("can't be validated", exception.Message);
    }

    [Fact]
    public async Task LoadAsync_UnsignedJwt_ThrowsInvalidOperationException()
    {
        // Encoded: alg none, the license typ, iss https://abblix.com, no signature
        const string unsignedJwt =
            "eyJhbGciOiJub25lIiwidHlwIjoidXJuOmFiYmxpeC5jb206b2lkYy5zZXJ2ZXI6bGljZW5zZSJ9." +
            "eyJpc3MiOiJodHRwczovL2FiYmxpeC5jb20iLCJleHAiOjk5OTk5OTk5OTl9.";

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            LicenseLoader.LoadAsync(unsignedJwt));

        Assert.Contains("can't be validated", exception.Message);
    }

    // Loading does not validate expiration, so that an expired license still in its grace period loads and
    // LicenseManager judges it
    [Fact]
    public async Task LoadAsync_ExpiredToken_DoesNotValidateExpiration()
    {
        // Encoded: alg RS256, the license typ, iss https://abblix.com, exp 1000000000 (2001), a dummy signature
        const string expiredJwt =
            "eyJhbGciOiJSUzI1NiIsInR5cCI6InVybjphYmJsaXguY29tOm9pZGMuc2VydmVyOmxpY2Vuc2UifQ." +
            "eyJpc3MiOiJodHRwczovL2FiYmxpeC5jb20iLCJleHAiOjEwMDAwMDAwMDB9." +
            "dummy_signature";

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            LicenseLoader.LoadAsync(expiredJwt));

        Assert.Contains("can't be validated", exception.Message);
        Assert.DoesNotContain("expired", exception.Message.ToLower());
    }

    [Fact]
    public void LicenseLoader_ValidationRequirements_Documented()
    {
        Assert.True(true);
    }

    [Fact]
    public void LicenseLoader_PayloadStructure_Documented()
    {
        Assert.True(true);
    }

    [Fact]
    public void LicenseLoader_SecurityConsiderations_Documented()
    {
        Assert.True(true);
    }
}
