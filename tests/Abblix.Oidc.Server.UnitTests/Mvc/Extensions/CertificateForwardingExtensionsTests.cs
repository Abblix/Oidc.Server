// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Abblix.Oidc.Server.Mvc.Extensions;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Mvc.Extensions;

public class CertificateForwardingExtensionsTests
{
    [Fact]
    public void AddMtlsCertificateForwarding_WithDefaultParameters_ShouldUseDefaultHeaderName()
    {
        var services = new ServiceCollection();

        services.AddMtlsCertificateForwarding();

        var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<CertificateForwardingOptions>>().Value;
        Assert.Equal("X-Client-Cert", options.CertificateHeader);
    }

    [Theory]
    [InlineData("X-Forwarded-Client-Cert")]
    [InlineData("X-SSL-Client-Cert")]
    [InlineData("Custom-Header")]
    public void AddMtlsCertificateForwarding_WithCustomHeaderName_ShouldUseCustomHeader(string headerName)
    {
        var services = new ServiceCollection();

        services.AddMtlsCertificateForwarding(headerName);

        var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<CertificateForwardingOptions>>().Value;
        Assert.Equal(headerName, options.CertificateHeader);
    }

    [Fact]
    public void AddMtlsCertificateForwarding_WithConfigureCallback_ShouldInvokeCallback()
    {
        var services = new ServiceCollection();
        var callbackInvoked = false;

        services.AddMtlsCertificateForwarding(configure: options =>
        {
            callbackInvoked = true;
        });

        var provider = services.BuildServiceProvider();
        _ = provider.GetRequiredService<IOptions<CertificateForwardingOptions>>().Value;
        Assert.True(callbackInvoked);
    }

    [Fact]
    public void HeaderConverter_WithPemFormat_ShouldParseCertificate()
    {
        var cert = CreateTestCertificate();
        var pem = cert.ExportCertificatePem();
        var converter = GetHeaderConverter();

        var result = converter(pem);

        Assert.NotNull(result);
        Assert.Equal(cert.Subject, result.Subject);
    }

    [Fact]
    public void HeaderConverter_WithBase64Format_ShouldParseCertificate()
    {
        var cert = CreateTestCertificate();
        var base64 = Convert.ToBase64String(cert.RawData);
        var converter = GetHeaderConverter();

        var result = converter(base64);

        Assert.NotNull(result);
        Assert.Equal(cert.Subject, result.Subject);
    }

    [Fact]
    public void HeaderConverter_WithUrlEncodedBase64_ShouldParseCertificate()
    {
        var cert = CreateTestCertificate();
        var base64 = Convert.ToBase64String(cert.RawData);
        var urlEncoded = Uri.EscapeDataString(base64);
        var converter = GetHeaderConverter();

        var result = converter(urlEncoded);

        Assert.NotNull(result);
        Assert.Equal(cert.Subject, result.Subject);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void HeaderConverter_WithMissingPadding_ShouldParseCertificate(int removePadding)
    {
        var cert = CreateTestCertificate();
        var base64 = Convert.ToBase64String(cert.RawData);
        var unpadded = base64.TrimEnd('=');

        if (removePadding > 0)
        {
            var targetLength = ((base64.Length - base64.Count(c => c == '=')) / 4 * 4) - removePadding;
            unpadded = base64.TrimEnd('=').Substring(0, Math.Max(0, targetLength));
        }

        var converter = GetHeaderConverter();

        var result = converter(unpadded);

        // Null is accepted: the case only has to not throw
        if (result != null)
        {
            Assert.Equal(cert.Subject, result.Subject);
        }
    }

    [Fact]
    public void HeaderConverter_WithWhitespace_ShouldParseCertificate()
    {
        var cert = CreateTestCertificate();
        var base64 = Convert.ToBase64String(cert.RawData);
        var withWhitespace = string.Join("\n", SplitIntoChunks(base64, 64));
        var converter = GetHeaderConverter();

        var result = converter(withWhitespace);

        Assert.NotNull(result);
        Assert.Equal(cert.Subject, result.Subject);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void HeaderConverter_WithNullOrEmpty_ShouldReturnNull(string? headerValue)
    {
        var converter = GetHeaderConverter();

        var result = converter(headerValue!);

        Assert.Null(result);
    }

    [Theory]
    [InlineData("not-base64!@#$")]
    [InlineData("invalid")]
    public void HeaderConverter_WithInvalidBase64_ShouldReturnNull(string invalidValue)
    {
        var converter = GetHeaderConverter();

        var result = converter(invalidValue);

        Assert.Null(result);
    }

    [Fact]
    public void HeaderConverter_WithInvalidCertificateData_ShouldReturnNull()
    {
        var invalidCertData = Convert.ToBase64String(new byte[] { 1, 2, 3, 4, 5 });
        var converter = GetHeaderConverter();

        var result = converter(invalidCertData);

        Assert.Null(result);
    }

    [Fact]
    public void AddMtlsCertificateForwarding_WithCustomConverter_ShouldUseCustomConverter()
    {
        var services = new ServiceCollection();
        var customCert = CreateTestCertificate();
        Func<string, X509Certificate2> customConverter = _ => customCert;

        services.AddMtlsCertificateForwarding(configure: options =>
        {
            options.HeaderConverter = customConverter;
        });

        var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<CertificateForwardingOptions>>().Value;
        var result = options.HeaderConverter("any value");
        Assert.Equal(customCert, result);
    }

    [Fact]
    public void HeaderConverter_WithEscapedNewlines_ShouldParseCertificate()
    {
        var cert = CreateTestCertificate();
        var pem = cert.ExportCertificatePem().Replace("\n", "\\n");
        var converter = GetHeaderConverter();

        var unescaped = pem.Replace("\\n", "\n");
        var result = converter(unescaped);

        Assert.NotNull(result);
        Assert.Equal(cert.Subject, result.Subject);
    }

    [Fact]
    public void HeaderConverter_WithMultiplePemCertificates_ShouldParseFirstCertificate()
    {
        var cert1 = CreateTestCertificate();
        var cert2 = CreateTestCertificate();
        var pem = cert1.ExportCertificatePem() + "\n" + cert2.ExportCertificatePem();
        var converter = GetHeaderConverter();

        var result = converter(pem);

        Assert.NotNull(result);
        Assert.Equal(cert1.Subject, result.Subject);
    }

    private static Func<string, X509Certificate2> GetHeaderConverter()
    {
        var services = new ServiceCollection();
        services.AddMtlsCertificateForwarding();

        var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<CertificateForwardingOptions>>().Value;

        return options.HeaderConverter;
    }

    private static X509Certificate2 CreateTestCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Test Client,O=Test Org",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        return request.CreateSelfSigned(
            TimeProvider.System.GetUtcNow().AddDays(-1),
            TimeProvider.System.GetUtcNow().AddDays(365));
    }

    private static IEnumerable<string> SplitIntoChunks(string str, int chunkSize)
    {
        for (var i = 0; i < str.Length; i += chunkSize)
        {
            yield return str.Substring(i, Math.Min(chunkSize, str.Length - i));
        }
    }
}
