// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Security;
using Abblix.Tests.Shared;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace Abblix.Oidc.Server.Conformance.TestHost;

public static class ConformanceTls
{
    public static void ListenForSuite(this IWebHostBuilder webHost, Uri issuer, Uri mtlsBase)
    {
        // The suite does not check this server's certificate, so a fresh self-signed one for each name will do
        webHost.ConfigureKestrel(kestrel =>
        {
            kestrel.ListenAnyIP(issuer.Port, listen => listen.UseHttps(FapiTls(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = SelfSignedServerCertificate.Create(issuer.Host),
            })));

            // The mutual-TLS endpoint aliases (RFC 8705 section 5) take any client certificate: the server matches it
            // against the client's registered keys, or binds the token to it
            kestrel.ListenAnyIP(mtlsBase.Port, listen => listen.UseHttps(FapiTls(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = SelfSignedServerCertificate.Create(mtlsBase.Host),
                ClientCertificateMode = ClientCertificateMode.RequireCertificate,
                ClientCertificateValidation = (_, _, _) => true,
            })));
        });
    }

    // FAPI 2.0 section 5.2.2 and FAPI 1.0 Part 2 section 8.5 hold TLS 1.2 to the BCP 195 cipher suites, which the
    // plans check. Only Linux takes a cipher suite policy, where the host runs; elsewhere defaults stay.
    private static HttpsConnectionAdapterOptions FapiTls(HttpsConnectionAdapterOptions options)
    {
        if (!OperatingSystem.IsLinux())
            return options;

        var policy = new CipherSuitesPolicy(
        [
            TlsCipherSuite.TLS_AES_128_GCM_SHA256,
            TlsCipherSuite.TLS_AES_256_GCM_SHA384,
            TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
            TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            TlsCipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
            TlsCipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
        ]);
        options.OnAuthenticate = (_, ssl) => ssl.CipherSuitesPolicy = policy;
        return options;
    }
}
