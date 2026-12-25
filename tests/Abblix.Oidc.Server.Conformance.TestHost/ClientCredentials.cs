// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Abblix.Jwt;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// Minted at each host start, so no private key is kept in the repository. One key serves both credentials: a
// self-signed client certificate is matched against the client's registered key set (RFC 8705 section 2.2).
public sealed class ClientCredentials
{
    private ClientCredentials(JsonWebKey privateKey, string certificatePem, string privateKeyPem)
    {
        PrivateKey = privateKey;
        PublicKey = privateKey.Sanitize(includePrivateKeys: false);
        CertificatePem = certificatePem;
        PrivateKeyPem = privateKeyPem;
    }

    public JsonWebKey PrivateKey { get; }

    public JsonWebKey PublicKey { get; }

    public string CertificatePem { get; }

    // PEM-encoded as PKCS#8
    public string PrivateKeyPem { get; }

    // The suite signs with the algorithm a key declares.
    public static ClientCredentials Create(string clientId, string signingAlgorithm)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={clientId}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = TimeProvider.System.GetUtcNow();
        using var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(30));

        var key = certificate.ToJsonWebKey(includePrivateKeys: true);
        key.KeyId = clientId;
        key.Algorithm = signingAlgorithm;
        return new ClientCredentials(key, certificate.ExportCertificatePem(), rsa.ExportPkcs8PrivateKeyPem());
    }
}
