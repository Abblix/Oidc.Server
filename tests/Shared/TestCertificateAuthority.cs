// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

// Spelled out rather than left to ImplicitUsings, because this file is compiled into suites that do not enable it.
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Abblix.Tests.Shared;

/// <summary>
/// A certificate authority held in memory: it issues client certificates and is installed in no certificate store.
/// </summary>
public sealed class TestCertificateAuthority : IDisposable
{
    private const string ClientAuthenticationUsage = "1.3.6.1.5.5.7.3.2";
    private const string ServerAuthenticationUsage = "1.3.6.1.5.5.7.3.1";
    private const int KeySize = 2048;
    private const int SerialNumberLength = 16;

    private readonly X509Certificate2 _root;
    private readonly X509Certificate2? _intermediate;

    private TestCertificateAuthority(X509Certificate2 root, X509Certificate2? intermediate)
    {
        _root = root;
        _intermediate = intermediate;
    }

    /// <summary>The self-signed root, base64-encoded DER, as a host lists it.</summary>
    public string RootEncoded => Convert.ToBase64String(_root.RawData);

    /// <summary>The intermediate under the root, base64-encoded DER, as a host lists it.</summary>
    public string IntermediateEncoded
        => Convert.ToBase64String((_intermediate ?? throw new InvalidOperationException("No intermediate")).RawData);

    /// <summary>Creates an authority whose root issues client certificates itself.</summary>
    public static TestCertificateAuthority Create(string name = "CN=Test Root CA")
        => new(CreateRoot(name), intermediate: null);

    /// <summary>Creates an authority whose client certificates are issued by an intermediate under its root.</summary>
    public static TestCertificateAuthority CreateWithIntermediate(string name = "CN=Test Layered Root CA")
    {
        var root = CreateRoot(name);
        using var key = RSA.Create(KeySize);
        var request = AuthorityRequest($"{name} Intermediate", key);

        var now = TimeProvider.System.GetUtcNow();
        using var issued = request.Create(root, now.AddDays(-2), now.AddYears(2), SerialNumber());
        return new TestCertificateAuthority(root, issued.CopyWithPrivateKey(key));
    }

    /// <summary>Issues a client certificate, valid now and naming client authentication unless told otherwise.</summary>
    public X509Certificate2 Issue(
        string subject,
        Action<CertificateRequest>? configure = null,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null,
        bool serverOnly = false)
        => Issue(new X500DistinguishedName(subject), configure, notBefore, notAfter, serverOnly);

    /// <summary>Issues a client certificate to a subject encoded as the caller built it.</summary>
    public X509Certificate2 Issue(
        X500DistinguishedName subject,
        Action<CertificateRequest>? configure = null,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null,
        bool serverOnly = false)
    {
        using var key = RSA.Create(KeySize);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(serverOnly ? ServerAuthenticationUsage : ClientAuthenticationUsage)], false));
        configure?.Invoke(request);

        var now = TimeProvider.System.GetUtcNow();
        using var issued = request.Create(
            _intermediate ?? _root, notBefore ?? now.AddDays(-1), notAfter ?? now.AddYears(1), SerialNumber());
        return issued.CopyWithPrivateKey(key);
    }

    /// <summary>Creates a certificate signed by its own key, issued by no authority.</summary>
    public static X509Certificate2 SelfSigned(string subject, Action<CertificateRequest>? configure = null)
    {
        using var key = RSA.Create(KeySize);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        configure?.Invoke(request);

        var now = TimeProvider.System.GetUtcNow();
        return request.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _root.Dispose();
        _intermediate?.Dispose();
    }

    private static X509Certificate2 CreateRoot(string name)
    {
        using var key = RSA.Create(KeySize);
        var now = TimeProvider.System.GetUtcNow();
        return AuthorityRequest(name, key).CreateSelfSigned(now.AddDays(-3), now.AddYears(3));
    }

    private static CertificateRequest AuthorityRequest(string name, RSA key)
    {
        var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }

    private static byte[] SerialNumber() => RandomNumberGenerator.GetBytes(SerialNumberLength);
}
