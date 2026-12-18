// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class TlsClientAuthValidatorTests
{
    private readonly TlsClientAuthValidator _validator = new();

    private static ClientRegistrationValidationContext CreateContext(ClientRegistrationRequest request)
        => new(request);

    [Fact]
    public async Task ValidateAsync_WithDifferentAuthMethod_ShouldReturnNull()
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithTlsClientAuthNoMetadata_ShouldReturnError()
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        // Pins the error code, the stable contract, not the description wording
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // RFC 8705 section 2.1.2 requires a tls_client_auth client to register exactly one subject-identifier parameter
    [Fact]
    public async Task ValidateAsync_WithMultipleSubjectIdentifiers_ShouldReturnError()
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSubjectDn = "CN=client.example.com,O=Example Corp,C=US",
            TlsClientAuthSanDns = ["client.example.com"],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // RFC 8705 section 2.1.2 takes the subject DN in its RFC 4514 string representation
    [Fact]
    public async Task ValidateAsync_WithValidSubjectDn_ShouldReturnNull()
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSubjectDn = "CN=client.example.com,O=Example Corp,C=US",
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidSubjectDn_ShouldReturnError()
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSubjectDn = "not a valid DN format!@#",
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("RFC 4514", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("example.com")]
    [InlineData("client.example.com")]
    [InlineData("*.example.com")]
    public async Task ValidateAsync_WithValidDnsName_ShouldReturnNull(string dnsName)
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanDns = [dnsName],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyDnsName_ShouldReturnError()
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanDns = [""],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("must not be empty", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("example .com")]
    [InlineData("example\n.com")]
    [InlineData("example\r.com")]
    public async Task ValidateAsync_WithDnsNameContainingWhitespace_ShouldReturnError(string dnsName)
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanDns = [dnsName],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("Invalid DNS name", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("https://example.com")]
    [InlineData("ldap://ldap.example.com")]
    [InlineData("urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6")]
    public async Task ValidateAsync_WithAbsoluteUri_ShouldReturnNull(string uri)
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanUri = [new Uri(uri)],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Theory]
    [InlineData("192.168.1.1")]
    [InlineData("10.0.0.1")]
    [InlineData("172.16.0.1")]
    public async Task ValidateAsync_WithValidIPv4_ShouldReturnNull(string ip)
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanIp = [ip],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Theory]
    [InlineData("2001:0db8:85a3:0000:0000:8a2e:0370:7334")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("SonarAnalyzer", "S4144",
        Justification = "IPv6 variant of the IPv4 validation test; implementations are structurally identical but cover distinct address families per RFC 8705.")]
    public async Task ValidateAsync_WithValidIPv6_ShouldReturnNull(string ip)
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanIp = [ip],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Theory]
    [InlineData("256.1.1.1")]
    [InlineData("not-an-ip")]
    public async Task ValidateAsync_WithInvalidIp_ShouldReturnError(string ip)
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanIp = [ip],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("Invalid IP address", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("client@example.com")]
    [InlineData("test.user@example.org")]
    [InlineData("user+tag@example.co.uk")]
    public async Task ValidateAsync_WithValidEmail_ShouldReturnNull(string email)
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanEmail = [email],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-email")]
    public async Task ValidateAsync_WithInvalidEmail_ShouldReturnError(string email)
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanEmail = [email],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("Invalid email", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleMetadataTypes_ShouldReturnError()
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSubjectDn = "CN=client.example.com,O=Example Corp",
            TlsClientAuthSanDns = ["client.example.com", "*.example.com"],
            TlsClientAuthSanUri = [new Uri("https://example.com")],
            TlsClientAuthSanIp = ["192.168.1.1"],
            TlsClientAuthSanEmail = ["client@example.com"],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithMixedValidInvalidMetadata_ShouldReturnError()
    {
        var context = CreateContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuthSanDns = ["valid.example.com", "invalid dns name"],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("Invalid DNS name", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }
}
