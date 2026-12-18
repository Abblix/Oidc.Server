// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

// The keys are a wire format: changing one orphans stored records, and an orphaned revocation cutoff
// silently un-revokes on deploy.
public class EntityStorageKeyFactoryTests
{
    private static readonly IEntityStorageKeyFactory Factory = new EntityStorageKeyFactory();

    [Fact]
    public void EveryKey_IsInTheSpaceOfTheTenantItIsBuiltFor()
    {
        var acme = new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com/acme") };
        var globex = new TenantDefinition { Id = "globex", Issuer = new Uri("https://auth.example.com/globex") };
        var methods = typeof(IEntityStorageKeyFactory).GetMethods();
        Assert.NotEmpty(methods);

        foreach (var method in methods)
        {
            var arguments = method.GetParameters().Skip(1).Select(parameter => SampleOf(parameter.ParameterType)).ToArray();
            var atAcme = (string)method.Invoke(Factory, [acme, .. arguments])!;
            var atGlobex = (string)method.Invoke(Factory, [globex, .. arguments])!;

            Assert.StartsWith(TenantKey.Of(acme, string.Empty), atAcme, StringComparison.Ordinal);
            Assert.StartsWith(TenantKey.Of(globex, string.Empty), atGlobex, StringComparison.Ordinal);
            Assert.Equal(
                atAcme[TenantKey.Of(acme, string.Empty).Length..],
                atGlobex[TenantKey.Of(globex, string.Empty).Length..]);
        }
    }

    private static object SampleOf(Type type)
    {
        if (type == typeof(string))
            return "x";
        if (type == typeof(int))
            return 1;
        if (type == typeof(long))
            return 1L;
        if (type == typeof(Uri))
            return new Uri("https://client.example.com/request");
        if (type == typeof(RevocationScope))
            return RevocationScope.Subject;

        throw new ArgumentOutOfRangeException(nameof(type), type, "No sample value for this parameter type in this test.");
    }

    [Theory]
    [InlineData(RevocationScope.Subject, "Abblix.Oidc.Server:Revoked:subject:user_42")]
    [InlineData(RevocationScope.Session, "Abblix.Oidc.Server:Revoked:session:user_42")]
    [InlineData(RevocationScope.ClientSubject, "Abblix.Oidc.Server:Revoked:client-subject:user_42")]
    public void RevocationCutoffKey_HasTheNameLiveRecordsAreHeldUnder(RevocationScope scope, string expected)
    {
        Assert.Equal(TenantKey.Of(SingleIssuer.Tenant, expected), Factory.RevocationCutoffKey(SingleIssuer.Tenant, scope, "user_42"));
    }

    [Theory]
    // One segment, not two: nested under the request's own name, the schedule key for "abc" is spelled
    // exactly like the request key for "NextPoll:abc".
    [InlineData("NextPoll:abc", "abc")]
    [InlineData("NextPoll:CIBA:abc", "CIBA:abc")]
    public void ARequestKey_IsNeverSpelledLikeAScheduleKey(string awkward, string plain)
    {
        Assert.NotEqual(
            Factory.DeviceAuthorizationRequestKey(SingleIssuer.Tenant, awkward),
            Factory.DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, plain));

        Assert.NotEqual(
            Factory.BackChannelAuthenticationRequestKey(SingleIssuer.Tenant, awkward),
            Factory.BackChannelAuthenticationNextPollKey(SingleIssuer.Tenant, plain));
    }

    // A replay key starts with the client identifier, chosen at registration, "Device" included.
    [Fact]
    public void AReplayRecord_IsNeverSpelledLikeARequestKey()
    {
        Assert.NotEqual(
            Factory.DeviceAuthorizationRequestKey(SingleIssuer.Tenant, "Reuse:code_challenge:a-hash"),
            Factory.AuthorizationValueReuseKey(SingleIssuer.Tenant, "Device", "code_challenge", "a-hash"));

        Assert.NotEqual(
            Factory.BackChannelAuthenticationRequestKey(SingleIssuer.Tenant, "Reuse:code_challenge:a-hash"),
            Factory.AuthorizationValueReuseKey(SingleIssuer.Tenant, "CIBA", "code_challenge", "a-hash"));
    }

    [Fact]
    public void ConsumedRequestUriKey_IsNeverSpelledLikeRequestKey()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:pushed");

        Assert.NotEqual(Factory.AuthorizationRequestKey(SingleIssuer.Tenant, requestUri), Factory.ConsumedRequestUriKey(SingleIssuer.Tenant, requestUri));
    }

    // The source is supplied by the caller and can carry colons, as an IPv6 address does.
    [Fact]
    public void AnAttemptFromOneSource_IsNeverSpelledLikeAnotherSources()
    {
        var keys = new[]
        {
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, "a1", 2, 3),
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, "a", 12, 3),
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, "a:1", 2, 3),
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, "a", 1, 23),
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, "::1", 5, 1),
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, "::1:5", 1, 1),
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, "x:Attempt:1", 2, 3),
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, "x", 1, 2),
        };

        Assert.Equal(keys.Length, keys.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void EveryFamily_NamesItsOwnEntry()
    {
        const string identifier = "abc";

        var keys = new[]
        {
            Factory.DeviceAuthorizationRequestKey(SingleIssuer.Tenant, identifier),
            Factory.DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, identifier),
            Factory.BackChannelAuthenticationRequestKey(SingleIssuer.Tenant, identifier),
            Factory.BackChannelAuthenticationNextPollKey(SingleIssuer.Tenant, identifier),
            Factory.DeviceAuthorizationUserCodeKey(SingleIssuer.Tenant, identifier),
            Factory.UserCodeRateLimitAttemptKey(SingleIssuer.Tenant, identifier, life: "a-life", attempt: 1),
            Factory.AddressRateLimitAttemptKey(SingleIssuer.Tenant, identifier, 1, 1),
            Factory.AuthorizedGrantKey(SingleIssuer.Tenant, identifier),
            Factory.JsonWebTokenStatusKey(SingleIssuer.Tenant, identifier),
            Factory.AuthorizationValueReuseKey(SingleIssuer.Tenant, identifier, "code_challenge", "a-hash"),
            Factory.SessionClientsGenerationKey(SingleIssuer.Tenant, identifier),
            Factory.SessionClientKey(SingleIssuer.Tenant, identifier, identifier, 1),
            Factory.SessionClientMarkerKey(SingleIssuer.Tenant, identifier, identifier, identifier),
            Factory.SessionClientsRenewalKey(SingleIssuer.Tenant, identifier, identifier),
        };

        Assert.Equal(keys.Length, keys.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void RevocationCutoffKey_CoversEveryScope()
    {
        var scopes = Enum.GetValues<RevocationScope>();
        Assert.NotEmpty(scopes);

        var keys = scopes.Select(scope => Factory.RevocationCutoffKey(SingleIssuer.Tenant, scope, "user_42")).ToArray();

        // Distinct, because two scopes sharing a name would let a session revocation refuse a subject's
        // tokens, or the reverse - a collision no test of a single scope can see.
        Assert.Equal(keys.Length, keys.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void RevocationCutoffKey_RefusesAnUnknownScope()
    {
        var unknown = (RevocationScope)int.MaxValue;

        Assert.Throws<ArgumentOutOfRangeException>(() => Factory.RevocationCutoffKey(SingleIssuer.Tenant, unknown, "user_42"));
    }

    // The store's listings and its client's faults quote keys.
    [Fact]
    public void AKeyBuiltFromACredential_DoesNotCarryIt()
    {
        const string credential = Credential;

        string[] keys =
        [
            Factory.AuthorizedGrantKey(SingleIssuer.Tenant, credential),
            Factory.BackChannelAuthenticationRequestKey(SingleIssuer.Tenant, credential),
            Factory.BackChannelAuthenticationNextPollKey(SingleIssuer.Tenant, credential),
            Factory.DeviceAuthorizationRequestKey(SingleIssuer.Tenant, credential),
            Factory.DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, credential),
            Factory.DeviceAuthorizationUserCodeKey(SingleIssuer.Tenant, credential),
            Factory.UserCodeRateLimitAttemptKey(SingleIssuer.Tenant, credential, "life", 1),
            Factory.UserCodeRateLimitGenerationKey(SingleIssuer.Tenant, credential),
        ];

        Assert.All(keys, key => Assert.DoesNotContain(credential, key, StringComparison.OrdinalIgnoreCase));
    }

    // Every node and later version must build the same key to find the entry another wrote.
    [Theory]
    [InlineData(nameof(IEntityStorageKeyFactory.AuthorizedGrantKey), "Abblix.Oidc.Server:Grant:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.BackChannelAuthenticationRequestKey), "Abblix.Oidc.Server:CIBA:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.BackChannelAuthenticationNextPollKey), "Abblix.Oidc.Server:NextPoll:CIBA:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.DeviceAuthorizationRequestKey), "Abblix.Oidc.Server:Device:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.DeviceAuthorizationNextPollKey), "Abblix.Oidc.Server:NextPoll:Device:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.DeviceAuthorizationUserCodeKey), "Abblix.Oidc.Server:UserCode:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.UserCodeRateLimitGenerationKey), "Abblix.Oidc.Server:RateLimit:UserCode:" + CredentialDigest + ":Generation")]
    public void AKeyBuiltFromACredential_IsItsDigestUnderTheEntryName(string method, string expected)
    {
        var key = method switch
        {
            nameof(IEntityStorageKeyFactory.AuthorizedGrantKey) => Factory.AuthorizedGrantKey(SingleIssuer.Tenant, Credential),
            nameof(IEntityStorageKeyFactory.BackChannelAuthenticationRequestKey) => Factory.BackChannelAuthenticationRequestKey(SingleIssuer.Tenant, Credential),
            nameof(IEntityStorageKeyFactory.BackChannelAuthenticationNextPollKey) => Factory.BackChannelAuthenticationNextPollKey(SingleIssuer.Tenant, Credential),
            nameof(IEntityStorageKeyFactory.DeviceAuthorizationRequestKey) => Factory.DeviceAuthorizationRequestKey(SingleIssuer.Tenant, Credential),
            nameof(IEntityStorageKeyFactory.DeviceAuthorizationNextPollKey) => Factory.DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, Credential),
            nameof(IEntityStorageKeyFactory.DeviceAuthorizationUserCodeKey) => Factory.DeviceAuthorizationUserCodeKey(SingleIssuer.Tenant, Credential),
            nameof(IEntityStorageKeyFactory.UserCodeRateLimitGenerationKey) => Factory.UserCodeRateLimitGenerationKey(SingleIssuer.Tenant, Credential),
            _ => throw new ArgumentOutOfRangeException(nameof(method), method, "No such key method in this test"),
        };

        Assert.Equal(TenantKey.Of(SingleIssuer.Tenant, expected), key);
    }

    [Fact]
    public void AnAttemptKeyOfAUserCode_IsItsDigestUnderTheEntryName()
        => Assert.Equal(
            TenantKey.Of(SingleIssuer.Tenant, "Abblix.Oidc.Server:RateLimit:UserCode:" + CredentialDigest + ":life:Attempt:1"),
            Factory.UserCodeRateLimitAttemptKey(SingleIssuer.Tenant, Credential, "life", 1));

    [Fact]
    public void DifferentCredentials_GetDifferentKeys()
        => Assert.NotEqual(Factory.AuthorizedGrantKey(SingleIssuer.Tenant, "code-a"), Factory.AuthorizedGrantKey(SingleIssuer.Tenant, "code-b"));

    private const string Credential = "SplxlOBeZQQYbYS6WxSbIA";

    // SHA-256 of Credential in UTF-8, lower-case hexadecimal, computed outside the code under test.
    private const string CredentialDigest = "a35b81a7d7927b70ec99270dd2362b88580a28574af812f2c02f56469579186f";
}
