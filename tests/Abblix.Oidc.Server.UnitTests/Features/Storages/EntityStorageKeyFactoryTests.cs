// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

/// <summary>
/// The storage keys are a wire format: a running deployment holds records under the names this factory
/// produced yesterday, so changing one orphans them rather than renaming them.
/// </summary>
/// <remarks>
/// The revocation cutoff is the one where that costs most. Orphaning it does not lose data anybody notices -
/// it quietly un-revokes every suspended account and every ended session on deploy, with nothing failing.
/// </remarks>
public class EntityStorageKeyFactoryTests
{
    private static readonly IEntityStorageKeyFactory Factory = new EntityStorageKeyFactory();

    [Theory]
    [InlineData(RevocationScope.Subject, "Abblix.Oidc.Server:Revoked:subject:user_42")]
    [InlineData(RevocationScope.Session, "Abblix.Oidc.Server:Revoked:session:user_42")]
    public void RevocationCutoffKey_HasTheNameLiveRecordsAreHeldUnder(RevocationScope scope, string expected)
    {
        Assert.Equal(expected, Factory.RevocationCutoffKey(scope, "user_42"));
    }

    /// <summary>
    /// Every scope has a key, so a member added later fails here rather than at the throw inside the factory -
    /// which a request would reach first, as a fault in the middle of validating somebody's token.
    /// </summary>
    [Fact]
    public void RevocationCutoffKey_CoversEveryScope()
    {
        var scopes = Enum.GetValues<RevocationScope>();
        Assert.NotEmpty(scopes);

        var keys = scopes.Select(scope => Factory.RevocationCutoffKey(scope, "user_42")).ToArray();

        // Distinct, because two scopes sharing a name would let a session revocation refuse a subject's
        // tokens, or the reverse - a collision no test of a single scope can see.
        Assert.Equal(keys.Length, keys.Distinct(StringComparer.Ordinal).Count());
    }

    /// <summary>
    /// A scope the factory does not know is refused loudly. Reading it as any existing scope would silently
    /// revoke the wrong principal.
    /// </summary>
    [Fact]
    public void RevocationCutoffKey_RefusesAnUnknownScope()
    {
        var unknown = (RevocationScope)int.MaxValue;

        Assert.Throws<ArgumentOutOfRangeException>(() => Factory.RevocationCutoffKey(unknown, "user_42"));
    }

    /// <summary>
    /// A key built from a credential holds the digest of it, under a name every node builds alike.
    /// </summary>
    [Theory]
    [InlineData(nameof(IEntityStorageKeyFactory.AuthorizedGrantKey), "Grant:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.BackChannelAuthenticationRequestKey), "CIBA:" + CredentialDigest)]
    [InlineData(
        nameof(IEntityStorageKeyFactory.BackChannelAuthenticationNextPollKey),
        "NextPoll:CIBA:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.DeviceAuthorizationRequestKey), "Device:" + CredentialDigest)]
    [InlineData(
        nameof(IEntityStorageKeyFactory.DeviceAuthorizationNextPollKey),
        "NextPoll:Device:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.DeviceAuthorizationUserCodeKey), "UserCode:" + CredentialDigest)]
    [InlineData(nameof(IEntityStorageKeyFactory.UserCodeRateLimitKey), "RateLimit:UserCode:" + CredentialDigest)]
    public void AKeyBuiltFromACredential_NamesItsDigest(string method, string expected)
    {
        Func<string, string> key = method switch
        {
            nameof(IEntityStorageKeyFactory.AuthorizedGrantKey) => Factory.AuthorizedGrantKey,
            nameof(IEntityStorageKeyFactory.BackChannelAuthenticationRequestKey)
                => Factory.BackChannelAuthenticationRequestKey,
            nameof(IEntityStorageKeyFactory.BackChannelAuthenticationNextPollKey)
                => Factory.BackChannelAuthenticationNextPollKey,
            nameof(IEntityStorageKeyFactory.DeviceAuthorizationRequestKey) => Factory.DeviceAuthorizationRequestKey,
            nameof(IEntityStorageKeyFactory.DeviceAuthorizationNextPollKey) => Factory.DeviceAuthorizationNextPollKey,
            nameof(IEntityStorageKeyFactory.DeviceAuthorizationUserCodeKey) => Factory.DeviceAuthorizationUserCodeKey,
            nameof(IEntityStorageKeyFactory.UserCodeRateLimitKey) => Factory.UserCodeRateLimitKey,
            _ => throw new ArgumentOutOfRangeException(nameof(method), method, "No such key in this test"),
        };

        Assert.Equal("Abblix.Oidc.Server:" + expected, key(Credential));
    }

    /// <summary>
    /// A factory a host wrote without the polling keys still names those entries by a digest, among its own address
    /// counters.
    /// </summary>
    [Fact]
    public void AFactoryWithoutThePollingKeys_NamesThemByADigest()
    {
        var factory = new Mock<IEntityStorageKeyFactory> { CallBase = true };
        factory.Setup(f => f.IpRateLimitKey(It.IsAny<string>())).Returns((string identifier) => $"host:{identifier}");

        Assert.Equal(
            $"host:NextPoll:CIBA:{CredentialDigest}", factory.Object.BackChannelAuthenticationNextPollKey(Credential));
        Assert.Equal(
            $"host:NextPoll:Device:{CredentialDigest}", factory.Object.DeviceAuthorizationNextPollKey(Credential));
    }

    private const string Credential = "SplxlOBeZQQYbYS6WxSbIA";

    // SHA-256 of Credential in UTF-8, lower-case hexadecimal, computed outside the code under test
    private const string CredentialDigest = "a35b81a7d7927b70ec99270dd2362b88580a28574af812f2c02f56469579186f";

    /// <summary>
    /// A host's factory written before the poll schedule keys has them in its own namespace, apart from the keys the
    /// polled requests are held under.
    /// </summary>
    [Fact]
    public void ThePollScheduleKey_KeepsTheNamespaceOfAHostsOwnFactory()
    {
        IEntityStorageKeyFactory first = new HostKeyFactory("first");
        IEntityStorageKeyFactory second = new HostKeyFactory("second");

        var key = first.BackChannelAuthenticationNextPollKey("id");

        Assert.StartsWith("first:", key, StringComparison.Ordinal);
        Assert.NotEqual(second.BackChannelAuthenticationNextPollKey("id"), key);
        Assert.NotEqual(first.BackChannelAuthenticationNextPollKey("another"), key);
        Assert.False(key.StartsWith(first.BackChannelAuthenticationRequestKey(string.Empty), StringComparison.Ordinal));

        var deviceKey = first.DeviceAuthorizationNextPollKey("id");

        Assert.StartsWith("first:", deviceKey, StringComparison.Ordinal);
        Assert.NotEqual(second.DeviceAuthorizationNextPollKey("id"), deviceKey);
        Assert.NotEqual(first.DeviceAuthorizationNextPollKey("another"), deviceKey);
        Assert.NotEqual(key, deviceKey);
        Assert.False(deviceKey.StartsWith(first.DeviceAuthorizationRequestKey(string.Empty), StringComparison.Ordinal));
    }

    [Fact]
    public void ConsumedRequestUriKey_IsNeverSpelledLikeRequestKey()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:pushed");

        Assert.NotEqual(Factory.AuthorizationRequestKey(requestUri), Factory.ConsumedRequestUriKey(requestUri));
    }

    [Fact]
    public void ConsumedRequestUriKey_KeepsTheNamespaceOfAHostsOwnFactory()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:pushed");
        IEntityStorageKeyFactory host = new HostKeyFactory("first");

        var key = host.ConsumedRequestUriKey(requestUri);

        Assert.StartsWith("first:", key, StringComparison.Ordinal);
        Assert.NotEqual(host.AuthorizationRequestKey(requestUri), key);
        Assert.NotEqual(host.ConsumedRequestUriKey(new Uri("urn:ietf:params:oauth:request_uri:another")), key);
    }

    private sealed class HostKeyFactory(string prefix) : IEntityStorageKeyFactory
    {
        private string Named(string name) => $"{prefix}:{name}";

        public string JsonWebTokenStatusKey(string jwtId) => Named(Factory.JsonWebTokenStatusKey(jwtId));

        public string RevocationCutoffKey(RevocationScope scope, string principal)
            => Named(Factory.RevocationCutoffKey(scope, principal));

        public string AuthorizationRequestKey(Uri requestUri) => Named(Factory.AuthorizationRequestKey(requestUri));

        public string AuthorizedGrantKey(string authorizationCode)
            => Named(Factory.AuthorizedGrantKey(authorizationCode));

        public string BackChannelAuthenticationRequestKey(string requestId)
            => Named(Factory.BackChannelAuthenticationRequestKey(requestId));

        public string DeviceAuthorizationRequestKey(string deviceCode)
            => Named(Factory.DeviceAuthorizationRequestKey(deviceCode));

        public string DeviceAuthorizationUserCodeKey(string userCode)
            => Named(Factory.DeviceAuthorizationUserCodeKey(userCode));

        public string UserCodeRateLimitKey(string userCode) => Named(Factory.UserCodeRateLimitKey(userCode));

        public string IpRateLimitKey(string clientIdentifier) => Named(Factory.IpRateLimitKey(clientIdentifier));

        public string RegistrationAccessTokenKey(string clientId) => Named(Factory.RegistrationAccessTokenKey(clientId));

        public string AuthorizationValueReuseKey(string clientId, string valueKind, string valueHash)
            => Named(Factory.AuthorizationValueReuseKey(clientId, valueKind, valueHash));
    }
}
