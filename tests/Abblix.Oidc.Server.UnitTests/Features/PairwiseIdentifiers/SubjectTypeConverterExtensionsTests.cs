// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.PairwiseIdentifiers;

public class SubjectTypeConverterExtensionsTests
{
    private const string ClientId = "client";

    private static AuthSession Session(string subject) =>
        new(subject, "session-1", DateTimeOffset.UnixEpoch, "test");

    private static ISubjectTypeConverter Converting(Func<string, string> convert)
    {
        var converter = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);
        converter
            .Setup(c => c.Convert(TestTenant.Matched, It.IsAny<string>(), It.IsAny<ClientInfo>()))
            .Returns((TenantDefinition _, string subject, ClientInfo _) => convert(subject));

        return converter.Object;
    }

    // A pairwise client is sent a pseudonym, so a set built from its values matches only the sealed subject
    [Fact]
    public void ASubjectSealedForThisClient_IsNamed()
    {
        var converter = Converting(subject => "sealed:" + subject);

        Assert.True(converter.Names(SingleIssuer.Tenant, Session("alice"), ["sealed:alice"], new ClientInfo(ClientId)));
        Assert.False(converter.Names(SingleIssuer.Tenant, Session("alice"), ["alice"], new ClientInfo(ClientId)));
    }

    // A subject is an opaque identifier compared octet for octet: folding case would let one user answer for another
    [Fact]
    public void ASubjectDifferingOnlyInCase_IsNotNamed()
    {
        var converter = Converting(subject => subject);

        Assert.False(converter.Names(SingleIssuer.Tenant, Session("alice"), ["Alice"], new ClientInfo(ClientId)));
    }

    // OpenID Connect Core 1.0 section 5.5.1: an unmatched requested value "MUST cause the authentication to fail"
    [Fact]
    public void AnEmptySet_NamesNobody()
    {
        var converter = Converting(subject => subject);

        Assert.False(converter.Names(SingleIssuer.Tenant, Session("alice"), [], new ClientInfo(ClientId)));
    }

    // Sealing throws for a pairwise client with no pairwise settings; callers refuse on no match, the safe reading
    [Fact]
    public void AConverterThatCannotSeal_NamesNobody()
    {
        var converter = Converting(_ => throw new InvalidOperationException("pairwise settings are missing"));

        Assert.False(converter.Names(SingleIssuer.Tenant, Session("alice"), ["alice"], new ClientInfo(ClientId)));
    }
}
