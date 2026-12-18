// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Model;

// The omission is declared on the members themselves, so no host JSON option can bring the nulls back
public class ResponseNullMembersTests
{
    public static TheoryData<Type> Responses() =>
    [
        typeof(ClientRegistrationResponse),
        typeof(ConfigurationResponse),
        typeof(MtlsAliases),
        typeof(ReadClientSuccessfulResponse),
        typeof(RegisteredClientMetadata),
    ];

    [Theory]
    [MemberData(nameof(Responses))]
    public void AMemberWithNoValueIsLeftOutUnderPlainOptions(Type response)
    {
        var empty = RuntimeHelpers.GetUninitializedObject(response);

        var written = JsonNode.Parse(JsonSerializer.Serialize(empty, response, new JsonSerializerOptions()))!.AsObject();

        Assert.DoesNotContain(written, member => member.Value is null);
    }

    // RFC 6749 section 5.1 makes every other member optional, a refresh token above all
    [Fact]
    public void ATokenResponseWithOnlyItsRequiredMembersWritesNoNull()
    {
        var response = new TokenResponse { AccessToken = "access-token", TokenType = "Bearer" };

        var written = JsonNode.Parse(JsonSerializer.Serialize(response, new JsonSerializerOptions()))!.AsObject();

        Assert.DoesNotContain(written, member => member.Value is null);
    }

    // Push-mode tokens (CIBA Core section 10.3.1) are written without the host's JSON options, so the members declare
    // it
    [Fact]
    public void ACibaPushNotificationWithOnlyItsRequiredMembersWritesNoNull()
    {
        var notification = new BackChannelPushNotificationRequest
        {
            AuthenticationRequestId = "auth-req-id",
            AccessToken = "access-token",
            TokenType = "Bearer",
            ExpiresIn = TimeSpan.FromMinutes(5),
        };

        var written = JsonNode.Parse(JsonSerializer.Serialize(notification, new JsonSerializerOptions()))!.AsObject();

        Assert.DoesNotContain(written, member => member.Value is null);
    }
}
