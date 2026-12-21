// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Model;

public class ClientManagementResponseSerializationTests
{
    private static JsonSerializerOptions BuildOptions() => new();

    [Fact]
    public void ReadClientSecretExpiresAt_SerializesAsUnixSecondsNumber()
    {
        // RFC 7591 section 3.2.1 defines client_secret_expires_at as a number (seconds since epoch), matching
        // the register-path DTO. A fixed instant keeps the test off the ambient system clock.
        var expiresAt = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var response = new ReadClientSuccessfulResponse
        {
            ClientId = "client-1",
            RegistrationAccessToken = "registration-access-token",
            RedirectUris = [new Uri("https://client.example.com/cb")],
            ClientSecretExpiresAt = expiresAt,
        };

        var json = JsonSerializer.Serialize(response, BuildOptions());

        Assert.Contains("\"client_secret_expires_at\":1800000000", json);
        Assert.DoesNotContain("\"client_secret_expires_at\":\"", json);
    }

    [Fact]
    public void RegistrationResponse_NullableFieldsOmittedWhenNull()
    {
        // RFC 7591 section 3.2.1 models unregistered metadata as absent members, not explicit nulls
        // System.Text.Json writes its compact ":null" without spaces
        var response = new ClientRegistrationResponse
        {
            ClientId = "client-1",
        };

        var json = JsonSerializer.Serialize(response, BuildOptions());

        Assert.DoesNotContain(":null", json);
    }

    [Fact]
    public void ReadResponse_NullableFieldsOmittedWhenNull()
    {
        var response = new ReadClientSuccessfulResponse
        {
            ClientId = "client-1",
            RegistrationAccessToken = "registration-access-token",
            RedirectUris = [new Uri("https://client.example.com/cb")],
        };

        var json = JsonSerializer.Serialize(response, BuildOptions());

        Assert.DoesNotContain(":null", json);
    }
}
