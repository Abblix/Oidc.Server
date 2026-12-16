// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// A member published as null is still present, so a client that decides support by presence would
// take the capability as offered and fail when it uses it.
public class DiscoveryNullOmissionTests(TestFactory factory) : TestBase(factory)
{
    [Theory]
    [InlineData("/.well-known/openid-configuration")]
    [InlineData("/.well-known/oauth-authorization-server")]
    public async Task The_discovery_document_publishes_no_null_members(string path)
    {
        var client = CreateClient();

        var json = await client.GetStringAsync(path, TestContext.Current.CancellationToken);
        using var document = JsonDocument.Parse(json);

        var nullMembers = new List<string>();
        CollectNullMembers(document.RootElement, string.Empty, nullMembers);

        Assert.True(
            nullMembers.Count == 0,
            $"The document at '{path}' publishes null for: {string.Join(", ", nullMembers)}. "
            + "An optional member the provider does not have must be absent, not null.");
    }

    private static void CollectNullMembers(JsonElement element, string path, List<string> nullMembers)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Null:
                nullMembers.Add(path.Length == 0 ? "<root>" : path);
                break;

            case JsonValueKind.Object:
                foreach (var member in element.EnumerateObject())
                    CollectNullMembers(member.Value, path.Length == 0 ? member.Name : $"{path}.{member.Name}", nullMembers);
                break;

            case JsonValueKind.Array:
                var index = 0;
                foreach (var item in element.EnumerateArray())
                    CollectNullMembers(item, $"{path}[{index++}]", nullMembers);
                break;

            case JsonValueKind.Undefined:
            case JsonValueKind.String:
            case JsonValueKind.Number:
            case JsonValueKind.True:
            case JsonValueKind.False:
                break;

            default:
                throw new InvalidOperationException($"Unhandled JSON value kind '{element.ValueKind}' at '{path}'.");
        }
    }
}
