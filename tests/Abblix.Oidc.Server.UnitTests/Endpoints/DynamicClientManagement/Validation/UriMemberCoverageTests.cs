// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Reflection;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

// The URI members are found by type so a new one cannot go unchecked, and the validator is driven, because
// reading a marker attribute could agree with the validator while nothing runs
public class UriMemberCoverageTests
{
    private static readonly Uri Relative = new("/somewhere", UriKind.Relative);

    public static TheoryData<string> UriMembers()
    {
        var data = new TheoryData<string>();

        foreach (var property in UriProperties())
            data.Add(property.Name);

        return data;
    }

    private static PropertyInfo[] UriProperties() => typeof(ClientRegistrationRequest)
        .GetProperties(BindingFlags.Public | BindingFlags.Instance)
        .Where(property => property.PropertyType == typeof(Uri) || property.PropertyType == typeof(Uri[]))
        .ToArray();

    [Theory]
    [MemberData(nameof(UriMembers))]
    public async Task EveryUriMemberIsRefusedWhenRelative(string memberName)
    {
        var property = Array.Find(UriProperties(), p => p.Name == memberName);
        Assert.NotNull(property);

        var request = new ClientRegistrationRequest { RedirectUris = [] };
        property.SetValue(
            request,
            property.PropertyType == typeof(Uri[]) ? new[] { Relative } : Relative);

        var result = await new StoredUriValidator().ValidateAsync(SingleIssuer.Tenant, new ClientRegistrationValidationContext(request));

        Assert.NotNull(result);

        // The name as well as the refusal: the validator pairs names and values by hand, so a swapped pair would report
        // one member's problem under another's name
        Assert.True(
            NamesTheMember(result.ErrorDescription, ParameterNameOf(property)),
            $"the refusal does not name {ParameterNameOf(property)}: {result.ErrorDescription}");
    }

    private static string ParameterNameOf(PropertyInfo property)
        => property.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? property.Name;

    // Whole-token match: redirect_uris sits inside post_logout_redirect_uris, and a substring test would pass a
    // refusal that names the wrong one
    private static bool NamesTheMember(string description, string member)
        => Regex.IsMatch(description, $@"(?<!\w){Regex.Escape(member)}(?!\w)");

    // The control for EveryUriMemberIsRefusedWhenRelative.
    [Fact]
    public async Task AnAbsoluteValueInEveryMemberIsAccepted()
    {
        var absolute = new Uri("https://client.example.com/x");
        var request = new ClientRegistrationRequest { RedirectUris = [] };

        var properties = UriProperties();

        // And the control on the control: a walk that found nothing would accept the request trivially
        // and read exactly like a model with no URI members at all.
        Assert.NotEmpty(properties);

        foreach (var property in properties)
        {
            property.SetValue(
                request,
                property.PropertyType == typeof(Uri[]) ? new[] { absolute } : absolute);
        }

        var result = await new StoredUriValidator().ValidateAsync(SingleIssuer.Tenant, new ClientRegistrationValidationContext(request));

        Assert.Null(result);
    }
}
