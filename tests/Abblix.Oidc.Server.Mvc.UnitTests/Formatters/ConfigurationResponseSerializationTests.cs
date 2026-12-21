// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Mvc.UnitTests.Formatters;

public class ConfigurationResponseSerializationTests
{
    private static JsonSerializerOptions BuildOptions() => new();

    [Fact]
    public void ConfigurationResponse_NullableFieldsOmittedWhenNull()
    {
        // All nullable fields intentionally left at their default (null).
        // RFC 8414 section 2 requires absent optional fields - "null" is not compliant.
        var response = new ConfigurationResponse
        {
            Issuer = "https://example.com",
            ScopesSupported = [Scopes.OpenId],
            ClaimsSupported = ["sub"],
            GrantTypesSupported = [GrantTypes.AuthorizationCode],
            ResponseTypesSupported = [ResponseTypes.Code],
            ResponseModesSupported = [ResponseModes.Query],
            TokenEndpointAuthMethodsSupported = [ClientAuthenticationMethods.ClientSecretPost],
            IdTokenSigningAlgValuesSupported = ["RS256"],
            SubjectTypesSupported = ["public"],
            CodeChallengeMethodsSupported = [CodeChallengeMethods.S256],
            PromptValuesSupported = [Prompts.Login],
        };

        var json = JsonSerializer.Serialize(response, BuildOptions());

        // No field should appear as null - absent is correct, null is spec violation.
        // System.Text.Json uses compact format: ":null" without spaces.
        Assert.DoesNotContain(":null", json);
    }

    [Fact]
    public void ConfigurationResponse_Rfc9207FlagSerializes()
    {
        var response = new ConfigurationResponse
        {
            Issuer = "https://example.com",
            ScopesSupported = [Scopes.OpenId],
            ClaimsSupported = ["sub"],
            GrantTypesSupported = [GrantTypes.AuthorizationCode],
            ResponseTypesSupported = [ResponseTypes.Code],
            ResponseModesSupported = [ResponseModes.Query],
            TokenEndpointAuthMethodsSupported = [ClientAuthenticationMethods.ClientSecretPost],
            IdTokenSigningAlgValuesSupported = ["RS256"],
            SubjectTypesSupported = ["public"],
            CodeChallengeMethodsSupported = [CodeChallengeMethods.S256],
            PromptValuesSupported = [Prompts.Login],
            AuthorizationResponseIssParameterSupported = true,
        };

        var json = JsonSerializer.Serialize(response, BuildOptions());

        Assert.Contains("\"authorization_response_iss_parameter_supported\":true", json);
    }

    // OpenID Connect Discovery 1.0 section 3: an omitted grant_types_supported means authorization code and
    // implicit, an empty array means no grant at all, so an unset optional member is omitted.
    [Fact]
    public void ConfigurationResponse_StatingOnlyTheRequiredFieldsOmitsTheOptionalOnes()
    {
        var response = new ConfigurationResponse
        {
            Issuer = "https://example.com",
            ResponseTypesSupported = [ResponseTypes.Code],
            IdTokenSigningAlgValuesSupported = ["RS256"],
            SubjectTypesSupported = ["public"],
        };

        var json = JsonSerializer.Serialize(response, BuildOptions());

        Assert.DoesNotContain(":null", json);
        Assert.DoesNotContain("[]", json);
        Assert.DoesNotContain(ConfigurationResponse.Parameters.GrantTypesSupported, json);
        Assert.DoesNotContain(ConfigurationResponse.Parameters.ScopesSupported, json);
        Assert.DoesNotContain(ConfigurationResponse.Parameters.ResponseModesSupported, json);
        Assert.DoesNotContain(ConfigurationResponse.Parameters.TokenEndpointAuthMethodsSupported, json);

        Assert.Contains(ConfigurationResponse.Parameters.Issuer, json);
        Assert.Contains(ConfigurationResponse.Parameters.ResponseTypesSupported, json);
        Assert.Contains(ConfigurationResponse.Parameters.IdTokenSigningAlgValuesSupported, json);
        Assert.Contains(ConfigurationResponse.Parameters.SubjectTypesSupported, json);
    }

    [Fact]
    public void MtlsAliases_NullableFieldsOmittedWhenNull()
    {
        var aliases = new MtlsAliases();

        var json = JsonSerializer.Serialize(aliases, BuildOptions());

        Assert.DoesNotContain(":null", json);
    }
}
