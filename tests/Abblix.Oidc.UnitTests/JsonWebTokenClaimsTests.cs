// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using JsonWebKey = Abblix.Jwt.JsonWebKey;
using Xunit;

namespace Abblix.Oidc.UnitTests;

public class JsonWebTokenClaimsTests
{
    private const string RolesClaim = "roles";
    private const string OpenIdScope = Scopes.OpenId;
    private const string ScopeClaim = "scope";
    private const string ProfileScope = Scopes.Profile;
    private const string EmailScope = Scopes.Email;
    private const string StreetKey = "street";
    private const string StreetValue = "123 Main St";
    private const string AddressClaim = "address";
    private const string CustomTimeClaim = "custom_time";
    private const string ColorsClaim = "colors";
    private const string GreenColor = "green";

    private static readonly JsonWebKey SigningKey = JsonWebKeyFactory.CreateRsa(JsonWebKeyUseNames.Sig);
    private static readonly JsonWebKey encryptionKey = JsonWebKeyFactory.CreateRsa(JsonWebKeyUseNames.Enc);

    private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

    private static IServiceProvider CreateServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    [Theory]
    [InlineData("simple_string", "Hello, World!")]
    [InlineData("empty_string", "")]
    [InlineData("unicode_string", "Hello 世界 🌍")]
    [InlineData("special_chars", "Test@#$%^&*()_+-={}[]|\\:\";<>?,./")]
    [InlineData("url", "https://example.com/path?query=value&foo=bar")]
    [InlineData("json_escaped", "{\"nested\":\"value\"}")]
    public async Task PlainStringClaims_RoundTrip_PreservesValues(string claimName, string claimValue)
    {
        var token = CreateToken();
        token.Payload[claimName] = claimValue;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValue = roundTripToken.Payload.Json.GetProperty<string>(claimName);
        Assert.Equal(claimValue, actualValue);
    }

    [Theory]
    [InlineData("int_claim", 42)]
    [InlineData("zero", 0)]
    [InlineData("negative", -123)]
    [InlineData("max_int", int.MaxValue)]
    [InlineData("min_int", int.MinValue)]
    public async Task PlainIntegerClaims_RoundTrip_PreservesValues(string claimName, int claimValue)
    {
        var token = CreateToken();
        token.Payload[claimName] = claimValue;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValue = roundTripToken.Payload.Json.GetProperty<int>(claimName);
        Assert.Equal(claimValue, actualValue);
    }

    [Theory]
    [InlineData("long_claim", 9223372036854775807L)]
    [InlineData("long_negative", -9223372036854775808L)]
    public async Task PlainLongClaims_RoundTrip_PreservesValues(string claimName, long claimValue)
    {
        var token = CreateToken();
        token.Payload[claimName] = claimValue;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValue = roundTripToken.Payload.Json.GetProperty<long>(claimName);
        Assert.Equal(claimValue, actualValue);
    }

    [Theory]
    [InlineData("bool_true", true)]
    [InlineData("bool_false", false)]
    public async Task PlainBooleanClaims_RoundTrip_PreservesValues(string claimName, bool claimValue)
    {
        var token = CreateToken();
        token.Payload[claimName] = claimValue;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValue = roundTripToken.Payload.Json.GetProperty<bool>(claimName);
        Assert.Equal(claimValue, actualValue);
    }

    [Theory]
    [InlineData("float_claim", 3.14159)]
    [InlineData("double_negative", -273.15)]
    public async Task PlainDoubleClaims_RoundTrip_PreservesValues(string claimName, double claimValue)
    {
        var token = CreateToken();
        token.Payload[claimName] = claimValue;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValue = roundTripToken.Payload.Json.GetProperty<double>(claimName);
        Assert.Equal(claimValue, actualValue, precision: 5);
    }

    // System.Text.Json writes the double 0.0 as 0, so it is read back as an integer.
    [Fact]
    public async Task PlainDoubleClaim_Zero_RoundTrip_BecomesInteger()
    {
        var token = CreateToken();
        token.Payload["double_zero"] = 0.0;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValue = roundTripToken.Payload.Json.GetProperty<int>("double_zero");
        Assert.Equal(0, actualValue);
    }

    [Fact]
    public async Task NullClaim_RoundTrip_IsRemovedFromPayload()
    {
        var token = CreateToken();
        token.Payload["test_claim"] = "value";
        token.Payload["test_claim"] = null;

        var roundTripToken = await SignEncryptAndValidate(token);

        Assert.False(roundTripToken.Payload.Json.ContainsKey("test_claim"));
    }

    [Fact]
    public async Task ArrayClaim_SingleValue_RoundTrip_PreservesAsSingleValue()
    {
        var token = CreateToken();
        var values = new[] { "single_value" };
        token.Payload.Json.SetArrayOrString(RolesClaim, values);

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValues = roundTripToken.Payload.Json.GetArrayOfStrings(RolesClaim).ToArray();
        Assert.Equal(values, actualValues);
    }

    [Fact]
    public async Task ArrayClaim_MultipleValues_RoundTrip_PreservesAsArray()
    {
        var token = CreateToken();
        var values = new[] { "admin", "user", "moderator" };
        token.Payload.Json.SetArrayOrString(RolesClaim, values);

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValues = roundTripToken.Payload.Json.GetArrayOfStrings(RolesClaim).ToArray();
        Assert.Equal(values, actualValues);
    }

    [Fact]
    public async Task ArrayClaim_EmptyArray_RoundTrip_IsRemovedFromPayload()
    {
        var token = CreateToken();
        token.Payload.Json.SetArrayOrString(RolesClaim, []);

        var roundTripToken = await SignEncryptAndValidate(token);

        Assert.False(roundTripToken.Payload.Json.ContainsKey(RolesClaim));
    }

    [Fact]
    public async Task ArrayClaim_SpecialCharacters_RoundTrip_PreservesValues()
    {
        var token = CreateToken();
        var values = new[]
        {
            "role:admin",
            "group/moderators",
            "permission:read,write",
            "scope with spaces",
            "unicode_role_世界"
        };
        token.Payload.Json.SetArrayOrString(RolesClaim, values);

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValues = roundTripToken.Payload.Json.GetArrayOfStrings(RolesClaim).ToArray();
        Assert.Equal(values, actualValues);
    }

    [Fact]
    public async Task ArrayClaimOrNull_NullValue_RoundTrip_IsRemovedFromPayload()
    {
        var token = CreateToken();
        token.Payload.Json.SetArrayOrStringOrNull("amr", null);

        var roundTripToken = await SignEncryptAndValidate(token);

        Assert.False(roundTripToken.Payload.Json.ContainsKey("amr"));
        Assert.Null(roundTripToken.Payload.Json.GetArrayOfStringsOrNull("amr"));
    }

    [Fact]
    public async Task ArrayClaimOrNull_WithValues_RoundTrip_PreservesValues()
    {
        var token = CreateToken();
        var values = new[] { "pwd", "mfa" };
        token.Payload.Json.SetArrayOrStringOrNull("amr", values);

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValues = roundTripToken.Payload.Json.GetArrayOfStringsOrNull("amr")?.ToArray();
        Assert.NotNull(actualValues);
        Assert.Equal(values, actualValues);
    }

    [Fact]
    public async Task SpaceSeparatedStringClaim_SingleValue_RoundTrip_PreservesValue()
    {
        var token = CreateToken();
        var scopes = new[] { OpenIdScope };
        token.Payload.Json.SetSpaceSeparatedStrings(ScopeClaim, scopes);

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualScopes = roundTripToken.Payload.Json.GetSpaceSeparatedStrings(ScopeClaim).ToArray();
        Assert.Equal(scopes, actualScopes);
    }

    [Fact]
    public async Task SpaceSeparatedStringClaim_MultipleValues_RoundTrip_PreservesValues()
    {
        var token = CreateToken();
        var scopes = new[] { OpenIdScope, ProfileScope, EmailScope, Scopes.Phone };
        token.Payload.Json.SetSpaceSeparatedStrings(ScopeClaim, scopes);

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualScopes = roundTripToken.Payload.Json.GetSpaceSeparatedStrings(ScopeClaim).ToArray();
        Assert.Equal(scopes, actualScopes);
    }

    [Fact]
    public async Task SpaceSeparatedStringClaim_EmptyArray_RoundTrip_IsRemovedFromPayload()
    {
        var token = CreateToken();
        token.Payload.Json.SetSpaceSeparatedStrings(ScopeClaim, []);

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualScopes = roundTripToken.Payload.Json.GetSpaceSeparatedStrings(ScopeClaim).ToArray();
        Assert.Empty(actualScopes);
    }

    [Fact]
    public async Task StructuredClaim_SimpleObject_RoundTrip_PreservesStructure()
    {
        var token = CreateToken();
        var address = new JsonObject
        {
            { StreetKey, StreetValue },
            { "city", "Springfield" },
            { "state", "IL" },
            { "zip", "62701" }
        };
        token.Payload[AddressClaim] = address;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualAddress = roundTripToken.Payload.Json[AddressClaim] as JsonObject;
        Assert.NotNull(actualAddress);
        Assert.Equal(StreetValue, actualAddress[StreetKey]?.GetValue<string>());
        Assert.Equal("Springfield", actualAddress["city"]?.GetValue<string>());
        Assert.Equal("IL", actualAddress["state"]?.GetValue<string>());
        Assert.Equal("62701", actualAddress["zip"]?.GetValue<string>());
    }

    [Fact]
    public async Task StructuredClaim_NestedObject_RoundTrip_PreservesStructure()
    {
        var token = CreateToken();
        var userProfile = new JsonObject
        {
            { "name", "John Doe" },
            { "age", 30 },
            { EmailScope, "john@example.com" },
            {
                AddressClaim, new JsonObject
                {
                    { StreetKey, "456 Oak Ave" },
                    { "city", "New York" },
                    {
                        "coordinates", new JsonObject
                        {
                            { "lat", 40.7128 },
                            { "lng", -74.0060 }
                        }
                    }
                }
            }
        };
        token.Payload[ProfileScope] = userProfile;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualProfile = roundTripToken.Payload.Json[ProfileScope] as JsonObject;
        Assert.NotNull(actualProfile);
        Assert.Equal("John Doe", actualProfile["name"]?.GetValue<string>());
        Assert.Equal(30, actualProfile["age"]?.GetValue<int>());

        var actualAddress = actualProfile[AddressClaim] as JsonObject;
        Assert.NotNull(actualAddress);
        Assert.Equal("456 Oak Ave", actualAddress[StreetKey]?.GetValue<string>());

        var actualCoords = actualAddress["coordinates"] as JsonObject;
        Assert.NotNull(actualCoords);
        var lat = actualCoords["lat"]?.GetValue<double>();
        var lng = actualCoords["lng"]?.GetValue<double>();
        Assert.NotNull(lat);
        Assert.NotNull(lng);
        Assert.Equal(40.7128, lat.Value, precision: 4);
        Assert.Equal(-74.0060, lng.Value, precision: 4);
    }

    [Fact]
    public async Task StructuredClaim_ObjectWithArray_RoundTrip_PreservesStructure()
    {
        var token = CreateToken();
        var organization = new JsonObject
        {
            { "name", "Acme Corp" },
            { "departments", new JsonArray("Engineering", "Sales", "Marketing") },
            {
                "employees", new JsonArray
                {
                    new JsonObject { { "id", 1 }, { "name", "Alice" } },
                    new JsonObject { { "id", 2 }, { "name", "Bob" } }
                }
            }
        };
        token.Payload["organization"] = organization;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualOrg = roundTripToken.Payload.Json["organization"] as JsonObject;
        Assert.NotNull(actualOrg);
        Assert.Equal("Acme Corp", actualOrg["name"]?.GetValue<string>());

        var actualDepts = actualOrg["departments"] as JsonArray;
        Assert.NotNull(actualDepts);
        Assert.Equal(3, actualDepts.Count);
        Assert.Equal("Engineering", actualDepts[0]?.GetValue<string>());

        var actualEmployees = actualOrg["employees"] as JsonArray;
        Assert.NotNull(actualEmployees);
        Assert.Equal(2, actualEmployees.Count);

        var firstEmployee = actualEmployees[0] as JsonObject;
        Assert.NotNull(firstEmployee);
        Assert.Equal(1, firstEmployee["id"]?.GetValue<int>());
        Assert.Equal("Alice", firstEmployee["name"]?.GetValue<string>());
    }

    // Unlike an empty array, an empty object may carry meaning, so it is preserved.
    [Fact]
    public async Task StructuredClaim_EmptyObject_RoundTrip_PreservesEmptyObject()
    {
        var token = CreateToken();
        token.Payload["empty_object"] = new JsonObject();

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualObject = roundTripToken.Payload.Json["empty_object"] as JsonObject;
        Assert.NotNull(actualObject);
        Assert.Empty(actualObject);
    }

    [Fact]
    public async Task ArrayClaim_MixedSimpleTypes_RoundTrip_PreservesStructure()
    {
        var token = CreateToken();
        var items = new JsonArray
        {
            "simple_string",
            42,
            true,
            3.14
        };
        token.Payload["mixed_array"] = items;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualItems = roundTripToken.Payload.Json["mixed_array"] as JsonArray;
        Assert.NotNull(actualItems);
        Assert.Equal(4, actualItems.Count);
        Assert.Equal("simple_string", actualItems[0]?.GetValue<string>());
        Assert.Equal(42, actualItems[1]?.GetValue<int>());
        Assert.True(actualItems[2]?.GetValue<bool>());
        var doubleValue = actualItems[3]?.GetValue<double>();
        Assert.NotNull(doubleValue);
        Assert.Equal(3.14, doubleValue.Value, precision: 2);
    }

    [Fact]
    public async Task DateTimeClaim_UnixTimestamp_RoundTrip_PreservesValue()
    {
        var token = CreateToken();
        var testTime = new DateTimeOffset(2024, 11, 6, 12, 30, 45, TimeSpan.Zero);
        token.Payload.Json.SetUnixTimeSeconds(CustomTimeClaim, testTime);

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualTime = roundTripToken.Payload.Json.GetUnixTimeSeconds(CustomTimeClaim);
        Assert.NotNull(actualTime);
        Assert.Equal(testTime.ToUnixTimeSeconds(), actualTime.Value.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task DateTimeClaim_NullValue_RoundTrip_IsRemovedFromPayload()
    {
        var token = CreateToken();
        token.Payload.Json.SetUnixTimeSeconds(CustomTimeClaim, null);

        var roundTripToken = await SignEncryptAndValidate(token);

        Assert.False(roundTripToken.Payload.Json.ContainsKey(CustomTimeClaim));
        Assert.Null(roundTripToken.Payload.Json.GetUnixTimeSeconds(CustomTimeClaim));
    }

    [Fact]
    public async Task StandardClaims_BuiltInProperties_RoundTrip_PreservesValues()
    {
        var token = CreateToken();
        var issuedAt = TimeProvider.System.GetUtcNow();

        token.Payload.JwtId = Guid.NewGuid().ToString("N");
        token.Payload.Issuer = "https://issuer.example.com";
        token.Payload.Subject = "user123";
        token.Payload.Audiences = ["audience1"];
        token.Payload.IssuedAt = issuedAt;
        token.Payload.NotBefore = issuedAt;
        token.Payload.ExpiresAt = issuedAt.AddHours(1);
        token.Payload.ClientId = "client_abc";
        token.Payload.SessionId = "session_xyz";
        token.Payload.Scope = [OpenIdScope, ProfileScope];
        token.Payload.IdentityProvider = "https://idp.example.com";
        token.Payload.AuthenticationTime = issuedAt.AddMinutes(-5);
        token.Payload.Nonce = "nonce_value";
        token.Payload.AuthenticationMethodReferences = ["pwd", "mfa"];
        token.Payload.AuthContextClassRef = "urn:mace:incommon:iap:silver";
        token.Payload.Email = "user@example.com";
        token.Payload.EmailVerified = true;

        var roundTripToken = await SignEncryptAndValidate(token);

        Assert.Equal(token.Payload.JwtId, roundTripToken.Payload.JwtId);
        Assert.Equal(token.Payload.Issuer, roundTripToken.Payload.Issuer);
        Assert.Equal(token.Payload.Subject, roundTripToken.Payload.Subject);
        Assert.Equal(token.Payload.Audiences, roundTripToken.Payload.Audiences);
        Assert.Equal(token.Payload.IssuedAt?.ToUnixTimeSeconds(), roundTripToken.Payload.IssuedAt?.ToUnixTimeSeconds());
        Assert.Equal(token.Payload.NotBefore?.ToUnixTimeSeconds(), roundTripToken.Payload.NotBefore?.ToUnixTimeSeconds());
        Assert.Equal(token.Payload.ExpiresAt?.ToUnixTimeSeconds(), roundTripToken.Payload.ExpiresAt?.ToUnixTimeSeconds());
        Assert.Equal(token.Payload.ClientId, roundTripToken.Payload.ClientId);
        Assert.Equal(token.Payload.SessionId, roundTripToken.Payload.SessionId);
        Assert.Equal(token.Payload.Scope, roundTripToken.Payload.Scope);
        Assert.Equal(token.Payload.IdentityProvider, roundTripToken.Payload.IdentityProvider);
        Assert.Equal(token.Payload.AuthenticationTime?.ToUnixTimeSeconds(), roundTripToken.Payload.AuthenticationTime?.ToUnixTimeSeconds());
        Assert.Equal(token.Payload.Nonce, roundTripToken.Payload.Nonce);
        Assert.Equal(token.Payload.AuthenticationMethodReferences, roundTripToken.Payload.AuthenticationMethodReferences);
        Assert.Equal(token.Payload.AuthContextClassRef, roundTripToken.Payload.AuthContextClassRef);
        Assert.Equal(token.Payload.Email, roundTripToken.Payload.Email);
        Assert.Equal(token.Payload.EmailVerified, roundTripToken.Payload.EmailVerified);
    }

    [Fact]
    public async Task VeryLongStringClaim_RoundTrip_PreservesValue()
    {
        var token = CreateToken();
        var longString = new string('x', 10_000);
        token.Payload["long_claim"] = longString;

        var roundTripToken = await SignEncryptAndValidate(token);

        var actualValue = roundTripToken.Payload.Json.GetProperty<string>("long_claim");
        Assert.Equal(longString, actualValue);
        Assert.Equal(10_000, actualValue?.Length);
    }

    [Fact]
    public async Task ComplexScenario_AllClaimTypes_RoundTrip_PreservesAllValues()
    {
        var token = CreateToken();
        var issuedAt = TimeProvider.System.GetUtcNow();

        token.Payload.JwtId = Guid.NewGuid().ToString("N");
        token.Payload.Issuer = "https://issuer.example.com";
        token.Payload.Subject = "user123";
        token.Payload.Audiences = ["api1"];
        token.Payload.IssuedAt = issuedAt;
        token.Payload.NotBefore = issuedAt;
        token.Payload.ExpiresAt = issuedAt.AddHours(1);

        token.Payload["string_claim"] = "simple value";
        token.Payload["int_claim"] = 42;
        token.Payload["bool_claim"] = true;
        token.Payload["double_claim"] = 3.14159;

        token.Payload.Json.SetArrayOrString(RolesClaim, ["admin", "user", "moderator"]);
        token.Payload.Json.SetSpaceSeparatedStrings(ScopeClaim, [OpenIdScope, ProfileScope, EmailScope]);

        token.Payload[AddressClaim] = new JsonObject
        {
            { StreetKey, StreetValue },
            { "city", "Springfield" },
            { "coordinates", new JsonObject { { "lat", 40.7128 }, { "lng", -74.0060 } } }
        };

        token.Payload[ColorsClaim] = new JsonArray("red", GreenColor, "blue");

        token.Payload["mixed_array"] = new JsonArray
        {
            "string",
            123,
            true,
            new JsonObject { { "nested", "value" } }
        };

        var roundTripToken = await SignEncryptAndValidate(token);

        Assert.Equal(token.Payload.Subject, roundTripToken.Payload.Subject);
        Assert.Equal("simple value", roundTripToken.Payload.Json.GetProperty<string>("string_claim"));
        Assert.Equal(42, roundTripToken.Payload.Json.GetProperty<int>("int_claim"));
        Assert.True(roundTripToken.Payload.Json.GetProperty<bool>("bool_claim"));

        var roles = roundTripToken.Payload.Json.GetArrayOfStrings(RolesClaim).ToArray();
        Assert.Equal(new[] { "admin", "user", "moderator" }, roles);

        var scopes = roundTripToken.Payload.Json.GetSpaceSeparatedStrings(ScopeClaim).ToArray();
        Assert.Equal(new[] { OpenIdScope, ProfileScope, EmailScope }, scopes);

        var address = roundTripToken.Payload.Json[AddressClaim] as JsonObject;
        Assert.NotNull(address);
        Assert.Equal(StreetValue, address[StreetKey]?.GetValue<string>());

        var colors = roundTripToken.Payload.Json.GetArrayOfStrings(ColorsClaim).ToArray();
        Assert.Equal(new[] { "red", GreenColor, "blue" }, colors);
    }

    // A claim from an untrusted source may hold nulls inside its array.
    [Fact]
    public void GetArrayOfStrings_WithNullElements_FiltersOutNulls()
    {
        var token = CreateToken();

        token.Payload.Json[ColorsClaim] = new JsonArray
        {
            "red",
            null,
            GreenColor,
            null,
            "blue"
        };

        var result = token.Payload.Json.GetArrayOfStrings(ColorsClaim).ToArray();

        Assert.Equal(3, result.Length);
        Assert.Equal(["red", GreenColor, "blue"], result);
    }

    [Fact]
    public async Task AuthorizationDetailsClaim_RoundTrip_PreservesStandardisedAndExtensionMembers()
    {
        var token = CreateToken();
        var paymentDetail = new AuthorizationDetail((JsonObject)JsonNode.Parse(
            """
            {
              "type": "payment_initiation",
              "actions": ["initiate", "status"],
              "locations": ["https://api.bank.example/payments"],
              "instructedAmount": { "currency": "EUR", "amount": "500.00" },
              "creditorName": "Merchant A"
            }
            """)!);
        var accountDetail = new AuthorizationDetail(new JsonObject())
        {
            Type = "account_information",
            Identifier = "acct-001",
        };
        token.Payload.AuthorizationDetails = [paymentDetail, accountDetail];

        var roundTripToken = await SignEncryptAndValidate(token);

        var actual = roundTripToken.Payload.AuthorizationDetails?.ToArray();
        Assert.NotNull(actual);
        Assert.Equal(2, actual.Length);

        Assert.Equal("payment_initiation", actual[0].Type);
        Assert.Equal(["initiate", "status"], actual[0].Actions);
        Assert.Equal(["https://api.bank.example/payments"], actual[0].Locations);
        Assert.Equal("EUR", actual[0].Json["instructedAmount"]?["currency"]?.GetValue<string>());
        Assert.Equal("500.00", actual[0].Json["instructedAmount"]?["amount"]?.GetValue<string>());
        Assert.Equal("Merchant A", actual[0].Json["creditorName"]?.GetValue<string>());

        Assert.Equal("account_information", actual[1].Type);
        Assert.Equal("acct-001", actual[1].Identifier);
    }

    private static JsonWebToken CreateToken()
    {
        var issuedAt = TimeProvider.System.GetUtcNow();
        return new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                // Signing keys are resolved per issuer, so verification needs an 'iss'; the resolver here
                // returns the key whatever its value.
                Issuer = "https://issuer.example.com",
                IssuedAt = issuedAt,
                NotBefore = issuedAt,
                ExpiresAt = issuedAt + TimeSpan.FromHours(1),
            },
        };
    }

    private static async Task<JsonWebToken> SignEncryptAndValidate(JsonWebToken token)
    {
        var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
        var jwt = await creator.IssueAsync(token, SigningKey, encryptionKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveTokenDecryptionKeys = _ => new[] { encryptionKey }.ToAsyncEnumerable(),
            ResolveIssuerSigningKeys = _ => new[] { SigningKey }.ToAsyncEnumerable(),
            Options = ValidationOptions.ValidateIssuer | ValidationOptions.ValidateAudience
        };

        var validatorResult = await validator.ValidateAsync(jwt, parameters);
        if (!validatorResult.TryGetSuccess(out var result))
        {
            var error = validatorResult.Match<string>(_ => "Success?", err => $"{err.Error}: {err.ErrorDescription}");
            Assert.Fail($"Validation failed: {error}");
        }
        return result;
    }
}
