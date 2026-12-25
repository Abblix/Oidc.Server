// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Utils;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.AuthorizationDetails;

public class AuthorizationDetailsPolicyTests
{
    private static readonly ClientInfo TestClient = new("test-client");

    [Fact]
    public void Composite_resolves_with_zero_per_type_validators_registered()
    {
        var sp = BuildProvider();

        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();

        Assert.NotNull(composite);
    }

    [Fact]
    public async Task Unknown_type_yields_invalid_authorization_details_failure()
    {
        var sp = BuildProvider();
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
        Assert.Contains("payment_initiation", error.ErrorDescription);
        Assert.Contains("unknown", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Missing_type_member_yields_failure()
    {
        var sp = BuildProvider();
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        // RFC 9396 section 2: the 'type' member is required. Entry without it must reject.
        var raw = new JsonArray(new JsonObject());

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
        Assert.Contains("type", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // RFC 9396 section 2 defines entries as objects; dropping one would authorize the request without its grant
    [Theory]
    [InlineData("payment_initiation")]
    [InlineData(7)]
    public async Task Entries_that_are_not_objects_yield_failure(object element)
    {
        var sp = BuildProvider();
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = new JsonArray(JsonValue.Create(element));

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
    }

    // Asserts the refusal, not just no exception: quietly dropping the entry would not throw either
    [Theory]
    [InlineData(123)]
    [InlineData(true)]
    public async Task Type_member_of_the_wrong_json_type_yields_failure(object value)
    {
        var sp = BuildProvider();
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = new JsonArray(new JsonObject { ["type"] = JsonValue.Create(value) });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
        Assert.Contains("type", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // RFC 8259 section 4: receivers of an object whose names repeat differ in the value they read for it
    [Theory]
    [InlineData("""{"k":1,"k":2}""", false)]
    [InlineData("""{"k":1,"\u006b":1}""", false)]
    [InlineData("""[{"k":1,"k":2}]""", false)]
    [InlineData("""{"m":[[{"n":{"k":1,"k":2}}]]}""", false)]
    [InlineData("""[{"k":1},{"k":{"k":1,"K":2}}]""", true)]
    public async Task An_entry_names_each_member_of_an_object_once_at_any_depth(string value, bool accepted)
    {
        var sp = BuildProvider(registerValidators: services =>
            services.AddAuthorizationDetailValidator<StubValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = JsonNode.Parse($$"""[{"type":"payment_initiation","n":{{value}}}]""")!.AsArray();

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.Equal(accepted, !result.TryGetFailure(out var error));
        Assert.Equal(accepted ? null : ErrorCodes.InvalidAuthorizationDetails, error?.Error);
    }

    // JsonElement.DeepEquals, which compares a grant with what was approved, reads an exponent into an int
    [Theory]
    [InlineData("1e2147483647", true)]
    [InlineData("1E+2147483647", true)]
    [InlineData("1e-2147483648", true)]
    [InlineData("1e2147483648", false)]
    [InlineData("1E+2147483648", false)]
    [InlineData("1e-2147483649", false)]
    public async Task A_number_is_accepted_while_its_exponent_is_an_int(string number, bool accepted)
    {
        var sp = BuildProvider(registerValidators: services =>
            services.AddAuthorizationDetailValidator<StubValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = JsonNode.Parse($$"""[{"type":"payment_initiation","n":[{"k":{{number}}}]}]""")!.AsArray();

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.Equal(accepted, !result.TryGetFailure(out var error));
        Assert.Equal(accepted ? null : ErrorCodes.InvalidAuthorizationDetails, error?.Error);
    }

    [Fact]
    public async Task Single_validator_dispatched_by_type_returns_validated_detail()
    {
        var sp = BuildProvider(registerValidators: services =>
            services.AddAuthorizationDetailValidator<StubValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = new JsonArray(new JsonObject
        {
            ["type"] = "payment_initiation",
            ["actions"] = new JsonArray("initiate"),
        });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated));
        Assert.NotNull(validated);
        var entry = Assert.Single(validated);
        Assert.Equal("payment_initiation", entry!["type"]!.GetValue<string>());
    }

    [Fact]
    public async Task Multiple_validators_dispatched_in_order_on_success()
    {
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<PaymentValidator>("payment_initiation")
            .AddAuthorizationDetailValidator<AccountValidator>("account_information"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation" },
            new JsonObject { ["type"] = "account_information" });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated));
        Assert.NotNull(validated);
        Assert.Equal(2, validated.Count);
        Assert.Equal("payment_initiation", validated[0]!["type"]!.GetValue<string>());
        Assert.Equal("account_information", validated[1]!["type"]!.GetValue<string>());
    }

    [Fact]
    public async Task Per_type_validator_failure_propagates_through_composite()
    {
        var sp = BuildProvider(registerValidators: services =>
            services.AddAuthorizationDetailValidator<RejectingValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(RejectingValidator.Reason, error.ErrorDescription);
    }

    [Fact]
    public async Task First_failure_short_circuits_remaining_validation()
    {
        var counter = new InvocationCounter();
        var sp = BuildProvider(registerValidators: services =>
        {
            services.AddSingleton(counter);
            services
                .AddAuthorizationDetailValidator<RejectingValidator>("payment_initiation")
                .AddAuthorizationDetailValidator<CountingValidator>("account_information");
        });
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation" },
            new JsonObject { ["type"] = "account_information" });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out _));
        Assert.Equal(0, counter.Count);
    }

    [Fact]
    public async Task Lookup_resolves_in_constant_time_by_type_key()
    {
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<PaymentValidator>("payment_initiation")
            .AddAuthorizationDetailValidator<AccountValidator>("account_information")
            .AddAuthorizationDetailValidator<StubValidator>("consent"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var raw = new JsonArray(
            new JsonObject { ["type"] = "consent" },
            new JsonObject { ["type"] = "payment_initiation" },
            new JsonObject { ["type"] = "account_information" });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated));
        Assert.NotNull(validated);
        Assert.Equal(
            ["consent", "payment_initiation", "account_information"],
            validated.Select(node => node!["type"]!.GetValue<string>()).ToArray());
    }

    [Fact]
    public async Task ApplyAsync_returns_an_empty_set_when_raw_is_null_or_empty()
    {
        var sp = BuildProvider();
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();

        var resultNull = await composite.ApplyAsync(SingleIssuer.Tenant, null, TestClient, TestContext.Current.CancellationToken);
        Assert.True(resultNull.TryGetSuccess(out var validatedNull));
        Assert.Empty(validatedNull);

        var resultEmpty = await composite.ApplyAsync(SingleIssuer.Tenant, new JsonArray(), TestClient, TestContext.Current.CancellationToken);
        Assert.True(resultEmpty.TryGetSuccess(out var validatedEmpty));
        Assert.Empty(validatedEmpty);
    }

    [Fact]
    public async Task ApplyAsync_rejects_when_client_allowlist_is_empty()
    {
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<PaymentValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var client = new ClientInfo("c") { AuthorizationDetailsTypes = [] };
        var raw = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, client, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
        Assert.Contains("not permitted", error.ErrorDescription);
    }

    [Fact]
    public async Task ApplyAsync_rejects_type_not_in_client_allowlist()
    {
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<PaymentValidator>("payment_initiation")
            .AddAuthorizationDetailValidator<AccountValidator>("account_information"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var client = new ClientInfo("c") { AuthorizationDetailsTypes = ["account_information"] };
        var raw = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, client, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
        Assert.Contains("payment_initiation", error.ErrorDescription);
    }

    [Fact]
    public async Task ApplyAsync_null_allowlist_skips_per_client_check_and_dispatches()
    {
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<PaymentValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var client = new ClientInfo("c") { AuthorizationDetailsTypes = null };
        var raw = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, client, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated));
        Assert.NotNull(validated);
        Assert.Equal(raw.ToJsonString(), validated.ToJsonString());
    }

    // RFC 9396 section 7.1: a per-type validator may narrow or normalise its own entry; dropping entries
    // and capping across the whole list belong to the consent layer

    [Fact]
    public async Task Scenario1_consent_slider_narrows_amount_from_500_to_200()
    {
        // Without narrowing, the server would have to over-grant 500 or reject the whole request
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<NarrowToTwoHundredValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        const string inputWire =
            """[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"500.00"}}]""";
        var raw = (JsonArray)JsonNode.Parse(inputWire)!;

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated));
        Assert.NotNull(validated);
        var wire = validated.ToJsonString();
        Assert.Contains("\"amount\":\"200.00\"", wire);
        Assert.DoesNotContain("500.00", wire);
    }

    [Fact]
    public async Task Scenario2_client_tier_cap_narrows_5000_to_1000_when_request_exceeds_limit()
    {
        // The client does not know its tier limit, so a rejection would give it nothing to retry with
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<TierCap1000Validator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        const string inputWire =
            """[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"5000.00"}}]""";
        var raw = (JsonArray)JsonNode.Parse(inputWire)!;

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated));
        var wire = validated.ToJsonString();
        Assert.Contains("\"amount\":\"1000.00\"", wire);
        Assert.DoesNotContain("5000.00", wire);
    }

    [Fact]
    public async Task Scenario4_canonicalisation_dedupes_and_lowercases_actions()
    {
        // Normalising mixed-case duplicates spares the resource server several spellings of one action
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<CanonicalisingActionsValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        const string inputWire =
            """[{"type":"payment_initiation","actions":["initiate","Initiate","INITIATE"]}]""";
        var raw = (JsonArray)JsonNode.Parse(inputWire)!;

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated));
        var wire = validated.ToJsonString();
        // RFC 9396 section 2.2 makes actions an array, so one action stays an array, unlike the single-or-array
        // form of JWT aud (RFC 7519 section 4.1.3)
        Assert.Contains("\"actions\":[\"initiate\"]", wire);
    }

    [Fact]
    public async Task ApplyAsync_forwards_byte_exact_when_dispatch_succeeds()
    {
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<PaymentValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        const string wire = """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"}}]""";
        var raw = (JsonArray)JsonNode.Parse(wire)!;

        var result = await composite.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated));
        Assert.NotNull(validated);
        Assert.Equal(wire, validated.ToJsonString());
    }

    [Fact]
    public async Task ApplyGrantedAsync_uses_the_overridden_granted_phase()
    {
        // RFC 9396 section 7.1 enrichment: the same entry that must be refused from a client is the one the
        // consent decision produces, so the two phases have to be able to disagree.
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<EnrichableAccountValidator>("account_information"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var enriched = new JsonArray(new JsonObject
        {
            ["type"] = "account_information",
            ["access"] = new JsonObject
            {
                ["accounts"] = new JsonArray(new JsonObject { ["iban"] = "DE2310010010123456789" }),
            },
        });

        var asRequest = await composite.ApplyAsync(
            SingleIssuer.Tenant,
            (JsonArray)enriched.DeepClone(), TestClient, TestContext.Current.CancellationToken);
        var asGranted = await composite.ApplyGrantedAsync(
            SingleIssuer.Tenant,
            enriched, null, TestClient, TestContext.Current.CancellationToken);

        Assert.True(asRequest.TryGetFailure(out _));
        Assert.True(asGranted.TryGetSuccess(out var validated));
        Assert.NotNull(validated);
    }

    [Theory]
    [InlineData("allowlist")]
    [InlineData("empty-allowlist")]
    [InlineData("unknown-type")]
    [InlineData("missing-type")]
    [InlineData("not-an-object")]
    public async Task ApplyGrantedAsync_keeps_every_check_outside_the_per_type_question(string shape)
    {
        // The granted phase changes one question only: the client's allowed types, a registered validator
        // and the entry's shape still bind
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<PaymentValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();

        var (client, granted, expected) = shape switch
        {
            "allowlist" => (
                new ClientInfo("c") { AuthorizationDetailsTypes = ["account_information"] },
                new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
                "payment_initiation"),
            "empty-allowlist" => (
                new ClientInfo("c") { AuthorizationDetailsTypes = [] },
                new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
                "not permitted"),
            "unknown-type" => (
                new ClientInfo("c"),
                new JsonArray(new JsonObject { ["type"] = "never_registered" }),
                "unknown"),
            "missing-type" => (
                new ClientInfo("c"),
                new JsonArray(new JsonObject { ["amount"] = "999999" }),
                "type"),
            "not-an-object" => (
                new ClientInfo("c"),
                new JsonArray(JsonValue.Create("payment_initiation")),
                "JSON object"),
            _ => throw new ArgumentOutOfRangeException(nameof(shape), shape, "unhandled shape"),
        };

        var result = await composite.ApplyGrantedAsync(
            SingleIssuer.Tenant,
            granted, granted, client, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
        Assert.Contains(expected, error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // RFC 9396 section 6.1 leaves comparing a granted entry with the requested ones to the type
    [Fact]
    public async Task ApplyGrantedAsync_hands_each_validator_the_requested_entries_of_its_type()
    {
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<RecordingValidator>("payment_initiation")
            .AddAuthorizationDetailValidator<EnrichableAccountValidator>("account_information"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var recording = (RecordingValidator)sp.GetRequiredKeyedService<IAuthorizationDetailValidator>(
            "payment_initiation");

        var requested = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "200" },
            new JsonObject { ["type"] = "account_information", ["access"] = new JsonObject() },
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "50" });
        var granted = new JsonArray(new JsonObject { ["type"] = "payment_initiation", ["amount"] = "100" });

        var result = await composite.ApplyGrantedAsync(
            SingleIssuer.Tenant,
            granted, requested, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(["200", "50"], recording.Requested.Select(entry => entry.Json["amount"]!.GetValue<string>()));
    }

    [Fact]
    public async Task ApplyGrantedAsync_still_applies_the_rules_the_type_did_not_exempt()
    {
        // An enrichable type exempts the field the server fills in, and nothing else. Its other rules
        // hold against a consent decision exactly as they hold against a client.
        var sp = BuildProvider(registerValidators: services => services
            .AddAuthorizationDetailValidator<EnrichableAccountValidator>("account_information"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        var granted = new JsonArray(new JsonObject { ["type"] = "account_information" });

        var result = await composite.ApplyGrantedAsync(
            SingleIssuer.Tenant,
            granted, granted, TestClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("access is required", error.ErrorDescription);
    }

    [Fact]
    public async Task EachValidator_IsAskedAtTheTenantThePolicyIsHanded()
    {
        var sp = BuildProvider(registerValidators: services =>
            services.AddAuthorizationDetailValidator<ServedTenantOnlyValidator>("payment_initiation"));
        var composite = sp.GetRequiredService<IAuthorizationDetailsPolicy>();
        static JsonArray Raw() => new(new JsonObject { ["type"] = "payment_initiation" });

        var requested = await composite.ApplyAsync(SingleIssuer.Tenant, Raw(), TestClient, TestContext.Current.CancellationToken);
        var granted = await composite.ApplyGrantedAsync(
            SingleIssuer.Tenant, Raw(), Raw(), TestClient, TestContext.Current.CancellationToken);

        Assert.True(requested.TryGetSuccess(out _));
        Assert.True(granted.TryGetSuccess(out _));

        // A validator ignoring its tenant would pass both acceptances above, so another tenant must be refused
        var elsewhere = await composite.ApplyAsync(new TenantDefinition { Id = "globex", Issuer = new Uri("https://globex.example.com") }, Raw(), TestClient, TestContext.Current.CancellationToken);
        Assert.True(elsewhere.TryGetFailure(out _));
    }

    [Fact]
    public async Task TheSharedPolicyStandIn_RefusesAtATenantTheTestsDoNotServe()
    {
        var raw = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var stub = StubAuthorizationDetailsPolicy.Accepting;

        Assert.True((await stub.ApplyAsync(SingleIssuer.Tenant, raw, TestClient, TestContext.Current.CancellationToken))
            .TryGetSuccess(out _));
        Assert.True((await stub.ApplyAsync(
                new TenantDefinition { Id = "globex", Issuer = new Uri("https://globex.example.com") },
                raw, TestClient, TestContext.Current.CancellationToken))
            .TryGetFailure(out _));
    }

    private static ServiceProvider BuildProvider(Action<IServiceCollection>? registerValidators = null)
    {
        var services = new ServiceCollection();
        services.AddRichAuthorizationRequests();
        registerValidators?.Invoke(services);
        return services.BuildServiceProvider();
    }

    private sealed class StubValidator(string? type = null) : IAuthorizationDetailValidator
    {
        public string Type => type ?? "payment_initiation";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
            => Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class PaymentValidator : IAuthorizationDetailValidator
    {
        public string Type => "payment_initiation";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
            => Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class AccountValidator : IAuthorizationDetailValidator
    {
        public string Type => "account_information";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
            => Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class RejectingValidator : IAuthorizationDetailValidator
    {
        public const string Reason = "stub rejection from RejectingValidator";

        public string Type => "payment_initiation";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
            => Task.FromResult<Result<AuthorizationDetail, OidcError>>(
                new OidcError(ErrorCodes.InvalidAuthorizationDetails, Reason));

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    // The shape of RFC 9396 section 7.1 Figures 16 and 17: the client sends placeholders, the server fills them in
    private sealed class EnrichableAccountValidator : IAuthorizationDetailValidator
    {
        public string Type => "account_information";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
            => Task.FromResult(
                detail.Json["access"]?["accounts"] is JsonArray { Count: > 0 }
                    ? Refuse("access.accounts is chosen by the end-user, so a request must leave it empty")
                    : SharedRules(detail));

        // Only the enrichable field is exempt here. Everything else the type refuses, it refuses in
        // both phases: a consent decision that crossed the browser is not more trusted than a client.
        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => Task.FromResult(SharedRules(detail));

        private static Result<AuthorizationDetail, OidcError> SharedRules(AuthorizationDetail detail)
            => detail.Json["access"] is JsonObject
                ? detail
                : Refuse("access is required for account_information");

        private static Result<AuthorizationDetail, OidcError> Refuse(string description)
            => new OidcError(ErrorCodes.InvalidAuthorizationDetails, description);
    }

    private sealed class RecordingValidator : IAuthorizationDetailValidator
    {
        public IReadOnlyList<AuthorizationDetail> Requested { get; private set; } = [];

        public string Type => "payment_initiation";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
            => Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
        {
            Requested = requested;
            return ValidateAsync(tenant, detail, client, token);
        }
    }

    private sealed class InvocationCounter
    {
        public int Count { get; private set; }
        public void Increment() => Count++;
    }

    private sealed class NarrowToTwoHundredValidator : IAuthorizationDetailValidator
    {
        public string Type => "payment_initiation";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
        {
            if (detail.Json["instructedAmount"] is JsonObject amount)
                amount["amount"] = "200.00";
            return Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);
        }

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class TierCap1000Validator : IAuthorizationDetailValidator
    {
        public string Type => "payment_initiation";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
        {
            if (detail.Json["instructedAmount"] is JsonObject amount
                && amount["amount"]?.GetValue<string>() is { } amountStr
                && decimal.TryParse(amountStr, System.Globalization.NumberStyles.Any,
                    System.Globalization.CultureInfo.InvariantCulture, out var value)
                && value > 1000m)
            {
                amount["amount"] = "1000.00";
            }
            return Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);
        }

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class CanonicalisingActionsValidator : IAuthorizationDetailValidator
    {
        public string Type => "payment_initiation";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
        {
            if (detail.Actions is { } actions)
            {
                detail.Actions = actions
                    .Select(a => a.ToLowerInvariant())
                    .Distinct(StringComparer.Ordinal)
                    .ToArray();
            }
            return Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);
        }

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class CountingValidator(InvocationCounter counter) : IAuthorizationDetailValidator
    {
        public string Type => "account_information";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            ClientInfo client,
            CancellationToken token)
        {
            counter.Increment();
            return Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);
        }

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    [Fact]
    public async Task BuildConsentDescriptorAsync_default_implementation_returns_null()
    {
        IAuthorizationDetailValidator validator = new StubValidator();
        var detail = new AuthorizationDetail(new JsonObject()) { Type = "payment_initiation" };

        var descriptor = await validator.BuildConsentDescriptorAsync(SingleIssuer.Tenant, detail, TestClient, TestContext.Current.CancellationToken);

        Assert.Null(descriptor);
    }

    [Fact]
    public async Task BuildConsentDescriptorAsync_override_returns_descriptor_with_title_and_summary()
    {
        IAuthorizationDetailValidator validator = new DescribingValidator();
        var detail = new AuthorizationDetail(new JsonObject()) { Type = "payment_initiation" };

        var descriptor = await validator.BuildConsentDescriptorAsync(SingleIssuer.Tenant, detail, TestClient, TestContext.Current.CancellationToken);

        Assert.NotNull(descriptor);
        Assert.Equal("Payment transfer", descriptor.Title);
        Assert.Equal("Transfer 500 EUR to IBAN DE02 ...", descriptor.Summary);
        Assert.NotNull(descriptor.Details);
        Assert.Contains(descriptor.Details,
            kv => kv.Key == "Amount" && kv.Value == "500.00 EUR");
    }

    private sealed class DescribingValidator : IAuthorizationDetailValidator
    {
        public string Type => "payment_initiation";

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
            => Task.FromResult<Result<AuthorizationDetail, OidcError>>(detail);

        public Task<AuthorizationDetailDescriptor?> BuildConsentDescriptorAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken cancellationToken)
            => Task.FromResult<AuthorizationDetailDescriptor?>(new AuthorizationDetailDescriptor(
                Title: "Payment transfer",
                Summary: "Transfer 500 EUR to IBAN DE02 ...",
                Details:
                [
                    new KeyValuePair<string, string>("Amount", "500.00 EUR"),
                    new KeyValuePair<string, string>("Beneficiary IBAN", "DE02 ..."),
                ]));

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }
}
