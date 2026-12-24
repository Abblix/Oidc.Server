// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using System;
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.AuthorizationDetails;

// Runs the shipped dispatch: a stub returns what it was given and would hide a composite reshaping entries
public class GrantedRevalidationTests
{
    private const string ClientId = "client-1";
    private const string PaymentType = "payment_initiation";

    // The RFC 9396 section 2 worked example, parsed from text so it carries what a real entry does
    private const string WorkedExample =
        """
        [{
          "type": "payment_initiation",
          "actions": ["initiate", "status", "cancel"],
          "locations": ["https://example.com/payments"],
          "instructedAmount": { "currency": "EUR", "amount": "123.50" },
          "creditorName": "Merchant A",
          "creditorAccount": { "iban": "DE02100100109307118603" },
          "remittanceInformationUnstructured": "Ref Number Merchant"
        }]
        """;

    private static JsonArray RequestedAsInTheExample() => JsonNode.Parse(WorkedExample)!.AsArray();

    [Fact]
    public async Task TheValidatorsAreHandedTheRequestedEntries()
    {
        var policy = PolicyWith<RequiringTheRequestValidator>();

        Assert.Null(await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId),
            TestContext.Current.CancellationToken));
        Assert.NotNull(await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), null, new ClientInfo(ClientId), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AValidatorThatChangesNothing_IsNotARefusal()
    {
        var policy = PolicyWith<PassThroughValidator>();

        Assert.Null(await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId), TestContext.Current.CancellationToken));
    }

    // Deserialise, validate, return a fresh entry is a natural validator, and comparing as text would refuse it
    [Fact]
    public async Task AValidatorThatOnlyReordersMembers_IsNotARefusal()
    {
        var policy = PolicyWith<ReorderingValidator>();

        Assert.Null(await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AValidatorThatRewritesWhatItReturns_IsARefusal()
    {
        var policy = PolicyWith<CappingValidator>();

        var refusal = await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId), TestContext.Current.CancellationToken);

        Assert.NotNull(refusal);
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, refusal.Value.Error.Error);
    }

    // IAuthorizationDetailsPolicy is public and registered with TryAdd, so a host may supply such a dispatch
    [Fact]
    public async Task ADispatchThatEditsInPlaceAndAnswersAnEmptySet_IsARefusal()
    {
        IAuthorizationDetailsPolicy policy = new InPlaceEditingPolicy();

        var refusal = await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId), TestContext.Current.CancellationToken);

        Assert.NotNull(refusal);
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, refusal.Value.Error.Error);
    }

    // The answer equals what is stored, so only the array the policy was handed shows the edit
    [Fact]
    public async Task ADispatchThatEditsInPlaceAndAnswersACopyOfWhatItWasGiven_IsARefusal()
    {
        IAuthorizationDetailsPolicy policy = new EditingInPlaceAndAnsweringTheOriginalPolicy();

        var refusal = await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId), TestContext.Current.CancellationToken);

        Assert.NotNull(refusal);
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, refusal.Value.Error.Error);
    }

    // Removing an entry is how a validator refuses, so the answer is read even when the input is untouched
    [Fact]
    public async Task ADispatchThatRemovesEveryEntry_IsARefusal()
    {
        IAuthorizationDetailsPolicy policy = new EmptyingPolicy();

        var refusal = await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId), TestContext.Current.CancellationToken);

        Assert.NotNull(refusal);
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, refusal.Value.Error.Error);
    }

    [Fact]
    public async Task AGrant_IsRevalidatedAtTheTenantItIsSpentAt()
    {
        var policy = PolicyWith<ServedTenantOnlyValidator>();

        Assert.Null(await policy.RefuseAsync(
            SingleIssuer.Tenant, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId),
            TestContext.Current.CancellationToken));
        Assert.NotNull(await policy.RefuseAsync(
            new TenantDefinition { Id = "globex", Issuer = new Uri("https://globex.example.com") }, GrantWith(WorkedExample), RequestedAsInTheExample(), new ClientInfo(ClientId),
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AnEntryRepeatingANestedMember_IsComparedLikeAnyOther()
    {
        const string wire =
            """[{"type":"payment_initiation","instructedAmount":{"amount":"123.50"},"extra":{"key":1,"key":2}}]""";
        var requested = JsonNode.Parse(wire)!.AsArray();

        Assert.Null(await PolicyWith<PassThroughValidator>().RefuseAsync(
            SingleIssuer.Tenant, GrantWith(wire), requested, new ClientInfo(ClientId), TestContext.Current.CancellationToken));

        Assert.NotNull(await PolicyWith<CappingValidator>().RefuseAsync(
            SingleIssuer.Tenant, GrantWith(wire), requested, new ClientInfo(ClientId), TestContext.Current.CancellationToken));
        Assert.NotNull(await PolicyWith<CollapsingValidator>().RefuseAsync(
            SingleIssuer.Tenant, GrantWith(wire), requested, new ClientInfo(ClientId), TestContext.Current.CancellationToken));
    }

    private static IAuthorizationDetailsPolicy PolicyWith<TValidator>()
        where TValidator : class, IAuthorizationDetailValidator
    {
        var services = new ServiceCollection();
        services.AddRichAuthorizationRequests();
        services.AddAuthorizationDetailValidator<TValidator>(PaymentType);
        return services.BuildServiceProvider().GetRequiredService<IAuthorizationDetailsPolicy>();
    }

    private static AuthorizedGrant GrantWith(string wire)
        => new(
            new AuthSession("user", "session", DateTimeOffset.UnixEpoch, "test"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null)
            {
                AuthorizationDetails = (JsonArray)JsonNode.Parse(wire)!,
            });

    private sealed class PassThroughValidator : IAuthorizationDetailValidator
    {
        public string Type => PaymentType;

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

    private sealed class RequiringTheRequestValidator : IAuthorizationDetailValidator
    {
        public string Type => PaymentType;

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
            => Task.FromResult<Result<AuthorizationDetail, OidcError>>(
                requested.Count > 0
                    ? detail
                    : new OidcError(ErrorCodes.InvalidAuthorizationDetails, "nothing was requested"));
    }

    private sealed class ReorderingValidator : IAuthorizationDetailValidator
    {
        public string Type => PaymentType;

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
        {
            var sorted = new JsonObject();
            var names = detail.Json.Select(member => member.Key).Order(StringComparer.Ordinal).ToArray();
            foreach (var name in names)
                sorted[name] = detail.Json[name]!.DeepClone();

            return Task.FromResult<Result<AuthorizationDetail, OidcError>>(new AuthorizationDetail(sorted));
        }

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class CappingValidator : IAuthorizationDetailValidator
    {
        public string Type => PaymentType;

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
        {
            var capped = (JsonObject)detail.Json.DeepClone();
            capped["instructedAmount"]!["amount"] = "100.00";

            return Task.FromResult<Result<AuthorizationDetail, OidcError>>(new AuthorizationDetail(capped));
        }

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class CollapsingValidator : IAuthorizationDetailValidator
    {
        public string Type => PaymentType;

        public Task<Result<AuthorizationDetail, OidcError>> ValidateAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail, ClientInfo client, CancellationToken token)
        {
            var collapsed = (JsonObject)detail.Json.DeepClone();
            collapsed["extra"] = new JsonObject { ["key"] = 2 };

            return Task.FromResult<Result<AuthorizationDetail, OidcError>>(new AuthorizationDetail(collapsed));
        }

        public Task<Result<AuthorizationDetail, OidcError>> ValidateGrantedAsync(
            TenantDefinition tenant,
            AuthorizationDetail detail,
            IReadOnlyList<AuthorizationDetail> requested,
            ClientInfo client,
            CancellationToken token)
            => ValidateAsync(tenant, detail, client, token);
    }

    private sealed class InPlaceEditingPolicy : IAuthorizationDetailsPolicy
    {
        public Task<Result<JsonArray, OidcError>> ApplyAsync(
            TenantDefinition tenant,
            JsonArray? raw, ClientInfo client, CancellationToken token)
        {
            if (raw?[0] is JsonObject entry)
                entry["instructedAmount"]!["amount"] = "100.00";

            return Task.FromResult<Result<JsonArray, OidcError>>(new JsonArray());
        }

        public Task<Result<JsonArray, OidcError>> ApplyGrantedAsync(
            TenantDefinition tenant,
            JsonArray? granted,
            JsonArray? requested,
            ClientInfo client,
            CancellationToken token)
            => ApplyAsync(tenant, granted, client, token);
    }

    private sealed class EmptyingPolicy : IAuthorizationDetailsPolicy
    {
        public Task<Result<JsonArray, OidcError>> ApplyAsync(
            TenantDefinition tenant,
            JsonArray? raw, ClientInfo client, CancellationToken token)
            => Task.FromResult<Result<JsonArray, OidcError>>(new JsonArray());

        public Task<Result<JsonArray, OidcError>> ApplyGrantedAsync(
            TenantDefinition tenant,
            JsonArray? granted,
            JsonArray? requested,
            ClientInfo client,
            CancellationToken token)
            => ApplyAsync(tenant, granted, client, token);
    }

    private sealed class EditingInPlaceAndAnsweringTheOriginalPolicy : IAuthorizationDetailsPolicy
    {
        public Task<Result<JsonArray, OidcError>> ApplyAsync(
            TenantDefinition tenant,
            JsonArray? raw, ClientInfo client, CancellationToken token)
        {
            var asGiven = (JsonArray)raw!.DeepClone();

            if (raw[0] is JsonObject entry)
                entry["instructedAmount"]!["amount"] = "100.00";

            return Task.FromResult<Result<JsonArray, OidcError>>(asGiven);
        }

        public Task<Result<JsonArray, OidcError>> ApplyGrantedAsync(
            TenantDefinition tenant,
            JsonArray? granted,
            JsonArray? requested,
            ClientInfo client,
            CancellationToken token)
            => ApplyAsync(tenant, granted, client, token);
    }
}
