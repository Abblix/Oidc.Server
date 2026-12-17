// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Endpoints.Token;

/// <summary>
/// The processor the token endpoint's caller hands requests to: the registered <see cref="ITokenRequestProcessor"/>
/// issues the tokens, and this class spends what the request redeems once they are issued - an authorization code
/// (refusing a reused one and revoking what it issued), a device code, a backchannel authentication request or a JWT
/// bearer assertion.
/// </summary>
/// <remarks>
/// The spending is owned here, by the caller's composition (<see cref="TokenHandler"/> and the push completion are
/// built over it, under <see cref="ServiceKey"/>), and not by decorators of the registered processor, so a host that registers its own <see cref="ITokenRequestProcessor"/>
/// before or after <c>AddOidcServices</c> issues tokens its own way and still has every credential spent.
/// </remarks>
internal sealed class RedeemingTokenRequestProcessor(
	ITokenRequestProcessor issuer,
	ITokenRegistry tokenRegistry,
	IAuthorizationCodeService authorizationCodeService,
	GrantRevocation grantRevocation,
	TimeProvider clock) : ITokenRequestProcessor
{
	/// <summary>
	/// The key this processor is registered under, apart from the <see cref="ITokenRequestProcessor"/> a host registers.
	/// </summary>
	public const string ServiceKey = "Abblix.Oidc.Server.Endpoints.Token.RedeemingTokenRequestProcessor";

	private static readonly Dependency Issuing = Dependency.Override<ITokenRequestProcessor>(
		provider => provider.GetRequiredKeyedService<ITokenRequestProcessor>(ServiceKey));

	/// <summary>
	/// Builds a caller of <see cref="ITokenRequestProcessor"/> over this processor, with the telemetry registered
	/// around it, in place of the processor its constructor would be handed.
	/// </summary>
	public static T CreateCaller<T>(IServiceProvider provider) where T : class
		=> provider.CreateService<T>(Issuing);

	private readonly ITokenRequestProcessor _processor = new SingleUseRedemptionDecorator(
		new AuthorizationCodeReusePreventingDecorator(
			issuer, tokenRegistry, authorizationCodeService, grantRevocation, clock));

	/// <inheritdoc />
	public Task<Result<TokenIssued, OidcError>> ProcessAsync(TenantDefinition tenant, ValidTokenRequest request)
		=> _processor.ProcessAsync(tenant, request);
}
