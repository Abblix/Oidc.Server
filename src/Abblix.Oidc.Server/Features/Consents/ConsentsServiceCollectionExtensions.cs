// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Consents;

/// <summary>
/// Registers how end-user consent is obtained.
/// </summary>
public static class ConsentsServiceCollectionExtensions
{
	/// <summary>
	/// Grants every client everything it asks for, so no end user is ever asked for consent.
	/// </summary>
	/// <param name="services">The <see cref="IServiceCollection"/> to register the consent provider in.</param>
	/// <returns>The <see cref="IServiceCollection"/> so that additional calls can be chained.</returns>
	/// <remarks>
	/// It suits only a deployment whose every client is its own. With it, <c>prompt=none</c> never answers
	/// <c>consent_required</c> and <c>prompt=consent</c> never shows a consent page, so the end user cannot refuse
	/// what a client asks for (OpenID Connect Core 1.0, section 3.1.2.4). A server without this call and without a consent
	/// provider of the host behaves the same and warns of it at startup, so the call states that this is the choice.
	/// A host serving clients it does not own registers its own <see cref="IUserConsentsProvider"/> instead, which
	/// wins over this call whichever comes first when registered with an <c>Add*</c> method. A <c>TryAdd*</c>
	/// registration after this call or after the server is skipped. A provider of the host that wraps the default one
	/// counts as the host's own.
	/// </remarks>
	public static IServiceCollection AddConsentGrantedForEveryClient(this IServiceCollection services)
	{
		services.TryAddSingleton<IUserConsentsProvider, NullConsentService>();
		return services.Configure<ConsentProviderChoice>(choice => choice.GrantedForEveryClient = true);
	}

	/// <summary>
	/// Registers the consent provider in effect until the host chooses one, and the startup warning that it has not.
	/// </summary>
	internal static IServiceCollection AddDefaultConsentProvider(this IServiceCollection services)
	{
		var hostRegistered = services.Any(IsConsentsProvider);
		services.TryAddSingleton<IUserConsentsProvider, NullConsentService>();
		services.Decorate<IUserConsentsProvider, PromptConsentDecorator>();
		if (hostRegistered)
			return services;

		// The container resolves the last registration, so a later one of the host is its choice
		var byDefault = services.Last(IsConsentsProvider);
		return services.AddSingleton<IValidateOptions<OidcOptions>>(provider => new ConsentProviderCheck(
			provider.GetRequiredService<ILogger<ConsentProviderCheck>>(),
			chosen: services.LastOrDefault(IsConsentsProvider) != byDefault ||
			        provider.GetRequiredService<IOptions<ConsentProviderChoice>>().Value.GrantedForEveryClient));
	}

	private static bool IsConsentsProvider(ServiceDescriptor descriptor)
		=> descriptor is { IsKeyedService: false } && descriptor.ServiceType == typeof(IUserConsentsProvider);

	/// <summary>
	/// What the host stated about consent without registering a provider.
	/// </summary>
	private sealed class ConsentProviderChoice
	{
		/// <summary>
		/// Whether the host called <see cref="AddConsentGrantedForEveryClient"/>.
		/// </summary>
		public bool GrantedForEveryClient { get; set; }
	}
}
