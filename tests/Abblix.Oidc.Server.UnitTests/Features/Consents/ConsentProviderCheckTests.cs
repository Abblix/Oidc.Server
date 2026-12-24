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
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Consents;

/// <summary>
/// A host that chose nothing about consent is warned of it once at startup, and a host that chose is not.
/// </summary>
public class ConsentProviderCheckTests
{
	private const string Server = "server";
	private const string HostProvider = "host provider";
	private const string HostProviderReplacing = "host provider replacing";
	private const string HostProviderIfNone = "host provider if none";
	private const string KeyedHostProvider = "keyed host provider";
	private const string GrantEverything = "grant everything";

	private readonly RecordingLoggerFactory _log = new();
	private readonly IUserConsentsProvider _hostProvider = Mock.Of<IUserConsentsProvider>();

	private ServiceProvider Build(string[] steps)
	{
		var services = new ServiceCollection();
		services.AddLogging();
		services.AddSingleton<ILoggerFactory>(_log);
		services.AddDistributedMemoryCache();
		foreach (var step in steps)
		{
			switch (step)
			{
				case Server:
					services.AddOidcCore(options =>
					{
						options.Issuer = TestConstants.DefaultIssuer.OriginalString;
						options.SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)];
					});
					break;

				case HostProvider:
					services.AddSingleton(_hostProvider);
					break;

				case HostProviderReplacing:
					services.Replace(ServiceDescriptor.Singleton(_hostProvider));
					break;

				case HostProviderIfNone:
					services.TryAddSingleton(_hostProvider);
					break;

				case KeyedHostProvider:
					services.AddKeyedSingleton(KeyedHostProvider, _hostProvider);
					break;

				case GrantEverything:
					services.AddConsentGrantedForEveryClient();
					break;

				default:
					throw new ArgumentOutOfRangeException(nameof(steps), step, null);
			}
		}

		return services.BuildServiceProvider();
	}

	private IEnumerable<LogRecord> Warnings
		=> _log.Entries.Where(entry => entry.EventId.Id == LogEvents.Misc.ConsentProviderCheck.NotChosen);

	[Theory]
	[InlineData(Server)]
	[InlineData(Server, HostProviderIfNone)]
	[InlineData(Server, KeyedHostProvider)]
	[InlineData(KeyedHostProvider, Server)]
	public void AHostChoosingNothing_IsWarnedOnceAtStartup_AndIsToldBothChoices(params string[] steps)
	{
		using var provider = Build(steps);

		provider.GetRequiredService<IStartupValidator>().Validate();
		using (var scope = provider.CreateScope())
			_ = scope.ServiceProvider.GetRequiredService<IOptionsSnapshot<OidcOptions>>().Value;

		var warning = Assert.Single(Warnings);
		Assert.Equal(LogLevel.Warning, warning.Level);
		// Only the names of what the host can write are asserted, which the compiler keeps honest
		Assert.Contains(nameof(IUserConsentsProvider), warning.Message);
		Assert.Contains(nameof(ConsentsServiceCollectionExtensions.AddConsentGrantedForEveryClient), warning.Message);
	}

	[Theory]
	[InlineData(Server, GrantEverything)]
	[InlineData(GrantEverything, Server)]
	[InlineData(Server, HostProvider)]
	[InlineData(HostProvider, Server)]
	[InlineData(Server, HostProviderReplacing)]
	[InlineData(Server, HostProvider, GrantEverything)]
	[InlineData(GrantEverything, HostProvider, Server)]
	public void AHostThatChose_IsNotWarned(params string[] steps)
	{
		using var provider = Build(steps);

		provider.GetRequiredService<IStartupValidator>().Validate();

		Assert.Empty(Warnings);
	}

	[Theory]
	[InlineData(null, true, Server)]
	[InlineData(null, true, Server, GrantEverything)]
	[InlineData(null, true, GrantEverything, Server)]
	[InlineData(Prompts.Consent, false, Server)]
	[InlineData(Prompts.Consent, false, Server, GrantEverything)]
	[InlineData(Prompts.Consent, false, GrantEverything, Server)]
	public async Task GrantingEverything_AnswersARequest_AsTheDefaultDoes(string? prompt, bool granted, params string[] steps)
	{
		using var provider = Build(steps);
		var scope = new ScopeDefinition(Scopes.Profile);
		var request = new ValidAuthorizationRequest(
			new AuthorizationValidationContext(new AuthorizationRequest { Prompt = prompt })
			{
				ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
				ResponseMode = ResponseModes.Query,
				Scope = [scope],
				Resources = [],
			});

		var consents = await provider.GetRequiredService<IUserConsentsProvider>()
			.GetUserConsentsAsync(request, new AuthSession("subject", "session", DateTimeOffset.UnixEpoch, "local"));

		Assert.Equal([scope], (granted ? consents.Granted : consents.Pending).Scopes);
		Assert.Empty((granted ? consents.Pending : consents.Granted).Scopes);
	}

	[Theory]
	[InlineData(Server, GrantEverything, HostProvider)]
	[InlineData(Server, HostProvider, GrantEverything)]
	public void AHostProviderRegisteredAfterTheServer_WinsOverGrantingEverything(params string[] steps)
	{
		using var provider = Build(steps);

		Assert.Same(_hostProvider, provider.GetRequiredService<IUserConsentsProvider>());
	}
}
