// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.Consents;

internal sealed partial class ConsentProviderCheck
{
	[LoggerMessage(
		EventId = LogEvents.Misc.ConsentProviderCheck.NotChosen,
		Level = LogLevel.Warning,
		Message = "No choice about consent is in effect, so every client is granted everything it asks for. " +
		          "Register your own {ConsentsProvider}, which obtains the end user's consent, or call " +
		          "{GrantingCall}() to state that every client is your own. Version 3 does not start without this choice")]
	private partial void LogNotChosen(string consentsProvider, string grantingCall);
}
