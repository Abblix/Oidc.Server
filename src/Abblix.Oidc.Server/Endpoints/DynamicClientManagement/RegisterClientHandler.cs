// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement;

/// <summary>
/// Default implementation of <see cref="IRegisterClientHandler"/> that runs validation
/// (RFC 7591 §2 metadata + OIDC DCR 1.0) followed by processing (credential issuance,
/// persistence, and registration access token generation per RFC 7591 §3.2.1 / RFC 7592 §3).
/// </summary>
/// <param name="validator">Validator for the raw registration metadata.</param>
/// <param name="processor">Processor that persists the client and constructs the response.</param>
/// <param name="options">Says whether registrants may choose their client_id, read on each registration.</param>
[method: ActivatorUtilitiesConstructor]
public class RegisterClientHandler(
    IRegisterClientRequestValidator validator,
    IRegisterClientRequestProcessor processor,
    IOptionsMonitor<OidcOptions>? options) : IRegisterClientHandler
{
    /// <summary>
    /// Creates a handler that ignores every proposed client_id.
    /// </summary>
    /// <param name="validator">Validator for the raw registration metadata.</param>
    /// <param name="processor">Processor that persists the client and constructs the response.</param>
    public RegisterClientHandler(
        IRegisterClientRequestValidator validator,
        IRegisterClientRequestProcessor processor)
        : this(validator, processor, options: null)
    {
    }

    /// <summary>
    /// Validates the registration metadata, then provisions the client and returns the
    /// RFC 7591 §3.2.1 success response or an error per §3.2.2.
    /// </summary>
    /// <param name="clientRegistrationRequest">The client metadata payload.</param>
    public async Task<Result<ClientRegistrationSuccessResponse, OidcError>> HandleAsync(Model.ClientRegistrationRequest clientRegistrationRequest)
    {
        // RFC 9700 section 4.15.1: the server "SHOULD NOT allow clients to influence their client_id". Dropped here,
        // the proposal reaches no validator or processor, one the host supplies included
        if (options is not { CurrentValue.NewClientOptions.AcceptProposedClientId: true })
            clientRegistrationRequest = clientRegistrationRequest with { ClientId = null };

        // RFC 6749 appendix A.1: client-id = *VSCHAR, %x20-7E
        if (clientRegistrationRequest.ClientId.AsSpan().ContainsAnyExceptInRange('\x20', '\x7E'))
        {
            return ErrorFactory.InvalidClientMetadata(
                "The client_id carries a character outside printable ASCII (RFC 6749 appendix A.1)");
        }

        var validationResult = await validator.ValidateAsync(clientRegistrationRequest);
        return await validationResult.BindAsync(processor.ProcessAsync);
    }
}
