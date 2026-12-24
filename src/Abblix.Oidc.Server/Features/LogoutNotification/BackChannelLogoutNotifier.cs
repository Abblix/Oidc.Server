// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Abblix.Oidc.Server.Features.LogoutNotification;

/// <summary>
/// Implements the mechanism for notifying clients about logout events through the back-channel,
/// leveraging logout tokens to securely communicate the logout state to client applications.
/// </summary>
/// <param name="logoutTokenService">The service responsible for creating logout tokens that encapsulate
/// the details of the logout event.</param>
/// <param name="logoutTokenSender">The service responsible for sending the logout tokens to the client
/// applications via back-channel communication.</param>
/// <param name="logger">Records a notification not sent because no logout token can be issued to the client.</param>
public partial class BackChannelLogoutNotifier(
    ILogoutTokenService logoutTokenService,
    ILogoutTokenSender logoutTokenSender,
    ILogger<BackChannelLogoutNotifier>? logger = null) : ILogoutNotifier
{
    private readonly ILogger _logger = logger ?? NullLogger<BackChannelLogoutNotifier>.Instance;

    /// <summary>
    /// Asynchronously notifies a client of a logout event by creating a logout token and sending it to the client's
    /// back-channel logout endpoint. This ensures that the client application is informed about the logout event
    /// and can take appropriate actions, such as invalidating the user's session.
    /// </summary>
    /// <param name="clientInfo">The client information, including the back-channel logout URI, to which the logout
    /// notification should be sent.</param>
    /// <param name="logoutContext">The context of the logout event, containing details such as the subject identifier
    /// and session identifier, which are included in the logout token.</param>
    /// <returns>A task that completes when
    /// the notification has been successfully sent to the client's back-channel logout endpoint.</returns>
    public async Task NotifyClientAsync(ClientInfo clientInfo, LogoutContext logoutContext)
    {
        // Ensure the client supports back-channel logout
        if (clientInfo.BackChannelLogout == null)
            return;

        // Create the logout token specific to the logout event and client
        EncodedJsonWebToken logoutToken;
        try
        {
            logoutToken = await logoutTokenService.CreateLogoutTokenAsync(clientInfo, logoutContext);
        }
        catch (ClientJwtRefusedException refused)
        {
            // Not sent in the clear in its place, and the logout of the other clients does not fail
            LogLogoutTokenNotIssued(clientInfo.ClientId, refused.Refusal.ErrorDescription);
            return;
        }

        // Send the logout token to the client's back-channel logout endpoint
        await logoutTokenSender.SendBackChannelLogoutAsync(clientInfo, logoutToken);
    }

    /// <inheritdoc />
    public bool FrontChannelLogoutSupported => false;

    /// <inheritdoc />
    public bool FrontChannelLogoutSessionSupported => false;

    /// <inheritdoc />
    public bool BackChannelLogoutSupported => true;

    /// <inheritdoc />
    public bool BackChannelLogoutSessionSupported => true;
}
