// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.Common.Configuration;

/// <summary>
/// Defaults used by the dynamic client registration endpoint when minting credentials for a newly
/// registered client: how its client identifier and client secret are generated and how long the
/// secret stays valid.
/// </summary>
public record NewClientOptions
{
    /// <summary>
    /// Generation parameters for the client identifier issued to a newly registered client.
    /// </summary>
    public ClientIdOptions ClientId { get; init; } = new();

    /// <summary>
    /// Lets a client registering itself choose its client identifier by sending a <c>client_id</c> member. Off by
    /// default: the server assigns every identifier and a proposed one is ignored, as RFC 9700 section 4.15.1
    /// recommends.
    /// </summary>
    /// <remarks>
    /// It governs the library's registration handler, which the dynamic client registration endpoint runs. A token
    /// the client credentials grant issues carries <c>idp</c> set to <c>client_credentials</c>, in the token and in the
    /// introspection response, which shows it to every caller for such a token alone, and the user information
    /// endpoint refuses such a token. A proposed identifier is refused when another client holds it, or when it
    /// carries a character outside printable ASCII (RFC 6749 appendix A.1). Applied on registration only: an RFC 7592
    /// update keeps the identifier the client has.
    /// </remarks>
    public bool AcceptProposedClientId { get; init; }

    /// <summary>
    /// The offline access a dynamically registered client receives
    /// (<see cref="Features.ClientInformation.ClientInfo.OfflineAccessAllowed"/>): what a client registering without an
    /// <c>offline_access_allowed</c> member is given, and the most a value it sends may raise it to. On by default.
    /// </summary>
    /// <remarks>
    /// A client may ask for less, never for more. It governs new registrations and any value an RFC 7592 update
    /// raises, and an update omitting the member takes it, since an update builds the client anew. A client already
    /// stored keeps what it was given, and an update restating that value keeps it, so turning this setting off takes
    /// nothing from a client registered before: the host changes such clients in its client store. An update that makes
    /// a client that authenticates public is the exception: a value it states is held to this setting, as at
    /// registration.
    /// </remarks>
    public bool OfflineAccessAllowed { get; set; } = true;

    /// <summary>
    /// Generation parameters and lifetime policy for the client secret issued to a newly registered client.
    /// </summary>
    public ClientSecretOptions ClientSecret { get; init; } = new();

    /// <summary>
    /// What a newly registered client's authentication assertions may name as their audience
    /// (<see cref="ClientInfo.ClientAssertionAudiences"/>). Unset by default.
    /// </summary>
    /// <remarks>
    /// RFC 7591 metadata has no member for it, so it is the host's to grant, never the client's to ask for. A set
    /// without the issuer, or naming a value the enumeration does not define, is refused at startup.
    /// Applied on registration only: an RFC 7592 update keeps what the client has.
    /// </remarks>
    public ClientAssertionAudiences? ClientAssertionAudiences { get; set; }
}
