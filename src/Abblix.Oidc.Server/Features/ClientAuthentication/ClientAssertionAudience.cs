// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.ClientAuthentication;

/// <summary>
/// Judges the audience of a client authentication assertion against what its client may name there.
/// </summary>
/// <param name="logger">Records which form of audience was accepted, or why none was.</param>
/// <param name="serviceProvider">Resolves, per request, where the transport serves the endpoints a client may be
/// allowed to name. Without it no endpoint URL is accepted from a client whose audiences the host set.</param>
/// <param name="issuerProvider">Supplies the issuer identifier an assertion may name.</param>
/// <param name="options">Supplies the server-wide default security profile and the mutual-TLS aliases.</param>
internal sealed partial class ClientAssertionAudience(
    ILogger logger,
    IServiceProvider? serviceProvider,
    IIssuerProvider issuerProvider,
    IOptions<OidcOptions> options)
{
    /// <summary>
    /// Answers whether the assertion names an audience of <see cref="ClientInfo.ClientAssertionAudiences"/> in a form
    /// the set admits: this server's issuer identifier, or, for a client granted
    /// <see cref="ClientAssertionAudiences.TokenEndpoint"/>, the token endpoint URL or its mutual-TLS alias, for one
    /// granted <see cref="ClientAssertionAudiences.BackChannelAuthenticationEndpoint"/>, the backchannel authentication
    /// endpoint URL or its alias, each as a string.
    /// </summary>
    /// <remarks>
    /// RFC 10070 section 4 (case B, client authentication): the authorization server "MUST reject any JWT that
    /// does not contain its issuer identifier as its sole audience value", and "the token endpoint URL of the
    /// authorization server MUST NOT be used as an audience value". Under a set the claim is read as written rather
    /// than through the typed accessor, which skips members that are not strings and would read the issuer beside one
    /// as the sole value. Compared by RFC 3986 section 6.2.1, as section 4 prescribes. A profile may narrow the set:
    /// FAPI 2.0 section 5.3.2.1 takes the issuer identifier alone, so under such a profile the endpoint URLs are
    /// refused whatever the client was granted, and the client is refused here before its jti is spent. For a client
    /// without a set the issuer such a profile asks for may also stand in an array as its only string, and outside
    /// such a profile the audience was judged with the rest of the assertion.
    /// </remarks>
    public bool IsAccepted(JsonWebToken token, ClientInfo clientInfo)
    {
        var requirements = SecurityProfileRequirements.For(clientInfo, options.Value.DefaultSecurityProfile);
        if (clientInfo.ClientAssertionAudiences is null && !requirements.RequireIssuerAudienceInClientAssertion)
            return true;

        // What the client may name once its profile has narrowed the set, so the refusal logs what was applied
        var audiences = (clientInfo.ClientAssertionAudiences ?? ClientAssertionAudiences.Issuer).AdmittedBy(requirements);

        var audience = token.Payload.Json[JwtClaimTypes.Audience];
        var namesTheIssuer = clientInfo.ClientAssertionAudiences is null
            ? token.Payload.Audiences.ToArray() is [var onlyAudience] && IsIssuer(onlyAudience)
            : audiences.HasFlag(ClientAssertionAudiences.Issuer) && AudienceClaim.Names(audience, IsIssuer);
        if (namesTheIssuer)
        {
            return true;
        }

        if (NamesGrantedEndpoint(audience, audiences, ClientAssertionAudiences.TokenEndpoint, OidcEndpoints.Token))
        {
            LogTokenEndpointAudienceAccepted(clientInfo.ClientId);
            return true;
        }

        if (NamesGrantedEndpoint(
                audience,
                audiences,
                ClientAssertionAudiences.BackChannelAuthenticationEndpoint,
                OidcEndpoints.BackChannelAuthentication))
        {
            LogBackChannelAuthenticationEndpointAudienceAccepted(clientInfo.ClientId);
            return true;
        }

        // Logged from the claim itself: the typed accessor skips members that are not strings, so for the issuer
        // beside such a member it would log the issuer alone next to the refusal
        LogAudienceIsNotOneTheClientMayName(
            clientInfo.ClientId,
            Sanitized.Value(AudienceClaim.AsWritten(audience)),
            audiences,
            issuerProvider.GetIssuer());
        return false;
    }

    /// <summary>
    /// Whether <paramref name="audience"/> is this server's issuer identifier.
    /// </summary>
    public bool IsIssuer(string audience) => audience == issuerProvider.GetIssuer();

    /// <summary>
    /// Answers whether <paramref name="audiences"/> hold <paramref name="grant"/> and the audience claim names a
    /// spelling of <paramref name="endpoint"/>, as a string.
    /// </summary>
    /// <remarks>
    /// The spellings are resolved only once the grant is found, since they take a scope of their own, which a client
    /// naming the issuer never needs.
    /// </remarks>
    private bool NamesGrantedEndpoint(
        JsonNode? audience,
        ClientAssertionAudiences audiences,
        ClientAssertionAudiences grant,
        OidcEndpoints endpoint)
    {
        if (!audiences.HasFlag(grant) || serviceProvider is null)
            return false;

        var spellings = EndpointAddresses.AcceptedSpellings(
            serviceProvider, endpoint, issuerProvider.GetIssuer(), options.Value.Discovery);
        return AudienceClaim.Names(audience, written => spellings.Contains(written, StringComparer.Ordinal));
    }
}
