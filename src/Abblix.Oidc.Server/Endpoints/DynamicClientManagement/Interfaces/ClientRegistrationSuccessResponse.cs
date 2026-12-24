// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Serialization;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;

/// <summary>
/// Represents a successful response for a client registration in the context of OpenID Connect.
/// Per RFC 7591 section 3.2.1, the authorization server returns all registered metadata about the client
/// (including server-assigned defaults for omitted fields) so the client can confirm what was
/// registered without a separate read round-trip. The shape mirrors
/// <see cref="Abblix.Oidc.Server.Model.ReadClientSuccessfulResponse"/> by design - register and
/// read responses carry the same metadata surface, differing only in registration-specific timing
/// (<see cref="ClientIdIssuedAt"/>) the read endpoint does not regenerate.
/// </summary>
/// <remarks>
/// The response includes the client identifier, credentials, registration endpoint information,
/// and all registered client metadata so the client can use the registration API for subsequent
/// operations on the client configuration.
/// </remarks>
public record ClientRegistrationSuccessResponse : RegisteredClientMetadata
{
    /// <summary>
    /// A response the metadata is added to member by member.
    /// </summary>
    /// <param name="ClientId">The identifier assigned to the client.</param>
    /// <param name="ClientIdIssuedAt">When the identifier was issued.</param>
    /// <param name="RegistrationAccessToken">The access token of the client configuration endpoint.</param>
    [JsonConstructor]
    public ClientRegistrationSuccessResponse(
        string ClientId,
        DateTimeOffset? ClientIdIssuedAt,
        string RegistrationAccessToken)
        : this(ClientId, ClientIdIssuedAt, RegistrationAccessToken, new RegisteredClientMetadata())
    {
    }

    /// <summary>
    /// A response carrying <paramref name="Metadata"/>.
    /// </summary>
    /// <param name="ClientId">The identifier assigned to the client.</param>
    /// <param name="ClientIdIssuedAt">When the identifier was issued.</param>
    /// <param name="RegistrationAccessToken">The access token of the client configuration endpoint.</param>
    /// <param name="Metadata">The metadata registered for the client.</param>
    public ClientRegistrationSuccessResponse(
        string ClientId,
        DateTimeOffset? ClientIdIssuedAt,
        string RegistrationAccessToken,
        RegisteredClientMetadata Metadata)
        : base(Metadata)
    {
        this.ClientId = ClientId;
        this.ClientIdIssuedAt = ClientIdIssuedAt;
        this.RegistrationAccessToken = RegistrationAccessToken;
    }

    /// <summary>
    /// The unique identifier assigned to the registered client. Required per RFC 7591 section 3.2.1.
    /// </summary>
    public string ClientId { get; init; }

    /// <summary>
    /// Time at which the client identifier was issued. Optional per RFC 7591 section 3.2.1.
    /// </summary>
    public DateTimeOffset? ClientIdIssuedAt { get; init; }

    /// <summary>
    /// The access token for subsequent operations on the client configuration endpoint.
    /// Required per RFC 7592 section 3.
    /// </summary>
    public string RegistrationAccessToken { get; init; }

    /// <summary>
    /// Takes the response apart into what identifies the client and its registration.
    /// </summary>
    public void Deconstruct(
        out string ClientId,
        out DateTimeOffset? ClientIdIssuedAt,
        out string RegistrationAccessToken)
    {
        ClientId = this.ClientId;
        ClientIdIssuedAt = this.ClientIdIssuedAt;
        RegistrationAccessToken = this.RegistrationAccessToken;
    }

    /// <summary>
    /// The client secret assigned to the registered client.
    /// Optional - only present for confidential clients. Per RFC 7591 section 3.2.1.
    /// </summary>
    public string? ClientSecret { get; init; }

    /// <summary>
    /// The expiration time of the client secret.
    /// Required if <c>client_secret</c> is issued. Per RFC 7591 section 3.2.1.
    /// A value of 0 indicates the secret does not expire.
    /// </summary>
    public DateTimeOffset? ClientSecretExpiresAt { get; init; }

    /// <summary>
    /// The fully qualified URL of the client configuration endpoint for this client.
    /// Required per RFC 7592 section 3.
    /// </summary>
    [JsonPropertyName(ResponseParameters.RegistrationClientUri)]
    public Uri? RegistrationClientUri { get; init; }

    private static class ResponseParameters
    {
        public const string RegistrationClientUri = "registration_client_uri";
    }
}
