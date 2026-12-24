// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Serialization;
using Abblix.Oidc.Server.DeclarativeBinding;

namespace Abblix.Oidc.Server.Model;

/// <summary>
/// Parameters of a request to the OIDC <c>userinfo_endpoint</c> (OIDC Core §5.3). The access token
/// is normally presented in the HTTP <c>Authorization</c> header per RFC 6750 section 2.1, or in the
/// <c>access_token</c> parameter of the form-encoded body (RFC 6750 section 2.2). OAuth 2.1 (draft-ietf-oauth-v2-1-17)
/// section 5.1 has a resource server "ignore access tokens in a URI query parameter", so the query is not read.
/// </summary>
public record UserInfoRequest
{
    /// <summary>
    /// Wire-level parameter names accepted at the OIDC UserInfo endpoint (OIDC Core §5.3,
    /// RFC 6750 §2 token transport).
    /// </summary>
    public static class Parameters
    {
        /// <summary>The <c>access_token</c> form parameter carrying the bearer access token when the
        /// client submits it in the request body rather than the <c>Authorization</c> header
        /// (RFC 6750 §2.2).</summary>
        public const string AccessToken = "access_token";
    }

    /// <summary>
    /// The access token sent in the form-encoded body (RFC 6750 section 2.2).
    /// </summary>
    [JsonIgnore]
    [FormParameter(Parameters.AccessToken)]
    public string? AccessTokenInForm { get; set; }

    /// <summary>
    /// The same value as <see cref="AccessTokenInForm"/>, which replaces this member.
    /// </summary>
    [JsonIgnore]
    [Obsolete($"Use {nameof(AccessTokenInForm)}: the token is read from the form-encoded body alone.")]
    public string? AccessToken
    {
        get => AccessTokenInForm;
        set => AccessTokenInForm = value;
    }
}
