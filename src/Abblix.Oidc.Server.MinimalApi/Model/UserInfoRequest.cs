// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;
using Abblix.Oidc.Server.MinimalApi.Attributes;
using Core = Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.MinimalApi.Model;

/// <summary>
/// The OpenID Connect UserInfo request, sent by GET or POST. The bound properties, <c>BindAsync</c> and the projection
/// onto the core model are generated from <see cref="Core.UserInfoRequest"/> by the Minimal API model source generator.
/// </summary>
[GeneratedFrom(typeof(Core.UserInfoRequest), SupportsGet = true)]
public partial record UserInfoRequest
{
    /// <inheritdoc cref="Core.UserInfoRequest.AccessToken"/>
    [JsonIgnore]
    [SuppressMessage("Info Code Smell", "S1133:Deprecated code should be removed",
        Justification = "Part of the public API of the 2.x line")]
    [Obsolete($"Use {nameof(AccessTokenInForm)}: the token is read from the form-encoded body alone.")]
    public string? AccessToken
    {
        get => AccessTokenInForm;
        init => AccessTokenInForm = value;
    }
}
