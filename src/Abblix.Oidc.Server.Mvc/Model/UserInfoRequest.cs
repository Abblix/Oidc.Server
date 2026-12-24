// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;
using Abblix.Oidc.Server.Mvc.Attributes;
using Core = Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Mvc.Model;

/// <summary>
/// The transport-bound counterpart of <see cref="Core.UserInfoRequest"/> for the UserInfo
/// endpoint (OIDC Core §5.3), reachable via GET and POST. All bound properties and the
/// projection back onto the core model are generated from the core type.
/// </summary>
[GeneratedFrom(typeof(Core.UserInfoRequest), SupportsGet = true)]
public partial record UserInfoRequest
{
    /// <inheritdoc cref="Core.UserInfoRequest.AccessToken"/>
    [NotFromRequest]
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
