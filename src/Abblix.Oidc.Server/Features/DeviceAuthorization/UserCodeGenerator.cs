// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Utils;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.DeviceAuthorization;

/// <summary>
/// Generates user codes for the Device Authorization Grant (RFC 8628).
/// The alphabet used for code generation is configurable to support
/// numeric, alphabetic, or alphanumeric codes.
/// </summary>
/// <param name="options">Configuration options containing user code settings.</param>
public class UserCodeGenerator(IOptions<OidcOptions> options) : IUserCodeGenerator
{
    /// <inheritdoc />
    public string GenerateUserCode()
    {
        var deviceAuthOptions = options.Value.DeviceAuthorization.NotNull(nameof(OidcOptions.DeviceAuthorization));
        var length = deviceAuthOptions.UserCodeLength;
        var alphabet = deviceAuthOptions.UserCodeAlphabet;

        var chars = new char[length];

        for (var i = 0; i < length; i++)
        {
            // RFC 8628 section 6.1 only recommends a quick-to-type character set, so the alphabet is our choice; the
            // uniform draw is what makes section 5.1's entropy claim true.
            chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        }

        return new string(chars);
    }
}
