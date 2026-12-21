// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Utils;

namespace Abblix.Jwt;

/// <summary>
/// The link of the JWT validation chain that checks the <c>iss</c> claim.
/// </summary>
internal static class JwtIssuerValidator
{
    /// <summary>
    /// Validates the issuer claim according to validation parameters.
    /// </summary>
    public static async Task<Result<JsonWebToken, JwtValidationError>> ValidateAsync(
        JsonWebToken token, ValidationParameters parameters)
    {
        var issuer = token.Payload.Issuer;

        if (issuer is null)
        {
            return parameters.Options.HasFlag(ValidationOptions.RequireIssuer)
                ? new JwtValidationError(JwtError.InvalidToken, "Missing issuer in JWT payload")
                : token;
        }

        // Presence and validity are separate flags: RequireIssuer demands iss, ValidateIssuer runs the caller's
        // delegate, so RequireIssuer alone needs no delegate.
        if (!parameters.Options.HasFlag(ValidationOptions.ValidateIssuer))
            return token;

        // An issuer check with no delegate wired refuses this token rather than throwing an InvalidOperationException
        // that would surface as a 500.
        if (parameters.ValidateIssuer is not { } validateIssuer)
        {
            return new JwtValidationError(
                JwtError.InvalidToken,
                $"No issuer validator configured: {nameof(ValidationOptions.ValidateIssuer)} is set but "
                + $"{nameof(ValidationParameters.ValidateIssuer)} was not supplied.");
        }

        return await validateIssuer(issuer)
            ? token
            : new JwtValidationError(JwtError.InvalidToken, $"Invalid issuer: {issuer}");
    }
}
