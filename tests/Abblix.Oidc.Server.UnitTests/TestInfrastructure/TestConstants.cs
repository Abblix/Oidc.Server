// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

public static class TestConstants
{
    public const string DefaultClientId = "test_client";

    public const string AlternativeClientId = "another_client";

    public const string DefaultClientSecret = "test_secret";

    public const string InvalidClientSecret = "wrong_secret";

    public static readonly Uri DefaultRedirectUri = new Uri("https://example.com/callback");

    public static readonly Uri AlternativeRedirectUri = new Uri("https://example.com/callback2");

    public static readonly Uri InvalidRedirectUri = new Uri("https://evil.com/steal-tokens");

    public const string DefaultScope = Scopes.OpenId;

    public const string ProfileScope = Scopes.Profile;

    public const string EmailScope = Scopes.Email;

    public const string AddressScope = Scopes.Address;

    public const string PhoneScope = Scopes.Phone;

    public const string OfflineAccessScope = Scopes.OfflineAccess;

    public const string DefaultAuthorizationCode = "test_auth_code_123";

    public const string DefaultAccessToken = "test_access_token_xyz";

    public const string DefaultRefreshToken = "test_refresh_token_abc";

    public const string DefaultIdToken = "eyJ...test_id_token...";

    public const string DefaultSubject = "user_12345";

    public const string DefaultUserCode = "ABCD-EFGH";

    public const string DefaultDeviceCode = "device_code_xyz123";

    public const string DefaultRequestUri = "urn:ietf:params:oauth:request_uri:abcdef123";

    public const string DefaultState = "test_state_abc123";

    public const string DefaultNonce = "test_nonce_xyz789";

    public const string DefaultCodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    // The S256 challenge of DefaultCodeVerifier: change the two together
    public const string DefaultCodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    public static readonly Uri DefaultIssuer = new Uri("https://auth.example.com");

    public static readonly Uri DefaultAudience = new Uri("https://api.example.com");

    public const string DefaultUsername = "testuser";

    public const string DefaultPassword = "testpassword";

    public const int Sha512HashSize = 64;

    public const int Sha256HashSize = 32;

    public static readonly TimeSpan DefaultAccessTokenLifetime = TimeSpan.FromHours(1);

    public static readonly TimeSpan DefaultRefreshTokenLifetime = TimeSpan.FromDays(30);

    public static readonly TimeSpan DefaultAuthorizationCodeLifetime = TimeSpan.FromMinutes(10);

    public static readonly TimeSpan DefaultIdTokenLifetime = TimeSpan.FromMinutes(5);

    public static readonly TimeSpan DefaultTestTimeout = TimeSpan.FromSeconds(30);

    public static readonly TimeSpan ShortDelay = TimeSpan.FromMilliseconds(100);
}
