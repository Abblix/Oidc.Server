// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;

using Abblix.Oidc.Server.Features.DPoP;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DPoP;

public class UriExtensionsTests
{
    [Theory]
    [InlineData("https://example.com/path", "https://example.com/path")]

    // Case normalisation per RFC 3986 section 6.2.2.1 - scheme and host folded to lowercase,
    // path case is significant and stays verbatim.
    [InlineData("HTTPS://Example.COM/Path", "https://example.com/Path")]

    // Default-port stripping per RFC 3986 section 6.2.3.
    [InlineData("https://example.com:443/path", "https://example.com/path")]
    [InlineData("http://example.com:80/path", "http://example.com/path")]

    [InlineData("https://example.com:8443/path", "https://example.com:8443/path")]

    // Query and fragment dropped (DPoP-specific, RFC 9449 section 4.3 / section 6).
    [InlineData("https://example.com/path?q=1", "https://example.com/path")]
    [InlineData("https://example.com/path#frag", "https://example.com/path")]
    [InlineData("https://example.com/path?q=1#frag", "https://example.com/path")]

    // Empty path becomes "/" per RFC 3986 section 6.2.3.
    [InlineData("https://example.com", "https://example.com/")]

    // Trailing slash is significant (different resource) and is preserved.
    [InlineData("https://example.com/foo/", "https://example.com/foo/")]

    // Percent-encoding case normalisation per RFC 3986 section 6.2.2.2: hex digits
    // are uppercased; the literal characters they represent are not decoded.
    [InlineData("https://example.com/foo%2fbar", "https://example.com/foo%2Fbar")]
    public void Normalize_ProducesCanonicalHtuForm(string input, string expected)
        => Assert.Equal(expected, new Uri(input).Normalize());
}
