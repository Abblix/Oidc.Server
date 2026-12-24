// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.AspNetCore.Http;

namespace Abblix.Utils.UnitTests;

/// <summary>
/// Tests for the <see cref="UriBuilder"/> class, verifying URI construction,
/// query parameter handling, and support for both absolute and relative URIs.
/// </summary>
public class UriBuilderTests
{
    private const string ExampleComPath = "https://example.com/path";
    private const string AuthPath = "/auth";
    private const string AuthCallbackPath = "/auth/callback";
    private const string StateParam = "state";
    private const string StateValue = "xyz789";
    private const string ValueParam = "value";
    private const string ParamName = "param";
    private const string SetWebhookPath = "setWebhook";
    private const string NewPath = "/new/path";
    private const string PathValue = "/path";
    private const string JwtHeaderPrefix = "eyJhbGc...";
    private const string ExamplePageUri = "https://example.com/page";
    private const string HttpExampleUri = "http://example.com/path";
    private const string LocalhostHttpsUri = "https://localhost:5001/api";
    private const string FtpExampleUri = "ftp://ftp.example.com/files";
    private const string WebSocketUri = "ws://localhost:8080/socket";
    private const string TelegramBotBaseUri = "https://api.telegram.org/bot123/";
    private const string ExampleApiUsersUri = "https://example.com/api/users";
    private const string ExampleOldPathUri = "https://example.com/old/path";
    private const string ExampleCallbackUri = "https://example.com/callback";
    private const string IPv6LocalhostUri = "https://[::1]:5000/api";

    /// <summary>
    /// Verifies that constructing with an absolute Uri creates a valid builder.
    /// </summary>
    [Fact]
    public void Constructor_WithAbsoluteUri_CreatesValidBuilder()
    {
        var absoluteUri = new Uri(ExampleComPath);
        var builder = new UriBuilder(absoluteUri);

        Assert.NotNull(builder);
        Assert.True(builder.Uri.IsAbsoluteUri);
        Assert.Equal(ExampleComPath, builder.Uri.ToString());
    }

    /// <summary>
    /// Verifies that constructing with a relative Uri creates a valid builder.
    /// </summary>
    [Fact]
    public void Constructor_WithRelativeUri_CreatesValidBuilder()
    {
        var relativeUri = new Uri(AuthPath, UriKind.Relative);
        var builder = new UriBuilder(relativeUri);

        Assert.NotNull(builder);
        Assert.False(builder.Uri.IsAbsoluteUri);
        Assert.Equal(AuthPath, builder.Uri.ToString());
    }

    /// <summary>
    /// Verifies that query parameters are correctly appended to absolute URIs.
    /// </summary>
    [Fact]
    public void AbsoluteUri_WithQueryParameters_BuildsCorrectly()
    {
        var absoluteUri = new Uri(ExampleComPath);
        var builder = new UriBuilder(absoluteUri)
        {
            Query =
            {
                ["param1"] = "value1",
                ["param2"] = "value2"
            }
        };

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Contains("param1=value1", result.ToString());
        Assert.Contains("param2=value2", result.ToString());
    }

    /// <summary>
    /// Verifies that query parameters are correctly appended to relative URIs with proper URL encoding.
    /// </summary>
    [Fact]
    public void RelativeUri_WithQueryParameters_BuildsCorrectly()
    {
        var relativeUri = new Uri(AuthPath, UriKind.Relative);
        var builder = new UriBuilder(relativeUri)
        {
            Query =
            {
                ["email"] = "user@example.com",
                ["remaining_steps"] = "terms_acceptance"
            }
        };

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Contains("email=user%40example.com", result.ToString());
        Assert.Contains("remaining_steps=terms_acceptance", result.ToString());
        Assert.StartsWith("/auth?", result.ToString());
    }

    /// <summary>
    /// Verifies that multiple query parameters preserve the original path structure.
    /// </summary>
    [Fact]
    public void RelativeUri_WithMultipleParameters_PreservesPath()
    {
        var relativeUri = new Uri(AuthCallbackPath, UriKind.Relative);
        var builder = new UriBuilder(relativeUri)
        {
            Query =
            {
                ["code"] = "abc123",
                [StateParam] = StateValue
            }
        };

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.StartsWith("/auth/callback?", result.ToString());
    }

    /// <summary>
    /// Verifies that fragments are correctly appended to relative URIs along with query parameters.
    /// </summary>
    [Fact]
    public void RelativeUri_WithFragment_BuildsCorrectly()
    {
        var relativeUri = new Uri("/page", UriKind.Relative);
        var builder = new UriBuilder(relativeUri)
        {
            Query = { [ParamName] = ValueParam },
            Fragment = { ["section"] = "top" }
        };

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Contains("param=value", result.ToString());
        Assert.Contains("#section=top", result.ToString());
    }

    // RFC 3987 section 3.1 maps an address to a URI, and one that is a URI already keeps its text.
    [Theory]
    [InlineData("https://client.example.com", "https://client.example.com")]
    [InlineData("https://client.example.com/a b\u00e9?q=\u00e9#\u00e9", "https://client.example.com/a%20b%C3%A9?q=%C3%A9#%C3%A9")]
    [InlineData("https://client.example.com/a b", "https://client.example.com/a%20b")]
    [InlineData("https://b\u00fccher.example", "https://xn--bcher-kva.example/")]
    [InlineData("https://[::1]:5/\u00e9", "https://[::1]:5/%C3%A9")]
    [InlineData("com.example.app:/cb\u00e9", "com.example.app:/cb%C3%A9")]
    [InlineData("https://-\u00fc-.example/\u00e9", "https://-%C3%BC-.example/%C3%A9")]
    [InlineData("https://\u0378.example/cb", "https://%CD%B8.example/cb")]
    [InlineData("https://a\uFF05b.example/cb", "https://a%EF%BC%85b.example/cb")]
    [InlineData("https://a\u00A8b.example/cb", "https://a%C2%A8b.example/cb")]
    public void AnAddress_IsGivenInAscii(string address, string expected)
        => Assert.Equal(expected, new Uri(address).ToAsciiString());

    // An HTTP header carries ASCII only, and the string form is what is written there.
    [Theory]
    [InlineData("https://client.example.com/a%20%C3%A9", "https://client.example.com/a%20%C3%A9?param=%c3%a9")]
    [InlineData("https://client.example.com/\u00e9", "https://client.example.com/%C3%A9?param=%c3%a9")]
    [InlineData("https://b\u00fccher.example:8443/cb", "https://xn--bcher-kva.example:8443/cb?param=%c3%a9")]
    [InlineData("com.example.app://b\u00fccher/cb", "com.example.app://xn--bcher-kva/cb?param=%c3%a9")]
    [InlineData("/a%20b", "/a%20b?param=%c3%a9")]
    public void AsAString_TheAddressStaysPercentEncoded(string address, string expected)
    {
        string result = new UriBuilder(address) { Query = { [ParamName] = "\u00e9" } };

        // RFC 3986 section 2.1: the hexadecimal digits of an encoded octet are case-insensitive
        Assert.Equal(expected, result, ignoreCase: true);
    }

    /// <summary>
    /// Verifies that fragments are correctly appended to absolute URIs along with query parameters.
    /// </summary>
    [Fact]
    public void AbsoluteUri_WithFragment_BuildsCorrectly()
    {
        var absoluteUri = new Uri(ExamplePageUri);
        var builder = new UriBuilder(absoluteUri)
        {
            Query = { [ParamName] = ValueParam },
            Fragment = { ["section"] = "top" }
        };

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Contains("param=value", result.ToString());
        Assert.Contains("#section=top", result.ToString());
    }

    /// <summary>
    /// Verifies implicit conversion from UriBuilder to Uri works correctly.
    /// </summary>
    [Fact]
    public void ImplicitConversionToUri_WorksForRelativeUri()
    {
        var relativeUri = new Uri(AuthPath, UriKind.Relative);
        var builder = new UriBuilder(relativeUri);

        Uri result = builder;

        Assert.False(result.IsAbsoluteUri);
        Assert.Equal(AuthPath, result.ToString());
    }

    /// <summary>
    /// Verifies implicit conversion from UriBuilder to string works correctly.
    /// </summary>
    [Fact]
    public void ImplicitConversionToString_WorksForRelativeUri()
    {
        var relativeUri = new Uri(AuthPath, UriKind.Relative);
        var builder = new UriBuilder(relativeUri);

        string result = builder;

        Assert.Equal(AuthPath, result);
    }

    /// <summary>
    /// Verifies that string constructor correctly handles various relative path formats.
    /// </summary>
    [Theory]
    [InlineData(PathValue)]
    [InlineData("/path/subpath")]
    [InlineData("/path/relative")]
    [InlineData("/auth/api/signin-oidc")]
    public void Constructor_WithRelativePathString_CreatesRelativeUri(string relativePath)
    {
        var builder = new UriBuilder(relativePath);

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Equal(relativePath, result.ToString());
    }

    /// <summary>
    /// Verifies that string constructor correctly handles various absolute URI formats.
    /// Note: URIs without paths automatically add a trailing slash.
    /// </summary>
    [Theory]
    [InlineData("https://example.com", "https://example.com/")]
    [InlineData(ExampleComPath, ExampleComPath)]
    [InlineData("http://localhost:5000/auth", "http://localhost:5000/auth")]
    public void Constructor_WithAbsoluteUriString_CreatesAbsoluteUri(string absoluteUri, string expected)
    {
        var builder = new UriBuilder(absoluteUri);

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Equal(expected, result.ToString());
    }

    /// <summary>
    /// Verifies that relative path strings with query parameters build correctly.
    /// </summary>
    [Fact]
    public void Constructor_WithRelativePathString_WithQueryParameters()
    {
        var builder = new UriBuilder(AuthCallbackPath)
        {
            Query =
            {
                ["code"] = "abc123",
                [StateParam] = StateValue
            }
        };

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.StartsWith("/auth/callback?", result.ToString());
        Assert.Contains("code=abc123", result.ToString());
        Assert.Contains("state=xyz789", result.ToString());
    }

    /// <summary>
    /// Verifies that PathString.Value works correctly with UriBuilder.
    /// PathString is commonly used in ASP.NET Core configuration (e.g., ExternalProvidersSettings.LinkedAccountsPath).
    /// </summary>
    [Fact]
    public void Constructor_WithPathStringValue_CreatesRelativeUri()
    {
        var pathString = new PathString("/manage/linked_accounts");
        // The framework annotates Value as nullable because an empty PathString carries none; this one was
        // built from a literal, so assert it rather than suppress the warning.
        Assert.NotNull(pathString.Value);

        var builder = new UriBuilder(pathString.Value);

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Equal("/manage/linked_accounts", result.ToString());
    }

    /// <summary>
    /// Verifies that PathString with query parameters works correctly.
    /// This mirrors the production scenario in ExternalAdminResponseHandler.
    /// </summary>
    [Fact]
    public void Constructor_WithPathStringValue_WithQueryParameters()
    {
        var pathString = new PathString("/manage/linked_accounts");
        // The framework annotates Value as nullable because an empty PathString carries none; this one was
        // built from a literal, so assert it rather than suppress the warning.
        Assert.NotNull(pathString.Value);

        var builder = new UriBuilder(pathString.Value)
        {
            Query =
            {
                ["provider"] = "google",
                ["error"] = "ACCOUNT_ALREADY_EXISTS"
            }
        };

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Contains("/manage/linked_accounts?", result.ToString());
        Assert.Contains("provider=google", result.ToString());
        Assert.Contains("error=ACCOUNT_ALREADY_EXISTS", result.ToString());
    }

    /// <summary>
    /// Verifies that PathString.ToString() works identically to PathString.Value.
    /// </summary>
    [Fact]
    public void Constructor_WithPathStringToString_CreatesRelativeUri()
    {
        var pathString = new PathString("/auth/api/signin-oidc");

        var builder = new UriBuilder(pathString.ToString());

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Equal("/auth/api/signin-oidc", result.ToString());
    }

    /// <summary>
    /// Verifies that default HTTPS port (443) is omitted from the URI.
    /// </summary>
    [Fact]
    public void AbsoluteUri_WithDefaultHttpsPort_OmitsPort()
    {
        var absoluteUri = new Uri(ExampleComPath);
        var builder = new UriBuilder(absoluteUri)
        {
            Query = { [ParamName] = ValueParam }
        };

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Equal("https://example.com/path?param=value", result.ToString());
        Assert.DoesNotContain(":443", result.ToString());
    }

    /// <summary>
    /// Verifies that default HTTP port (80) is omitted from the URI.
    /// </summary>
    [Fact]
    public void AbsoluteUri_WithDefaultHttpPort_OmitsPort()
    {
        var absoluteUri = new Uri(HttpExampleUri);
        var builder = new UriBuilder(absoluteUri);

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Equal("http://example.com/path", result.ToString());
        Assert.DoesNotContain(":80", result.ToString());
    }

    /// <summary>
    /// Verifies that non-default ports are included in the URI.
    /// </summary>
    [Fact]
    public void AbsoluteUri_WithNonDefaultPort_IncludesPort()
    {
        var absoluteUri = new Uri(LocalhostHttpsUri);
        var builder = new UriBuilder(absoluteUri)
        {
            Query = { [ParamName] = ValueParam }
        };

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Contains(":5001", result.ToString());
        Assert.Equal("https://localhost:5001/api?param=value", result.ToString());
    }

    /// <summary>
    /// Verifies that default FTP port (21) is omitted from the URI.
    /// </summary>
    [Fact]
    public void AbsoluteUri_WithDefaultFtpPort_OmitsPort()
    {
        var absoluteUri = new Uri(FtpExampleUri);
        var builder = new UriBuilder(absoluteUri);

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Equal("ftp://ftp.example.com/files", result.ToString());
        Assert.DoesNotContain(":21", result.ToString());
    }

    /// <summary>
    /// Verifies that non-standard schemes with ports keep the port in the URI.
    /// </summary>
    [Fact]
    public void AbsoluteUri_WithNonStandardScheme_KeepsPort()
    {
        var absoluteUri = new Uri(WebSocketUri);
        var builder = new UriBuilder(absoluteUri);

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Contains(":8080", result.ToString());
    }

    /// <summary>
    /// Verifies that relative URIs without leading slash are correctly handled.
    /// This is the Telegram webhook case: SetWebhookPath should become a valid path.
    /// </summary>
    [Fact]
    public void Constructor_WithRelativePathWithoutLeadingSlash_CreatesValidUri()
    {
        var builder = new UriBuilder(SetWebhookPath);

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Equal(SetWebhookPath, result.ToString());
    }

    /// <summary>
    /// Verifies that relative URIs without leading slash work correctly with query parameters.
    /// This reproduces the Telegram webhook registration issue where
    /// new UriBuilder(SetWebhookPath) { Query = { ["url"] = "..." } } should work.
    /// </summary>
    [Fact]
    public void RelativeUri_WithoutLeadingSlash_WithQueryParameters_BuildsCorrectly()
    {
        var builder = new UriBuilder(SetWebhookPath)
        {
            Query = { ["url"] = "https://example.com/webhook" }
        };

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.StartsWith("setWebhook?", result.ToString());
        Assert.Contains("url=https%3a%2f%2fexample.com%2fwebhook", result.ToString());
    }

    /// <summary>
    /// Verifies that relative URIs without leading slash can be combined with HttpClient BaseAddress.
    /// When HttpClient has BaseAddress="https://api.telegram.org/bot123/" and we POST to "setWebhook?url=...",
    /// the resulting URL should be "https://api.telegram.org/bot123/setWebhook?url=..."
    /// </summary>
    [Fact]
    public void RelativeUri_WithoutLeadingSlash_CanBeCombinedWithBaseAddress()
    {
        var baseAddress = new Uri(TelegramBotBaseUri);
        var relativeUri = new UriBuilder(SetWebhookPath)
        {
            Query = { ["url"] = "https://example.com/webhook" }
        }.Uri;

        var combined = new Uri(baseAddress, relativeUri);

        Assert.True(combined.IsAbsoluteUri);
        Assert.Equal("https://api.telegram.org/bot123/setWebhook?url=https%3a%2f%2fexample.com%2fwebhook", combined.ToString());
    }

    #region Path Property Tests

    /// <summary>
    /// Verifies that Path property can be read from absolute URI.
    /// </summary>
    [Fact]
    public void Path_GetFromAbsoluteUri_ReturnsCorrectPath()
    {
        var builder = new UriBuilder(ExampleApiUsersUri);

        var path = builder.Path;

        Assert.Equal("/api/users", path);
    }

    /// <summary>
    /// Verifies that Path property can be read from relative URI.
    /// </summary>
    [Fact]
    public void Path_GetFromRelativeUri_ReturnsCorrectPath()
    {
        var builder = new UriBuilder(AuthCallbackPath);

        var path = builder.Path;

        Assert.Equal(AuthCallbackPath, path);
    }

    /// <summary>
    /// Verifies that Path property can be modified.
    /// </summary>
    [Fact]
    public void Path_SetNewPath_UpdatesUri()
    {
        var builder = new UriBuilder(ExampleOldPathUri)
        {
            Path = new PathString(NewPath)
        };

        var result = builder.Uri;

        Assert.Equal("https://example.com/new/path", result.ToString());
    }

    /// <summary>
    /// Verifies that modifying Path preserves query parameters.
    /// </summary>
    [Fact]
    public void Path_SetNewPath_PreservesQueryParameters()
    {
        var builder = new UriBuilder("/old/path")
        {
            Query = { [ParamName] = ValueParam },
            Path = new PathString(NewPath)
        };

        var result = builder.Uri;

        Assert.Equal("/new/path?param=value", result.ToString());
    }

    /// <summary>
    /// Verifies that modifying Path preserves fragment.
    /// </summary>
    [Fact]
    public void Path_SetNewPath_PreservesFragment()
    {
        var builder = new UriBuilder("/old/path")
        {
            Fragment = { ["section"] = "top" },
            Path = new PathString(NewPath)
        };

        var result = builder.Uri;

        Assert.Contains(NewPath, result.ToString());
        Assert.Contains("#section=top", result.ToString());
    }

    #endregion

    #region Empty and Null Handling Tests

    /// <summary>
    /// Verifies that empty query parameters are handled correctly.
    /// </summary>
    [Fact]
    public void Query_WithEmptyValue_BuildsCorrectly()
    {
        var builder = new UriBuilder(PathValue)
        {
            Query = { ["empty"] = string.Empty }
        };

        var result = builder.Uri;

        Assert.Contains("empty=", result.ToString());
    }

    /// <summary>
    /// Verifies that empty fragment is handled correctly.
    /// </summary>
    [Fact]
    public void Fragment_WithEmptyValue_BuildsCorrectly()
    {
        var builder = new UriBuilder(PathValue)
        {
            Fragment = { ["empty"] = string.Empty }
        };

        var result = builder.Uri;

        Assert.Contains("#empty=", result.ToString());
    }

    /// <summary>
    /// Verifies that URI without query or fragment works correctly.
    /// </summary>
    [Fact]
    public void Uri_WithoutQueryOrFragment_BuildsCorrectly()
    {
        var builder = new UriBuilder(PathValue);

        var result = builder.Uri;

        Assert.Equal(PathValue, result.ToString());
        Assert.DoesNotContain("?", result.ToString());
        Assert.DoesNotContain("#", result.ToString());
    }

    #endregion

    #region OAuth/OIDC Implicit Flow Fragment Tests

    /// <summary>
    /// Verifies OAuth implicit flow fragment parameters (access_token in fragment).
    /// </summary>
    [Fact]
    public void Fragment_WithOAuthImplicitFlowParameters_BuildsCorrectly()
    {
        var builder = new UriBuilder(ExampleCallbackUri)
        {
            Fragment =
            {
                ["access_token"] = JwtHeaderPrefix,
                ["token_type"] = "Bearer",
                ["expires_in"] = "3600",
                [StateParam] = StateValue
            }
        };

        var result = builder.Uri;

        Assert.Contains("#access_token=eyJhbGc", result.ToString());
        Assert.Contains("token_type=Bearer", result.ToString());
        Assert.Contains("expires_in=3600", result.ToString());
        Assert.Contains("state=xyz789", result.ToString());
    }

    /// <summary>
    /// Verifies OIDC implicit flow fragment parameters (id_token in fragment).
    /// </summary>
    [Fact]
    public void Fragment_WithOidcImplicitFlowParameters_BuildsCorrectly()
    {
        var builder = new UriBuilder("/callback")
        {
            Fragment =
            {
                ["id_token"] = JwtHeaderPrefix,
                ["access_token"] = JwtHeaderPrefix,
                [StateParam] = "abc123"
            }
        };

        var result = builder.Uri;

        Assert.Contains("#id_token=eyJhbGc", result.ToString());
        Assert.Contains("access_token=eyJhbGc", result.ToString());
        Assert.Contains("state=abc123", result.ToString());
    }

    /// <summary>
    /// Verifies that both query and fragment can contain different parameters.
    /// Used in OAuth/OIDC hybrid flows.
    /// </summary>
    [Fact]
    public void QueryAndFragment_WithDifferentParameters_BuildsCorrectly()
    {
        var builder = new UriBuilder("/callback")
        {
            Query =
            {
                ["code"] = "auth_code_123",
                [StateParam] = StateValue
            },
            Fragment =
            {
                ["access_token"] = JwtHeaderPrefix,
                ["token_type"] = "Bearer"
            }
        };

        var result = builder.Uri;

        Assert.Contains("?code=auth_code_123", result.ToString());
        Assert.Contains("state=xyz789", result.ToString());
        Assert.Contains("#access_token=eyJhbGc", result.ToString());
        Assert.Contains("token_type=Bearer", result.ToString());
    }

    #endregion

    #region Special Characters and URL Encoding Tests

    /// <summary>
    /// Verifies that special characters in query parameters are URL encoded.
    /// Note: Spaces are encoded as '+' (application/x-www-form-urlencoded standard).
    /// </summary>
    [Fact]
    public void Query_WithSpecialCharacters_EncodesCorrectly()
    {
        var builder = new UriBuilder("/search")
        {
            Query =
            {
                ["q"] = "C# .NET 8",
                ["filter"] = "name=John&age>25"
            }
        };

        var result = builder.Uri;

        Assert.Contains("q=C%23+.NET+8", result.ToString());
        Assert.Contains("filter=name%3dJohn%26age%3e25", result.ToString());
    }

    /// <summary>
    /// Verifies that spaces in query parameters are encoded as '+'.
    /// This follows the application/x-www-form-urlencoded encoding standard.
    /// </summary>
    [Fact]
    public void Query_WithSpaces_EncodesAsPlus()
    {
        var builder = new UriBuilder(PathValue)
        {
            Query = { ["text"] = "hello world" }
        };

        var result = builder.Uri;

        Assert.Contains("text=hello+world", result.ToString());
    }

    /// <summary>
    /// Verifies that Unicode characters in query parameters are preserved.
    /// ParametersBuilder uses Uri.EscapeDataString which supports Unicode directly.
    /// </summary>
    [Fact]
    public void Query_WithUnicodeCharacters_PreservesUnicode()
    {
        var builder = new UriBuilder(PathValue)
        {
            Query = { ["name"] = "José García" }
        };

        var result = builder.Uri;

        // .NET 10 changed URI encoding behavior - accept both encoded and unencoded forms
        var resultString = result.ToString();
        Assert.True(
            resultString.Contains("name=Jos%C3%A9+Garc%C3%ADa") || resultString.Contains("name=José+García"),
            $"Expected unicode to be preserved or encoded, but got: {resultString}");
    }

    #endregion

    #region Multiple Uri Property Access Tests

    /// <summary>
    /// Verifies that accessing Uri property multiple times returns consistent results.
    /// </summary>
    [Fact]
    public void Uri_AccessedMultipleTimes_ReturnsConsistentResults()
    {
        var builder = new UriBuilder(PathValue)
        {
            Query = { [ParamName] = ValueParam }
        };

        var result1 = builder.Uri;
        var result2 = builder.Uri;

        Assert.Equal(result1.ToString(), result2.ToString());
    }

    /// <summary>
    /// Verifies that Uri property reflects changes to Query after first access.
    /// </summary>
    [Fact]
    public void Uri_AfterQueryModification_ReflectsChanges()
    {
        var builder = new UriBuilder(PathValue)
        {
            Query = { ["param1"] = "value1" }
        };

        var result1 = builder.Uri;
        builder.Query["param2"] = "value2";
        var result2 = builder.Uri;

        Assert.DoesNotContain("param2=value2", result1.ToString());
        Assert.Contains("param2=value2", result2.ToString());
    }

    /// <summary>
    /// Verifies that Uri property reflects changes to Fragment after first access.
    /// </summary>
    [Fact]
    public void Uri_AfterFragmentModification_ReflectsChanges()
    {
        var builder = new UriBuilder(PathValue)
        {
            Fragment = { ["section1"] = "top" }
        };

        var result1 = builder.Uri;
        builder.Fragment["section2"] = "bottom";
        var result2 = builder.Uri;

        Assert.DoesNotContain("section2=bottom", result1.ToString());
        Assert.Contains("section2=bottom", result2.ToString());
    }

    #endregion

    #region Edge Cases Tests

    /// <summary>
    /// Verifies that root path "/" is handled correctly for relative URIs.
    /// </summary>
    [Fact]
    public void Constructor_WithRootPath_CreatesValidUri()
    {
        var builder = new UriBuilder("/");

        var result = builder.Uri;

        Assert.False(result.IsAbsoluteUri);
        Assert.Equal("/", result.ToString());
    }

    /// <summary>
    /// Verifies that root path with query parameters works correctly.
    /// </summary>
    [Fact]
    public void RootPath_WithQueryParameters_BuildsCorrectly()
    {
        var builder = new UriBuilder("/")
        {
            Query = { [ParamName] = ValueParam }
        };

        var result = builder.Uri;

        Assert.Equal("/?param=value", result.ToString());
    }

    /// <summary>
    /// Verifies that deeply nested paths work correctly.
    /// </summary>
    [Fact]
    public void Constructor_WithDeeplyNestedPath_CreatesValidUri()
    {
        var builder = new UriBuilder("/a/b/c/d/e/f/g");

        var result = builder.Uri;

        Assert.False(result.IsAbsoluteUri);
        Assert.Equal("/a/b/c/d/e/f/g", result.ToString());
    }

    /// <summary>
    /// Verifies that path with dots is handled correctly.
    /// </summary>
    [Fact]
    public void Constructor_WithPathContainingDots_CreatesValidUri()
    {
        var builder = new UriBuilder("/api/v1.0/users.json");

        var result = builder.Uri;

        Assert.Equal("/api/v1.0/users.json", result.ToString());
    }

    /// <summary>
    /// Verifies that IPv6 addresses in absolute URIs are handled correctly.
    /// </summary>
    [Fact]
    public void Constructor_WithIPv6Address_CreatesValidUri()
    {
        var builder = new UriBuilder(IPv6LocalhostUri);

        var result = builder.Uri;

        Assert.True(result.IsAbsoluteUri);
        Assert.Contains("[::1]", result.ToString());
    }

    /// <summary>
    /// Verifies that query parameters with array-like names work correctly.
    /// Common in API query strings like <c>?ids[]=1&amp;ids[]=2</c>
    /// </summary>
    [Fact]
    public void Query_WithArrayLikeNames_BuildsCorrectly()
    {
        var builder = new UriBuilder("/api/items")
        {
            Query =
            {
                ["ids[]"] = "1",
                ["filters[name]"] = "test"
            }
        };

        var result = builder.Uri;

        Assert.Contains("ids%5b%5d=1", result.ToString());
        Assert.Contains("filters%5bname%5d=test", result.ToString());
    }

    #endregion

    #region Comparison with System.UriBuilder Tests

    /// <summary>
    /// Verifies that our UriBuilder produces same results as System.UriBuilder for absolute URIs.
    /// </summary>
    [Fact]
    public void AbsoluteUri_ProducesSameResultAsSystemUriBuilder()
    {
        var systemBuilder = new System.UriBuilder(ExampleComPath)
        {
            Query = "param1=value1&param2=value2"
        };

        var ourBuilder = new UriBuilder(ExampleComPath)
        {
            Query =
            {
                ["param1"] = "value1",
                ["param2"] = "value2"
            }
        };

        Assert.Equal(systemBuilder.Uri.Host, ourBuilder.Uri.Host);
        Assert.Equal(systemBuilder.Uri.Scheme, ourBuilder.Uri.Scheme);
        Assert.Equal(systemBuilder.Uri.PathAndQuery, ourBuilder.Uri.PathAndQuery);
    }

    #endregion
}
