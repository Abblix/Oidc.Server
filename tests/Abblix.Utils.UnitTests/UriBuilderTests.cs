// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.AspNetCore.Http;

namespace Abblix.Utils.UnitTests;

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

    [Fact]
    public void Constructor_WithAbsoluteUri_CreatesValidBuilder()
    {
        var absoluteUri = new Uri(ExampleComPath);
        var builder = new UriBuilder(absoluteUri);

        Assert.NotNull(builder);
        Assert.True(builder.Uri.IsAbsoluteUri);
        Assert.Equal(ExampleComPath, builder.Uri.ToString());
    }

    [Fact]
    public void Constructor_WithRelativeUri_CreatesValidBuilder()
    {
        var relativeUri = new Uri(AuthPath, UriKind.Relative);
        var builder = new UriBuilder(relativeUri);

        Assert.NotNull(builder);
        Assert.False(builder.Uri.IsAbsoluteUri);
        Assert.Equal(AuthPath, builder.Uri.ToString());
    }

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

    [Fact]
    public void ImplicitConversionToUri_WorksForRelativeUri()
    {
        var relativeUri = new Uri(AuthPath, UriKind.Relative);
        var builder = new UriBuilder(relativeUri);

        Uri result = builder;

        Assert.False(result.IsAbsoluteUri);
        Assert.Equal(AuthPath, result.ToString());
    }

    [Fact]
    public void ImplicitConversionToString_WorksForRelativeUri()
    {
        var relativeUri = new Uri(AuthPath, UriKind.Relative);
        var builder = new UriBuilder(relativeUri);

        string result = builder;

        Assert.Equal(AuthPath, result);
    }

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

    // An absolute URI without a path gains a trailing slash.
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

    [Fact]
    public void Constructor_WithPathStringToString_CreatesRelativeUri()
    {
        var pathString = new PathString("/auth/api/signin-oidc");

        var builder = new UriBuilder(pathString.ToString());

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Equal("/auth/api/signin-oidc", result.ToString());
    }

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

    [Fact]
    public void AbsoluteUri_WithNonStandardScheme_KeepsPort()
    {
        var absoluteUri = new Uri(WebSocketUri);
        var builder = new UriBuilder(absoluteUri);

        var result = builder.Uri;
        Assert.True(result.IsAbsoluteUri);
        Assert.Contains(":8080", result.ToString());
    }

    [Fact]
    public void Constructor_WithRelativePathWithoutLeadingSlash_CreatesValidUri()
    {
        var builder = new UriBuilder(SetWebhookPath);

        var result = builder.Uri;
        Assert.False(result.IsAbsoluteUri);
        Assert.Equal(SetWebhookPath, result.ToString());
    }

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

    // Without a leading slash the path resolves under the base address's path instead of replacing it.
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

    [Fact]
    public void Path_GetFromAbsoluteUri_ReturnsCorrectPath()
    {
        var builder = new UriBuilder(ExampleApiUsersUri);

        var path = builder.Path;

        Assert.Equal("/api/users", path);
    }

    [Fact]
    public void Path_GetFromRelativeUri_ReturnsCorrectPath()
    {
        var builder = new UriBuilder(AuthCallbackPath);

        var path = builder.Path;

        Assert.Equal(AuthCallbackPath, path);
    }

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

    [Fact]
    public void Uri_WithoutQueryOrFragment_BuildsCorrectly()
    {
        var builder = new UriBuilder(PathValue);

        var result = builder.Uri;

        Assert.Equal(PathValue, result.ToString());
        Assert.DoesNotContain("?", result.ToString());
        Assert.DoesNotContain("#", result.ToString());
    }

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

    // A space is encoded as '+', as application/x-www-form-urlencoded has it.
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

    [Fact]
    public void Query_WithUnicodeCharacters_PreservesUnicode()
    {
        var builder = new UriBuilder(PathValue)
        {
            Query = { ["name"] = "José García" }
        };

        var result = builder.Uri;

        // .NET versions differ in URI encoding, so both the encoded and the unencoded form are accepted.
        var resultString = result.ToString();
        Assert.True(
            resultString.Contains("name=Jos%C3%A9+Garc%C3%ADa") || resultString.Contains("name=José+García"),
            $"Expected unicode to be preserved or encoded, but got: {resultString}");
    }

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

    [Fact]
    public void Constructor_WithRootPath_CreatesValidUri()
    {
        var builder = new UriBuilder("/");

        var result = builder.Uri;

        Assert.False(result.IsAbsoluteUri);
        Assert.Equal("/", result.ToString());
    }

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

    [Fact]
    public void Constructor_WithDeeplyNestedPath_CreatesValidUri()
    {
        var builder = new UriBuilder("/a/b/c/d/e/f/g");

        var result = builder.Uri;

        Assert.False(result.IsAbsoluteUri);
        Assert.Equal("/a/b/c/d/e/f/g", result.ToString());
    }

    [Fact]
    public void Constructor_WithPathContainingDots_CreatesValidUri()
    {
        var builder = new UriBuilder("/api/v1.0/users.json");

        var result = builder.Uri;

        Assert.Equal("/api/v1.0/users.json", result.ToString());
    }

    [Fact]
    public void Constructor_WithIPv6Address_CreatesValidUri()
    {
        var builder = new UriBuilder(IPv6LocalhostUri);

        var result = builder.Uri;

        Assert.True(result.IsAbsoluteUri);
        Assert.Contains("[::1]", result.ToString());
    }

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
}
