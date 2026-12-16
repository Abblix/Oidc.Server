// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using Abblix.Oidc.Server.Common.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Abblix.Oidc.Server.AspNetCore.UnitTests;

// A wrong route name does not fail loudly: LinkGenerator returns null or another endpoint's address.
public class OidcEndpointResolverTests
{
    private sealed class RecordingLinkGenerator : LinkGenerator
    {
        public string? RequestedName { get; private set; }

        public override string? GetUriByAddress<TAddress>(
            HttpContext httpContext, TAddress address, RouteValueDictionary values,
            RouteValueDictionary? ambientValues = null, string? scheme = null, HostString? host = null,
            PathString? pathBase = null, FragmentString fragment = new(),
            LinkOptions? options = null)
        {
            RequestedName = (address as RouteValuesAddress)?.RouteName;
            return $"https://example.com/resolved/{RequestedName}";
        }

        public override string? GetUriByAddress<TAddress>(
            TAddress address, RouteValueDictionary values, string? scheme, HostString host,
            PathString pathBase = new(), FragmentString fragment = new(), LinkOptions? options = null)
            => throw new NotSupportedException("The resolver builds URLs from the current request.");

        [SuppressMessage("Major Code Smell", "S4144:Methods should not have identical implementations",
            Justification = "Two distinct LinkGenerator overloads; the resolver uses neither path-only form.")]
        public override string? GetPathByAddress<TAddress>(
            HttpContext httpContext, TAddress address, RouteValueDictionary values,
            RouteValueDictionary? ambientValues = null, PathString? pathBase = null,
            FragmentString fragment = new(), LinkOptions? options = null)
            => throw new NotSupportedException("The resolver builds absolute URLs.");

        public override string? GetPathByAddress<TAddress>(
            TAddress address, RouteValueDictionary values, PathString pathBase = new(),
            FragmentString fragment = new(), LinkOptions? options = null)
            => throw new NotSupportedException("The resolver builds absolute URLs.");
    }

    private static (OidcEndpointResolver Resolver, RecordingLinkGenerator Links) Create(
        bool withRequest = true)
    {
        var accessor = new HttpContextAccessor
        {
            HttpContext = withRequest ? new DefaultHttpContext() : null,
        };

        var links = new RecordingLinkGenerator();
        return (new OidcEndpointResolver(accessor, links), links);
    }

    [Theory]
    [InlineData(OidcEndpoints.Authorize, "Abblix.Oidc.Authorize")]
    [InlineData(OidcEndpoints.Token, "Abblix.Oidc.Token")]
    [InlineData(OidcEndpoints.UserInfo, "Abblix.Oidc.UserInfo")]
    [InlineData(OidcEndpoints.EndSession, "Abblix.Oidc.EndSession")]
    [InlineData(OidcEndpoints.CheckSession, "Abblix.Oidc.CheckSession")]
    [InlineData(OidcEndpoints.Revocation, "Abblix.Oidc.Revocation")]
    [InlineData(OidcEndpoints.Introspection, "Abblix.Oidc.Introspection")]
    [InlineData(OidcEndpoints.PushedAuthorizationRequest, "Abblix.Oidc.PushedAuthorizationRequest")]
    [InlineData(OidcEndpoints.BackChannelAuthentication, "Abblix.Oidc.BackChannelAuthentication")]
    [InlineData(OidcEndpoints.DeviceAuthorization, "Abblix.Oidc.DeviceAuthorization")]
    [InlineData(OidcEndpoints.RegisterClient, "Abblix.Oidc.Register")]
    [InlineData(OidcEndpoints.Configuration, "Abblix.Oidc.Configuration")]
    [InlineData(OidcEndpoints.Keys, "Abblix.Oidc.Keys")]
    public void An_endpoint_is_resolved_by_the_name_its_route_was_mapped_under(
        OidcEndpoints endpoint, string expectedName)
    {
        var (resolver, links) = Create();

        var resolved = resolver.Resolve(endpoint);

        Assert.Equal(expectedName, links.RequestedName);
        Assert.Equal($"https://example.com/resolved/{expectedName}", resolved?.ToString());
    }

    // A flag combination names a set: answering with a member would send users to an endpoint never asked for.
    [Theory]
    [InlineData(OidcEndpoints.All)]
    [InlineData(OidcEndpoints.Base)]
    public void A_set_of_endpoints_resolves_to_nothing(OidcEndpoints endpoints)
    {
        var (resolver, links) = Create();

        Assert.Null(resolver.Resolve(endpoints));
        Assert.Null(links.RequestedName);
    }

    // Making a URL up, from a configured issuer say, would not match where the caller actually is.
    [Fact]
    public void Outside_a_request_nothing_resolves()
    {
        var (resolver, links) = Create(withRequest: false);

        Assert.Null(resolver.Resolve(OidcEndpoints.Authorize));
        Assert.Null(links.RequestedName);
    }

    // Flag combinations name sets and are left out by design.
    [Fact]
    public void Each_single_endpoint_has_entry()
    {
        var singleEndpoints = Enum.GetValues<OidcEndpoints>()
            .Where(endpoint => System.Numerics.BitOperations.IsPow2((int)endpoint));

        Assert.All(singleEndpoints, endpoint => Assert.True(
            OidcEndpointResolver.NamesByEndpoint.ContainsKey(endpoint), $"{endpoint} has no entry"));
    }
}
