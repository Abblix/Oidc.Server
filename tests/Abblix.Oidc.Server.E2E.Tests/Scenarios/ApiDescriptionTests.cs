// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

#if !MINIMAL_API_TRANSPORT

using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using System.Net.Mime;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Mvc;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.ApiExplorer;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using Microsoft.OpenApi;
using Swashbuckle.AspNetCore.Swagger;
using Xunit;
using Abblix.Oidc.Server.Features.Consents;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class ApiDescriptionTests(TestFactory factory) : TestBase(factory)
{
    private static IReadOnlyList<ApiDescription> Descriptions(IServiceProvider services)
        => services.GetRequiredService<IApiDescriptionGroupCollectionProvider>()
            .ApiDescriptionGroups.Items
            .SelectMany(group => group.Items)
            .ToList();

    private static ApiDescription Single(IReadOnlyList<ApiDescription> descriptions, string method, string path)
        => Assert.Single(descriptions, description =>
            description.HttpMethod == method && description.RelativePath == path);

    [Fact]
    public void ATokenRequestIsDescribedWithItsFormFields()
    {
        var token = Single(Descriptions(Factory.Services), "POST", "connect/token");

        Assert.Contains(token.ParameterDescriptions, parameter =>
            parameter.Name == TokenRequest.Parameters.GrantType && parameter.Source == BindingSource.Form);
        Assert.Contains(token.ParameterDescriptions, parameter =>
            parameter.Name == TokenRequest.Parameters.Code && parameter.Source == BindingSource.Form);
        Assert.Contains(token.ParameterDescriptions, parameter =>
            parameter.Name == HeaderNames.Authorization && parameter.Source == BindingSource.Header);
    }

    // RFC 9110 section 11.6.2: Authorization holds one set of credentials, so a string, never a list.
    [Theory]
    [InlineData("POST", "connect/token")]
    [InlineData("POST", "connect/register")]
    [InlineData("GET", "connect/register/{clientId}")]
    [InlineData("PUT", "connect/register/{clientId}")]
    [InlineData("DELETE", "connect/register/{clientId}")]
    public void TheAuthorizationHeaderIsDescribedAsOneString(string method, string path)
    {
        var operation = Single(Descriptions(Factory.Services), method, path);

        var parameter = Assert.Single(operation.ParameterDescriptions, parameter =>
            parameter.Name == HeaderNames.Authorization);
        Assert.Equal(BindingSource.Header, parameter.Source);
        Assert.Equal(typeof(string), parameter.Type);
        // Open registration takes no initial access token, so a generated client must be free to omit the header
        Assert.False(parameter.IsRequired);
    }

    // JSON alone is described, though another media type is taken in and refused once the token passes.
    private const string TextJson = "text/json";

    [Theory]
    [InlineData("POST", "connect/register")]
    [InlineData("PUT", "connect/register/{clientId}")]
    public void AClientMetadataRequestIsDescribedWithAJsonBody(string method, string path)
    {
        var operation = Single(Descriptions(Factory.Services), method, path);

        Assert.Contains(operation.SupportedRequestFormats, format => format.MediaType == MediaTypeNames.Application.Json);

        // The JSON reader also takes text/json, which only the declared media type leaves out
        Assert.DoesNotContain(operation.SupportedRequestFormats, format => format.MediaType == TextJson);
        var body = Assert.Single(operation.ParameterDescriptions, parameter => parameter.Source == BindingSource.Body);
        Assert.Equal(typeof(ClientRegistrationRequest), body.Type);
    }

    [Fact]
    public void AClientConfigurationRequestIsDescribedWithItsRouteParameter()
    {
        var read = Single(Descriptions(Factory.Services), "GET", "connect/register/{clientId}");

        Assert.Contains(read.ParameterDescriptions, parameter =>
            parameter.Name == "clientId" && parameter.Source == BindingSource.Path);
    }

    [Fact]
    public void TheDiscoveryDocumentIsDescribed()
        => Single(Descriptions(Factory.Services), "GET", ".well-known/openid-configuration");

    [Fact]
    public async Task ADisabledEndpointIsNotDescribed()
    {
        Single(Descriptions(Factory.Services), "POST", "connect/introspect");

        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<IPostConfigureOptions<OidcOptions>>(_ => new PostConfigureOptions<OidcOptions>(
                Options.DefaultName,
                options => options.EnabledEndpoints &= ~OidcEndpoints.Introspection))));

        Assert.DoesNotContain(Descriptions(host.Services), description =>
            description.RelativePath == "connect/introspect");
    }

    // A generator keys form fields by name, so a field described twice stops it building anything.
    [Theory]
    [MemberData(nameof(SpecVersions))]
    public async Task SwashbuckleBuildsTheDocumentWithTheLibrarysEndpoints(OpenApiSpecVersion version)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSwaggerGen(options => options.SwaggerDoc(Document, new OpenApiInfo()))));

        var document = host.Services.GetRequiredService<ISwaggerProvider>().GetSwagger(Document);

        Assert.Contains("/connect/token", document.Paths.Keys);
        AssertTheFormsAreDescribedAsSent(
            await document.SerializeAsJsonAsync(version, TestContext.Current.CancellationToken));
    }

    // Under another member name a generated client registers keys the server does not find.
    [Fact]
    public async Task SwashbuckleDescribesAKeySetWithItsKeysMember_WhateverTheHostsNamingPolicy()
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Configure<Microsoft.AspNetCore.Mvc.JsonOptions>(
                options => options.JsonSerializerOptions.PropertyNamingPolicy = null);
            services.AddSwaggerGen(options => options.SwaggerDoc(Document, new OpenApiInfo()));
        }));

        var document = host.Services.GetRequiredService<ISwaggerProvider>().GetSwagger(Document);
        var json = JsonNode.Parse(
            await document.SerializeAsJsonAsync(OpenApiSpecVersion.OpenApi3_0, TestContext.Current.CancellationToken))!;

        var properties = json["components"]!["schemas"]![nameof(JsonWebKeySet)]!["properties"]!.AsObject();
        Assert.Equal(["keys"], properties.Select(property => property.Key));
    }

    [Theory]
    [MemberData(nameof(SpecVersions))]
    public async Task TheAspNetCoreGeneratorBuildsTheDocumentWithTheLibrarysEndpoints(OpenApiSpecVersion version)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddOpenApi(Document)));

        var document = await host.Services.GetRequiredKeyedService<IOpenApiDocumentProvider>(Document)
            .GetOpenApiDocumentAsync(TestContext.Current.CancellationToken);

        Assert.Contains("/connect/token", document.Paths.Keys);
        AssertTheFormsAreDescribedAsSent(
            await document.SerializeAsJsonAsync(version, TestContext.Current.CancellationToken));
    }

    // Every 3.x form, since a host serves whichever its generator defaults to
    public static TheoryData<OpenApiSpecVersion> SpecVersions =>
    [
        OpenApiSpecVersion.OpenApi3_0,
        OpenApiSpecVersion.OpenApi3_1,
        OpenApiSpecVersion.OpenApi3_2,
    ];

    [Theory]
    [InlineData(AuthorizationRequest.Parameters.Claims, typeof(string))]
    [InlineData(AuthorizationRequest.Parameters.MaxAge, typeof(int))]
    [InlineData(AuthorizationRequest.Parameters.Scope, typeof(string))]
    public void AFieldIsDescribedAsTheValueTheRequestCarries(string field, Type expected)
    {
        var par = Single(Descriptions(Factory.Services), "POST", "connect/par");

        var parameter = Assert.Single(par.ParameterDescriptions, parameter => parameter.Name == field);
        Assert.Equal(expected, parameter.Type);
        Assert.Equal(BindingSource.Form, parameter.Source);
        Assert.DoesNotContain(par.ParameterDescriptions, parameter => parameter.Name.StartsWith(field + ".", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(TokenRequest.Parameters.Resource)]
    [InlineData(TokenRequest.Parameters.Audience)]
    public void ARepeatableFieldIsDescribedAsAList(string field)
    {
        var token = Single(Descriptions(Factory.Services), "POST", "connect/token");

        var parameter = Assert.Single(token.ParameterDescriptions, parameter => parameter.Name == field);
        Assert.True(parameter.Type.IsArray, $"{field} is described as {parameter.Type}");
    }

    [Fact]
    public void TheGrantTypeIsARequiredField()
    {
        var token = Single(Descriptions(Factory.Services), "POST", "connect/token");

        Assert.True(Assert.Single(token.ParameterDescriptions, parameter =>
            parameter.Name == TokenRequest.Parameters.GrantType).IsRequired);
    }

    // The certificate comes from the connection, so no description asks the request for it.
    [Fact]
    public void TheClientCertificateIsNoParameter()
        => Assert.All(Descriptions(Factory.Services).Where(IsLibrarys), description =>
            Assert.DoesNotContain(description.ParameterDescriptions, parameter => parameter.Source == BindingSource.Custom));

    [Fact]
    public void NoLibraryDescriptionNamesAParameterTwiceFromOneSource()
        => Assert.All(Descriptions(Factory.Services).Where(IsLibrarys), description =>
            Assert.Equal(
                description.ParameterDescriptions.Count,
                description.ParameterDescriptions.DistinctBy(parameter => (parameter.Name, parameter.Source?.Id)).Count()));

    [Fact]
    public async Task ExcludingTheMappingFromTheDescriptionRemovesTheLibrarysEndpoints()
    {
        await using var app = await StartAsync(mapping => mapping.ExcludeFromDescription());

        Assert.DoesNotContain(Descriptions(app.Services), IsLibrarys);
    }

    [Fact]
    public async Task AGroupNameOnTheMappingGroupsTheLibrarysEndpoints()
    {
        await using var app = await StartAsync(mapping => mapping.WithGroupName(Group));

        var library = Descriptions(app.Services).Where(IsLibrarys).ToList();
        Assert.NotEmpty(library);
        Assert.All(library, description => Assert.Equal(Group, description.GroupName));
    }

    private static void AssertTheFormsAreDescribedAsSent(string json)
    {
        var document = JsonNode.Parse(json)!;

        var par = FormFields(document, "/connect/par");
        Assert.Equal("string", TypeOf(par, AuthorizationRequest.Parameters.Claims));
        // The platform's generator lets a number arrive as a string too, so it names no single type (an anyOf in 3.0, a
        // list of types from 3.1 on) and says what the field is through the format
        Assert.Equal("int32", par.GetValueOrDefault(AuthorizationRequest.Parameters.MaxAge)?["format"]?.GetValue<string>());
        Assert.Equal("string", TypeOf(par, AuthorizationRequest.Parameters.Scope));
        Assert.DoesNotContain(par, field => field.Key.Contains('.'));

        Assert.Equal("array", TypeOf(FormFields(document, "/connect/token"), TokenRequest.Parameters.Resource));
        Assert.DoesNotContain(nameof(X509Certificate2), json);
    }

    private static Dictionary<string, JsonNode?> FormFields(JsonNode document, string path)
    {
        var content = document["paths"]![path]!["post"]!["requestBody"]!["content"]!.AsObject();
        var schema = Assert.Single(content).Value!["schema"]!;

        // Swashbuckle lists a form's fields under one object; the platform's generator gives each field an object of
        // its own under allOf.
        return new[] { schema }
            .Concat(schema["allOf"]?.AsArray() ?? [])
            .SelectMany(part => part!["properties"]?.AsObject() ?? [])
            .ToDictionary(field => field.Key, field => field.Value);
    }

    private static string? TypeOf(Dictionary<string, JsonNode?> fields, string field)
        => fields.GetValueOrDefault(field)?["type"]?.GetValue<string>();

    private const string Document = "v1";
    private const string Group = "oidc";

    private static bool IsLibrarys(ApiDescription description)
        => description.ActionDescriptor is ControllerActionDescriptor action &&
           action.ControllerTypeInfo.Assembly == typeof(Abblix.Oidc.Server.Mvc.Controllers.TokenController).Assembly;

    // A host of its own, so a convention can be applied to what the mapping call returns.
    private static async Task<WebApplication> StartAsync(Action<IEndpointConventionBuilder> convention)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddOidcServices(
            options => TestTenant.ServeOn(options, JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)));

        var app = builder.Build();
        app.UseMultiTenancy();
        convention(app.MapOidcControllers());
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    [Fact]
    public async Task APrefixIsInTheDescribedPath()
    {
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.UseSetting(TestConstants.RoutePrefixConfigKey, "/oauth"));

        Single(Descriptions(host.Services), "POST", "oauth/connect/token");
    }
}
#endif
