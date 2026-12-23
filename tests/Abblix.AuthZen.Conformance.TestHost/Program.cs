// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.AuthZen.Conformance.TestHost;
using Abblix.AuthZen.Server;
using Abblix.Jwt;
using Abblix.Tests.Shared;
using Microsoft.AspNetCore.Authentication;

var builder = WebApplication.CreateBuilder(args);
var settings = builder.Configuration.GetSection("Conformance");
var issuer = Required("Issuer");

builder.WebHost.ConfigureKestrel(kestrel => kestrel.ListenAnyIP(
    new Uri(issuer).Port,
    listen => listen.UseHttps(SelfSignedServerCertificate.Create(new Uri(issuer).Host))));

// Fresh for every run, and written only into the plan configuration the suite reads
var token = RandomNumberGenerator.GetHexString(64, lowercase: true);
var metadataKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);

if (settings["PlanConfigurations"] is { Length: > 0 } planConfigurations)
{
    var publicKey = JsonSerializer.SerializeToNode<JsonWebKey>(metadataKey.Sanitize(includePrivateKeys: false));
    var configuration = new JsonObject
    {
        ["description"] = "Abblix AuthZEN decision point with the certification scenario's fixture",
        ["pdp"] = new JsonObject
        {
            ["policy_decision_point"] = issuer,
            ["metadata_issuer"] = issuer,
            ["jwks"] = new JsonObject { ["keys"] = new JsonArray(publicKey) },
        },
        ["client"] = new JsonObject { ["api_key"] = token },
    };

    Directory.CreateDirectory(planConfigurations);
    await File.WriteAllTextAsync(
        Path.Combine(planConfigurations, "abblix-authzen.json"), configuration.ToJsonString());
}

var services = builder.Services;
services.AddAuthZen<CertificationFixture>()
    .Configure(options =>
    {
        options.PolicyDecisionPoint = issuer;
        options.MetadataSigningKey = metadataKey;
    });
services.AddAuthZenSubjectSearch<CertificationFixture>();
services.AddAuthZenResourceSearch<CertificationFixture>();
services.AddAuthZenActionSearch<CertificationFixture>();
services.AddAuthentication(BearerTokenAuthentication.SchemeName)
    .AddScheme<BearerTokenOptions, BearerTokenAuthentication>(
        BearerTokenAuthentication.SchemeName, options => options.Token = token);
services.AddAuthorization();

var app = builder.Build();

app.UseAuthZenRequestId();
app.UseAuthentication();
app.UseAuthorization();
app.MapAuthZenEndpoints().RequireAuthorization();
app.MapAuthZenMetadata().AllowAnonymous();

await app.RunAsync();

string Required(string key)
    => settings[key] ?? throw new InvalidOperationException($"Conformance:{key} is not set");
