// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;
using Abblix.AuthZen.Server;
using Abblix.Jwt;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Abblix.AuthZen.UnitTests.Conformance;

// The only place where the two libraries meet, and where a connection is a real one.
public sealed class BothSidesOverHttpsTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ClientKnowingOnlyTheIdentifier_UsesAllFiveOperations()
    {
        using var certificate = Certificate();
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var identifier = $"https://localhost:{((IPEndPoint)socket.LocalEndPoint!).Port}";
        using var server = await StartServerAsync(socket, certificate, identifier, key);

        await using var services = ClientServices(certificate, identifier, key);
        var client = services.GetRequiredService<IAuthZenClient>();
        var alice = new AuthZenEntity { Type = "user", Id = "alice@example.com" };
        var read = new AuthZenAction { Name = "can_read" };
        var document = new AuthZenEntity { Type = "document", Id = "1" };

        var decision = Answer(await client.EvaluateAsync(
            new AccessEvaluationRequest { Subject = alice, Action = read, Resource = document }, cancellationToken: Cancellation));
        var decisions = Answer(await client.EvaluateManyAsync(
            new AccessEvaluationsRequest
            {
                Subject = alice,
                Action = read,
                Evaluations =
                [
                    new AccessEvaluationRequest { Resource = document with { Id = "3" } },
                    new AccessEvaluationRequest { Resource = document },
                ],
            },
            cancellationToken: Cancellation));
        var subjects = Answer(await client.SearchSubjectsAsync(
            new SubjectSearchRequest { Subject = new AuthZenEntity { Type = "user" }, Action = read, Resource = document },
            cancellationToken: Cancellation));
        var resources = Answer(await client.SearchResourcesAsync(
            new ResourceSearchRequest { Subject = alice, Action = read, Resource = new AuthZenEntity { Type = "document" } },
            cancellationToken: Cancellation));
        var actions = Answer(await client.SearchActionsAsync(
            new ActionSearchRequest { Subject = alice, Resource = document }, cancellationToken: Cancellation));

        Assert.True(decision.Decision);
        Assert.Equal([false, true], decisions.Evaluations.Select(one => one.Decision));
        Assert.Equal(["alice@example.com", "bob@example.com"], subjects.Results.Select(one => one.Id));
        Assert.Equal(["1", "2"], resources.Results.Select(one => one.Id));
        Assert.Equal(["can_read", "can_edit"], actions.Results.Select(one => one.Name));
    }

    private static Task<IHost> StartServerAsync(
        Socket socket, X509Certificate2 certificate, string identifier, JsonWebKey key)
        => new HostBuilder()
            .ConfigureWebHost(web => web
                .UseKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificate)))
                .ConfigureServices(services =>
                {
                    services.Configure<SocketTransportOptions>(options => options.CreateBoundListenSocket = _ => socket);
                    services.AddRouting();
                    services.AddAuthZen<ReferencePolicy>().Configure(options =>
                    {
                        options.PolicyDecisionPoint = identifier;
                        options.MetadataSigningKey = key;
                    });
                    services.AddAuthZenSubjectSearch<ReferencePolicy>();
                    services.AddAuthZenResourceSearch<ReferencePolicy>();
                    services.AddAuthZenActionSearch<ReferencePolicy>();
                })
                .Configure(app =>
                {
                    app.UseAuthZenRequestId();
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapAuthZenEndpoints();
                        endpoints.MapAuthZenMetadata();
                    });
                }))
            .StartAsync(Cancellation);

    private static ServiceProvider ClientServices(X509Certificate2 certificate, string identifier, JsonWebKey key)
    {
        var services = new ServiceCollection();
        services.AddAuthZenClient(options =>
            {
                options.PolicyDecisionPoint = identifier;
                options.SignedMetadata = new SignedMetadataTrust
                {
                    Issuer = identifier,
                    Keys = [key.Sanitize(includePrivateKeys: false)],
                    Required = true,
                };
            })
            .ConfigurePrimaryHttpMessageHandler(() => Trusting(certificate));
        services.AddHttpClient(AuthZenMetadataTransport.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => Trusting(certificate));

        return services.BuildServiceProvider();
    }

    private static HttpClientHandler Trusting(X509Certificate2 certificate) => new()
    {
        ServerCertificateCustomValidationCallback = (_, presented, _, _) => presented?.Thumbprint == certificate.Thumbprint,
    };

    private static X509Certificate2 Certificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var created = request.CreateSelfSigned(
            TimeProvider.System.GetUtcNow().AddDays(-1), TimeProvider.System.GetUtcNow().AddDays(1));

        // Windows serves TLS only with a key it has imported.
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), password: null);
    }

    private static TAnswer Answer<TAnswer>(AuthZenOutcome<TAnswer> outcome)
        where TAnswer : class
        => Assert.IsType<AuthZenOutcome<TAnswer>.Answered>(outcome.Value).Answer;
}
