// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Security;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// The suite's certificate fails chain and name checks. Only its host is excused, through the guard's own TLS
// options so address checks stay; an unknown primary handler fails by name rather than as a suite timeout.
public static class SuiteCertificateTrust
{
    public static IServiceCollection TrustSuiteCertificate(this IServiceCollection services, string suiteHost)
        => services.ConfigureAll<HttpClientFactoryOptions>(options =>
            options.HttpMessageHandlerBuilderActions.Add(builder => Trust(builder.PrimaryHandler, suiteHost)));

    private static void Trust(HttpMessageHandler? handler, string suiteHost)
    {
        switch (handler)
        {
            case AddressValidatingHttpMessageHandler guarded:
                guarded.SslOptions.RemoteCertificateValidationCallback = SuiteOnly(suiteHost);
                break;

            case DelegatingHandler delegating:
                Trust(delegating.InnerHandler, suiteHost);
                break;

            case HttpClientHandler clientHandler:
                clientHandler.ServerCertificateCustomValidationCallback = (request, _, _, errors)
                    => errors == SslPolicyErrors.None || IsSuite(request.RequestUri, suiteHost);
                break;

            case SocketsHttpHandler socketsHandler:
                socketsHandler.SslOptions.RemoteCertificateValidationCallback = SuiteOnly(suiteHost);
                break;

            default:
                throw new InvalidOperationException(
                    $"The suite's certificate cannot be trusted on a {handler?.GetType().FullName ?? "missing"} handler");
        }
    }

    private static RemoteCertificateValidationCallback SuiteOnly(string suiteHost)
        => (sender, _, _, errors)
            => errors == SslPolicyErrors.None ||
               sender is SslStream stream &&
               string.Equals(stream.TargetHostName, suiteHost, StringComparison.OrdinalIgnoreCase);

    private static bool IsSuite(Uri? uri, string suiteHost)
        => uri != null && string.Equals(uri.Host, suiteHost, StringComparison.OrdinalIgnoreCase);
}
