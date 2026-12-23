// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Abblix.Utils;

namespace Abblix.AuthZen.Client;

/// <summary>One request and its answer over the HTTPS JSON binding (section 10.1).</summary>
internal sealed class AuthZenExchange(
    IHttpClientFactory clients, AuthZenClientSettings settings, EndpointSource source, TimeProvider time)
{
    public async Task<AuthZenOutcome<TAnswer>> SendAsync<TRequest, TAnswer>(
        Func<AuthZenEndpoints, Uri?> addressOf,
        TRequest request,
        AuthZenCallOptions? options,
        Func<TAnswer, string?> defectOf,
        CancellationToken cancellationToken)
        where TAnswer : class
    {
        // Section 10.1.3: the identifier names this request alone; correlating calls is what traceparent does.
        var id = options?.RequestId ?? Guid.NewGuid().ToString();
        if (!AuthZenHeaders.IsRequestId(id))
            throw new ArgumentException("The request identifier must be printable ASCII.", nameof(options));

        return await source.FindAsync(cancellationToken) switch
        {
            AuthZenUndiscovered undiscovered => undiscovered,
            AuthZenEndpoints endpoints when addressOf(endpoints) is { } address
                => await PostAsync(address, request, id, options?.Authorization, defectOf, cancellationToken),
            AuthZenEndpoints => new AuthZenUnsupported(),
        };
    }

    private async Task<AuthZenOutcome<TAnswer>> PostAsync<TRequest, TAnswer>(
        Uri address,
        TRequest request,
        string id,
        [Credential] AuthenticationHeaderValue? authorization,
        Func<TAnswer, string?> defectOf,
        CancellationToken cancellationToken)
        where TAnswer : class
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, address);
        message.Content = JsonContent.Create(request, options: AuthZenJson.Options);
        message.Headers.TryAddWithoutValidation(AuthZenHeaders.RequestId, id);
        message.Headers.Authorization = authorization;

        using var expiry = new CancellationTokenSource(settings.Options.Timeout, time);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, expiry.Token);

        // Asked for on every call, so the factory's rotation of handlers reaches a client that is held.
        using var http = clients.CreateClient(settings.DecisionClientName);

        try
        {
            // The body is buffered before this returns, so the reads below never wait on the network.
            using var response = await http.SendAsync(message, deadline.Token);

            return response.StatusCode == HttpStatusCode.OK
                ? await AuthZenResponse.ReadAsync(response, id, defectOf)
                : new AuthZenRefused(response.StatusCode, await AuthZenResponse.ReadMessageAsync(response), id);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new AuthZenTimedOut(id);
        }
        catch (HttpRequestException exception)
        {
            return new AuthZenUnreachable(exception, id);
        }
    }
}
