// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;

namespace Abblix.AuthZen.Server;

/// <summary>
/// The JSON object a request carries (section 10.1), or the refusal of a body that is not one. The framework's own
/// binding would answer it by the host's settings and without the message section 10.1.2 asks for.
/// </summary>
internal sealed class RequestBody<TRequest> : IBindableFromHttpContext<RequestBody<TRequest>>, IEndpointParameterMetadataProvider
    where TRequest : class
{
    private readonly TRequest? _request;
    private readonly IResult? _refusal;

    private RequestBody(TRequest request) => _request = request;

    private RequestBody(int status, string message) => _refusal = Results.Text(message, statusCode: status);

    public bool TryGet([NotNullWhen(true)] out TRequest? request, [NotNullWhen(false)] out IResult? refusal)
    {
        request = _request;
        refusal = _refusal;
        return request is not null;
    }

    public static async ValueTask<RequestBody<TRequest>?> BindAsync(HttpContext context, ParameterInfo parameter)
    {
        if (!context.Request.HasJsonContentType())
            return new(StatusCodes.Status415UnsupportedMediaType, "The request must be application/json.");

        try
        {
            var request = await JsonSerializer.DeserializeAsync<TRequest>(
                context.Request.Body, AuthZenJson.Options, context.RequestAborted);

            return request is null
                ? new(StatusCodes.Status400BadRequest, "The request body must be a JSON object.")
                : new(request);
        }
        catch (JsonException exception)
        {
            return new(
                StatusCodes.Status400BadRequest,
                $"The request body cannot be read as this request at '{exception.Path ?? "$"}'.");
        }
        catch (BadHttpRequestException exception)
        {
            return new(exception.StatusCode, exception.Message);
        }
    }

    public static void PopulateMetadata(ParameterInfo parameter, EndpointBuilder builder)
        => builder.Metadata.Add(new AcceptsMetadata(["application/json"], typeof(TRequest)));
}
