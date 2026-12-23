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
/// <remarks>
/// The whole body is checked once, before the policy sees any of it: valid UTF-8, no unpaired surrogate and no member
/// name repeated, inside ignored members and open objects too (section 11.5).
/// </remarks>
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
            using var buffer = new MemoryStream();
            await context.Request.Body.CopyToAsync(buffer, context.RequestAborted);

            ReadOnlyMemory<byte> body = buffer.GetBuffer().AsMemory(0, (int)buffer.Length);

            // RFC 8259 section 8.1 lets a receiver skip a byte order mark.
            if (body.Span.StartsWith("\uFEFF"u8))
                body = body[3..];

            if (!IsValidText(body))
                return new(StatusCodes.Status400BadRequest, "The request body carries text that is not valid Unicode.");

            var request = JsonSerializer.Deserialize<TRequest>(body.Span, AuthZenJson.Options);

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
        catch (IOException)
        {
            // The connection or the stream broke while the caller was sending: nothing of the host's failed.
            return new(StatusCodes.Status400BadRequest, "The request body could not be read.");
        }
    }

    // Bytes that are not UTF-8, and half of a surrogate pair escaped, are JSON by grammar and no Unicode text, which
    // decoding tells: the parser decodes member names to find repeats, and the walk decodes the rest.
    private static bool IsValidText(ReadOnlyMemory<byte> body)
    {
        try
        {
            using var document = JsonDocument.Parse(body, new JsonDocumentOptions { AllowDuplicateProperties = false });
            Decode(document.RootElement);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static void Decode(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var member in element.EnumerateObject())
                {
                    _ = member.Name;
                    Decode(member.Value);
                }

                break;

            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                    Decode(item);

                break;

            case JsonValueKind.String:
                _ = element.GetString();
                break;

            default:
                // A number, a boolean or a null carries no text.
                break;
        }
    }

    public static void PopulateMetadata(ParameterInfo parameter, EndpointBuilder builder)
        => builder.Metadata.Add(new AcceptsMetadata(["application/json"], typeof(TRequest)));
}
