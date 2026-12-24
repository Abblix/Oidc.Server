// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests;

/// <summary>
/// A log record carrying a value a request brought stays one line, and keeps a long value only in part.
/// </summary>
public class LoggedRequestValueTests
{
    private const BindingFlags Declared =
        BindingFlags.Instance | BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;

    private static readonly string Tail = new('x', 5000);

    [Theory]
    [InlineData("FlowTypeValidator", "LogResponseTypePartUnsupported", "Part")]
    [InlineData("FlowTypeValidator", "LogResponseTypeNotAllowed", "ResponseType")]
    [InlineData("FlowTypeValidator", "LogResponseTypeInvalid", "ResponseType")]
    [InlineData("ResponseModeValidator", "LogIncompatibleResponseMode", "ResponseMode")]
    [InlineData("ResponseModeValidator", "LogIncompatibleResponseMode", "ResponseType")]
    [InlineData("ResponseModeValidator", "LogResponseModeNotAllowedForClient", "ResponseMode")]
    [InlineData("SoftwareStatementValidator", "LogIssuerNotTrusted", "Issuer")]
    [InlineData("SubjectTypeValidator", "LogSectorIdentifierMissingUris", "MissingUris")]
    [InlineData("BackChannelAuthenticationGrantHandler", "LogGrantedAuthorizationDetailsRefused", "Reason")]
    [InlineData("DeviceGrantRedeemer", "LogGrantedAuthorizationDetailsRefused", "Reason")]
    [InlineData("PushModeCompletionHandler", "LogGrantedAuthorizationDetailsRefused", "Reason")]
    [InlineData("DPoPUserInfoValidator", "LogSchemeBindingMismatch", "presentedScheme")]
    [InlineData("ClientSecretJwtAuthenticator", "LogAudienceValidationFailed", "Audiences")]
    [InlineData("ClientSecretJwtAuthenticator", "LogAudienceValidationFailed", "RequestUri")]
    [InlineData("ClientSecretJwtAuthenticator", "LogWrongAuthMethod", "ClientId")]
    [InlineData("PrivateKeyJwtAuthenticator", "LogIssuerSubjectMismatch", "Issuer")]
    [InlineData("PrivateKeyJwtAuthenticator", "LogIssuerSubjectMismatch", "Subject")]
    [InlineData("PrivateKeyJwtAuthenticator", "LogOtherKindPresentedAsAssertion", "TokenType")]
    [InlineData("PrivateKeyJwtAuthenticator", "LogSigningAlgorithmNotAllowed", "Algorithm")]
    [InlineData("PrivateKeyJwtAuthenticator", "LogReplayDetected", "Jti")]
    [InlineData("PrivateKeyJwtAuthenticator", "LogTimestampUnreadable", "WhyUnreadable")]
    [InlineData("TlsClientAuthenticator", "LogClientNotFound", "ClientId")]
    [InlineData("JwtBearerIssuerProvider", "LogIssuerNotTrusted", "Issuer")]
    [InlineData("JwtBearerIssuerProvider", "LogInvalidIssuerUri", "Issuer")]
    [InlineData("JwtBearerIssuerProvider", "LogSigningKeysForUntrustedIssuer", "Issuer")]
    [InlineData("ConfiguredReplayCache", "LogReplayDetected", "JwtId")]
    [InlineData("ConfiguredReplayCache", "LogMarkedAsUsed", "JwtId")]
    [InlineData("RequestObjectFetcher", "LogSigningAlgorithmMismatch", "Algorithm")]
    [InlineData("RequestObjectFetcher", "LogParametersOutsideRequestObjectIgnored", "Parameters")]
    [InlineData("SecureHttpFetcherExtensions", "LogFetchingJwks", "EntityId")]
    [InlineData("SecureHttpFetcherExtensions", "LogFetchingJwks", "JwksUri")]
    [InlineData("SecureHttpFetcherExtensions", "LogJwksEmpty", "EntityId")]
    [InlineData("SecureHttpFetcherExtensions", "LogJwksEmpty", "JwksUri")]
    [InlineData("SecureHttpFetcherExtensions", "LogJwksFetchFailed", "EntityId")]
    [InlineData("SecureHttpFetcherExtensions", "LogJwksFetchFailed", "JwksUri")]
    [InlineData("SecureHttpFetcherExtensions", "LogJwksFetchFailed", "Error")]
    [InlineData("ClientJwtValidator", "LogClientIdMismatch", "IssuerClientId")]
    [InlineData("ClientJwtValidator", "LogClientIdMismatch", "ClaimClientId")]
    [InlineData("ClientJwtValidator", "LogAudienceValidationFailed", "Audiences")]
    [InlineData("ClientJwtValidator", "LogAudienceValidationFailed", "RequestUri")]
    [InlineData("ClientJwtValidator", "LogAudienceValidationFailed", "Issuer")]
    [InlineData("ClientJwtValidator", "LogTimestampUnreadable", "WhyUnreadable")]
    [InlineData("PushModeCompletionHandler", "LogMissingNotificationConfig", "Endpoint")]
    [InlineData("HttpNotificationDeliveryService", "LogSendingNotification", "Endpoint")]
    [InlineData("HttpNotificationDeliveryService", "LogNotificationError", "Endpoint")]
    [InlineData("BackChannelLogoutTokenSender", "LogRequestSent", "Uri")]
    [InlineData("BackChannelLogoutTokenSender", "LogSendFailed", "Uri")]
    public void AValueARequestBrought_StaysOnOneLineAndIsCut(string type, string record, string parameter)
    {
        using var loggers = new RecordingLoggerFactory();
        var writer = Assert.Single(typeof(LogEvents).Assembly.GetTypes(), candidate => candidate.Name == type &&
            RecordOf(candidate, record) is not null);
        var method = RecordOf(writer, record)!;
        Assert.Contains(method.GetParameters(), candidate => candidate.Name == parameter);

        method.Invoke(
            method.IsStatic ? null : WritingTo(loggers, writer),
            [
                .. from candidate in method.GetParameters()
                   select candidate.ParameterType == typeof(ILogger)
                       ? loggers.CreateLogger(type)
                       : Argument(candidate.ParameterType, candidate.Name == parameter),
            ]);

        var message = Assert.Single(loggers.Entries).Message;
        Assert.DoesNotContain('\r', message);
        Assert.DoesNotContain('\n', message);
        Assert.Contains("xxx", message, StringComparison.Ordinal);
        Assert.True(message.Length < Tail.Length);
    }

    private static MethodInfo? RecordOf(Type? type, string name)
        => type is null ? null : type.GetMethod(name, Declared) ?? RecordOf(type.BaseType, name);

    /// <summary>An instance whose loggers alone are set, which is all a record reads.</summary>
    private static object WritingTo(RecordingLoggerFactory loggers, Type type)
    {
        var writer = RuntimeHelpers.GetUninitializedObject(type);
        for (var declaring = type; declaring is not null; declaring = declaring.BaseType)
        {
            foreach (var field in declaring.GetFields(Declared))
            {
                if (field.FieldType.IsGenericType && field.FieldType.GetGenericTypeDefinition() == typeof(ILogger<>))
                {
                    field.SetValue(writer, Activator.CreateInstance(
                        typeof(Logger<>).MakeGenericType(field.FieldType.GetGenericArguments()), loggers));
                }
                else if (field.FieldType == typeof(ILogger))
                {
                    field.SetValue(writer, loggers.CreateLogger(type.Name));
                }
            }
        }

        return writer;
    }

    private static object? Argument(Type type, bool brought)
    {
        var text = brought ? "value\r\nof a request " + Tail : "server";
        return type switch
        {
            _ when type == typeof(string) => text,
            _ when type == typeof(Sanitized) => Sanitized.Value(text),
            _ when type == typeof(Sanitized[]) => Sanitized.Values([text]),
            _ when type.IsAssignableFrom(typeof(string[])) => new[] { text },
            _ when type == typeof(Uri) => new Uri(
                brought ? "https://rp.example.com/?\r\n" + Tail : "https://server.example.com"),
            _ when type == typeof(Uri[]) => new[] { new Uri("https://rp.example.com/" + Tail) },
            _ => type.IsValueType ? Activator.CreateInstance(type) : null,
        };
    }
}
