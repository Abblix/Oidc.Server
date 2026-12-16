// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using Abblix.SecurityEvents.Subjects;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

public class SubjectIdentifierNegativeTests
{
    [Theory]
    // Not a JSON object at all: "A Subject Identifier is a JSON object" (RFC 9493 Section 3).
    [InlineData("\"email\"")]
    [InlineData("42")]
    [InlineData("[]")]
    // No "format" member: "MUST contain a 'format' member" (RFC 9493 Section 3).
    [InlineData("""{"email":"user@example.com"}""")]
    // A "format" member that is not a string names no Identifier Format.
    [InlineData("""{"format":42,"email":"user@example.com"}""")]
    [InlineData("""{"format":null,"email":"user@example.com"}""")]
    [InlineData("""{"format":"","email":"user@example.com"}""")]
    // A format neither registered by RFC 9493 nor supplied as a custom format.
    [InlineData("""{"format":"unknown_format","id":"123"}""")]
    public void MalformedDocument_IsRejectedAsJson(string json)
    {
        Assert.ThrowsAny<JsonException>(() => JsonSerializer.Deserialize<SubjectIdentifier>(json));
    }

    [Theory]
    // A required member absent entirely: "The 'email' member is REQUIRED" and its siblings
    // (RFC 9493 Sections 3.2.1 through 3.2.8).
    [InlineData("""{"format":"account"}""")]
    [InlineData("""{"format":"email"}""")]
    [InlineData("""{"format":"iss_sub","sub":"145234573"}""")]
    [InlineData("""{"format":"iss_sub","iss":"https://issuer.example.com/"}""")]
    [InlineData("""{"format":"opaque"}""")]
    [InlineData("""{"format":"phone_number"}""")]
    [InlineData("""{"format":"did"}""")]
    [InlineData("""{"format":"uri"}""")]
    [InlineData("""{"format":"aliases"}""")]
    // A required member present but null or empty: "MUST NOT be null or empty".
    [InlineData("""{"format":"email","email":null}""")]
    [InlineData("""{"format":"email","email":""}""")]
    [InlineData("""{"format":"iss_sub","iss":"","sub":"145234573"}""")]
    [InlineData("""{"format":"opaque","id":""}""")]
    [InlineData("""{"format":"aliases","identifiers":null}""")]
    // An "ip-addresses" entry that is null or empty: every entry must be a non-empty string
    // (SSF 1.0 Section 3.5.3).
    [InlineData("""{"format":"ip-addresses","ip-addresses":["203.0.113.1",""]}""")]
    [InlineData("""{"format":"ip-addresses","ip-addresses":[null]}""")]
    public void MissingOrEmptyRequiredMember_IsRejected(string json)
    {
        // The subtype's constructor rejects and the converter re-labels it as JsonException, so a caller guarding
        // untrusted input catches one exception type however the document is invalid.
        Assert.ThrowsAny<JsonException>(() => JsonSerializer.Deserialize<SubjectIdentifier>(json));
    }

    [Theory]
    // "MUST NOT contain any members prohibited or not described by its Identifier Format" (RFC 9493 Section 3):
    // an accepted extra member would be silently dropped by the next serialization.
    [InlineData("""{"format":"email","email":"user@example.com","id":"123"}""")]
    [InlineData("""{"format":"opaque","id":"123","email":"user@example.com"}""")]
    [InlineData("""{"format":"iss_sub","iss":"https://issuer.example.com/","sub":"1","uri":"x"}""")]
    public void MemberNotDescribedByTheFormat_IsRejected(string json)
    {
        Assert.ThrowsAny<JsonException>(() => JsonSerializer.Deserialize<SubjectIdentifier>(json));
    }

    [Fact]
    public void JsonNull_DeserializesToNull_NotToAnError()
    {
        // A JSON null is the absence of a Subject Identifier: the serializer returns null without consulting the
        // converter, and whatever requires a subject enforces its presence.
        Assert.Null(JsonSerializer.Deserialize<SubjectIdentifier>("null"));
    }

    [Fact]
    public void EmptyRequiredMember_IsRejected_OnConstructionToo()
    {
        Assert.Throws<ArgumentException>(() => new EmailSubject(""));
        Assert.Throws<ArgumentException>(() => new IssSubSubject("https://issuer.example.com/", ""));
        Assert.Throws<ArgumentException>(() => new OpaqueSubject(""));
    }

    [Fact]
    public void ConcreteDeclaredRead_TakesTheCallerAtItsWord()
    {
        // Deserializing into a CONCRETE type bypasses the polymorphic converter, so "format" is not consulted, on
        // purpose: code reading untrusted input must declare the base type.
        var parsed = JsonSerializer.Deserialize<EmailSubject>(
            """{"format":"phone_number","email":"user@example.com"}""");

        Assert.NotNull(parsed);
        Assert.Equal(SubjectFormats.Email, parsed.Format);
    }
}
