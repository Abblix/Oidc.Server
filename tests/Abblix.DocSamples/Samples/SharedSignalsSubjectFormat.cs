// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


// <ambient>
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
// </ambient>
using Abblix.SecurityEvents.CAEP;
using Abblix.SecurityEvents.Subjects;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Transmitter;

namespace Abblix.DocSamples.Samples;

internal static class SharedSignalsSubjectFormatSample
{
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Minor Code Smell", "S1075",
        Justification = "The README shows the addresses a reader replaces with their own.")]
    internal static void Configure(WebApplicationBuilder builder)
    {
        // <sample>
        var subjectConverter = new SubjectIdentifierJsonConverter(
            new Dictionary<string, Type> { ["urn:example:format"] = typeof(MyFormatSubject) });

        builder.Services.ConfigureHttpJsonOptions(options =>
            options.SerializerOptions.Converters.Add(subjectConverter));

        builder.Services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = "https://issuer.example.com",
            EventsSupported = [CaepEventTypes.SessionRevoked],
            SubjectConverter = subjectConverter,
        });
        // </sample>
    }

    private sealed class MyFormatSubject() : SubjectIdentifier("urn:example:format");
}
