// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using Abblix.SecurityEvents.Subjects;

namespace Abblix.SharedSignals.Transmitter;

/// <summary>
/// The changes the Add Subject and Remove Subject operations make to a stream (SSF 1.0
/// Sections 8.1.3.2-8.1.3.3), each a Command the management service's read-modify-write loop
/// applies to whatever version of the stream it reads, as often as a contended write needs.
/// </summary>
internal static class StreamSubjectCommands
{
    /// <summary>
    /// Whether a subject is a Complex Subject naming no member, which SSF 1.0 Section 3.3 forbids and
    /// which matches every other Complex Subject.
    /// </summary>
    /// <param name="subject">The subject a receiver asked to add or remove.</param>
    private static bool NamesNothing(SubjectIdentifier subject) => subject is ComplexSubject { HasMembers: false };

    /// <summary>
    /// The refusal of a subject that is absent, that names no member, or that, once stored, could fail later changes
    /// to the stream's subjects; null for one the stream can keep.
    /// </summary>
    /// <param name="subject">The subject a receiver asked to add or remove.</param>
    public static ManagementResult<object>? RefusalOf(SubjectIdentifier? subject)
    {
        if (subject is null)
        {
            return ManagementResult<object>.BadRequest(
                "A request to add or remove a subject names one (SSF 1.0 Section 8.1.3).");
        }

        // An empty complex subject matches every other one, so one addition would subscribe a None-mode stream to all
        // events with such a subject, and one removal would take them all from an All-mode stream.
        if (NamesNothing(subject))
        {
            return ManagementResult<object>.BadRequest(
                "A complex subject carries at least one member (SSF 1.0 Section 3.3); one with none "
                + "would match every other complex subject.");
        }

        return CanCompare(subject)
            ? null
            : ManagementResult<object>.BadRequest(
                "A member of the subject holds text that is not valid Unicode or a number out of range.");
    }

    /// <summary>
    /// Whether a subject can be compared at all. A member kept as raw JSON may hold an escaped half of a surrogate
    /// pair or a number whose exponent does not fit an <see cref="int"/>, and a comparison that reads it throws.
    /// </summary>
    /// <param name="subject">The subject a receiver asked to add or remove.</param>
    private static bool CanCompare(SubjectIdentifier subject)
    {
        try
        {
            return SubjectMatcher.Identical(subject, subject);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentOutOfRangeException)
        {
            return false;
        }
    }

    /// <summary>
    /// Adds a subject, replacing an identical one already added.
    /// </summary>
    /// <param name="subject">The subject the receiver added.</param>
    /// <param name="verified">Whether the receiver vouches for it (Section 8.1.3.2).</param>
    public static Func<StreamState, StreamState> Add(SubjectIdentifier subject, bool verified)
    {
        var added = new StreamSubject(subject, verified);
        return stream => stream with
        {
            AddedSubjects =
            [
                .. stream.AddedSubjects.Where(existing => !SubjectMatcher.Identical(existing.Subject, subject)),
                added,
            ],
            // Under ALL, an addition undoes an earlier removal; under NONE the removal list is
            // inert, and dropping a stale entry there costs nothing.
            RemovedSubjects =
            [
                .. stream.RemovedSubjects.Where(removed => !SubjectMatcher.Identical(removed, subject)),
            ],
        };
    }

    /// <summary>
    /// Removes a subject: drops it from the added ones and, under ALL, records it as removed.
    /// </summary>
    /// <param name="subject">The subject the receiver removed.</param>
    public static Func<StreamState, StreamState> Remove(SubjectIdentifier subject)
        => stream => stream with
        {
            AddedSubjects =
            [
                .. stream.AddedSubjects.Where(added => !SubjectMatcher.Identical(added.Subject, subject)),
            ],
            RemovedSubjects = stream.SubjectsMode switch
            {
                // Under ALL a removal carves the subject out of the default coverage.
                StreamSubjectsMode.All when !stream.RemovedSubjects.Any(
                        removed => SubjectMatcher.Identical(removed, subject)) =>
                    [.. stream.RemovedSubjects, subject],
                StreamSubjectsMode.All or StreamSubjectsMode.None => stream.RemovedSubjects,
                _ => throw new ArgumentOutOfRangeException(
                    nameof(stream), stream.SubjectsMode, "A subjects mode without a removal rule."),
            },
        };
}
