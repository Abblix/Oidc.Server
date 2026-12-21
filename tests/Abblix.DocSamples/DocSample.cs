// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Reflection;
using System.Xml.Linq;

namespace Abblix.DocSamples;

// Keyed by the compiler's member identifier, not a line range: a rename then stops the enrolment matching.
public sealed record DocSample(string Member, int Index, string Copy)
{
    public override string ToString() => $"{Member}#{Index}";
}

// A doc-comment sample is compiled by nothing. Samples are read from the built XML documentation, not from
// the sources, so that the compiler, not a hand-written parser, decides what a <code> block holds.
public static class DocSampleReader
{
    // A library this project does not reference puts no documentation here, so its samples go uncounted.
    public static IReadOnlyList<XDocument> Documents()
    {
        var beside = Path.GetDirectoryName(typeof(DocSampleReader).Assembly.Location)!;

        return Directory
            .EnumerateFiles(beside, "Abblix.*.xml")
            .Where(path => Path.GetFileNameWithoutExtension(path) != "Abblix.DocSamples")
            .OrderBy(path => path, StringComparer.Ordinal)
            .Select(XDocument.Load)
            .ToArray();
    }

    // A removed reference can still arrive transitively, so the declared list comes from an assembly
    // attribute MSBuild writes; parsing Include paths would meet separators that differ by platform.
    public static IReadOnlyList<string> ReferencedProjects()
        => typeof(DocSampleReader).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(metadata => metadata.Key == "ReferencedProjects")
            .SelectMany(metadata => (metadata.Value ?? string.Empty).Split(
                ';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            // Distinct, so a repeated name cannot stand in for a missing one in the count.
            .Distinct(StringComparer.Ordinal)
            .OrderBy(name => name, StringComparer.Ordinal)
            .ToArray();

    public static IReadOnlyList<string> Read(DocSample sample)
    {
        var blocks = Documents()
            .SelectMany(document => document.Descendants("member"))
            .Where(member => (string?)member.Attribute("name") == sample.Member)
            .SelectMany(member => member.Descendants("code"))
            .ToArray();

        if (sample.Index >= blocks.Length)
        {
            throw new InvalidOperationException(
                $"{sample} does not exist: that member carries {blocks.Length} code block(s). A sample "
                + "that moved takes its enrolment with it, or the gate compiles text nothing documents.");
        }

        return Lines(blocks[sample.Index]);
    }

    // Roslyn copies a primary-constructor type's doc comment onto both T: and M:...#ctor. Only a wholly equal
    // body is dropped: an explicit constructor may repeat the type's sample on purpose.
    public static int BlockCount()
    {
        var blocks = Documents()
            .SelectMany(document => document.Descendants("member"))
            .Select(member => (
                Name: (string?)member.Attribute("name") ?? string.Empty,
                Body: BodyOf(member),
                Count: member.Descendants("code").Count()))
            .Where(member => member.Count > 0)
            .ToArray();

        var byName = blocks.ToLookup(member => member.Name);

        return blocks
            .Where(member => !IsCopyOfItsType(member.Name, member.Body, byName))
            .Sum(member => member.Count);
    }

    private static string BodyOf(XElement member)
    {
        var copy = new XElement(member);
        copy.Attribute("name")?.Remove();
        return copy.ToString(SaveOptions.None);
    }

    private static bool IsCopyOfItsType(
        string name, string body, ILookup<string, (string Name, string Body, int Count)> byName)
    {
        const string ConstructorMarker = ".#ctor";

        if (!name.StartsWith("M:", StringComparison.Ordinal))
            return false;

        var marker = name.IndexOf(ConstructorMarker, StringComparison.Ordinal);
        if (marker < 0)
            return false;

        var declaringType = "T:" + name[2..marker];

        return byName[declaringType].Any(type => string.Equals(type.Body, body, StringComparison.Ordinal));
    }

    // The block's first and last lines are the newlines around the tag, not sample text.
    private static IReadOnlyList<string> Lines(XElement code)
        => code.Value
            .ReplaceLineEndings("\n")
            .Split('\n')
            .SkipWhile(string.IsNullOrWhiteSpace)
            .Reverse()
            .SkipWhile(string.IsNullOrWhiteSpace)
            .Reverse()
            .ToArray();
}
