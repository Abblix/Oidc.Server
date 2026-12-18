// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Xunit;

namespace Abblix.Analyzers.UnitTests;

internal static class AnalyzerRun
{
    private static readonly ImmutableArray<MetadataReference> Framework =
    [
        .. ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
            .Split(Path.PathSeparator)
            // The host may list an assembly the runtime folder does not carry; there is nothing to read.
            .Where(File.Exists)
            // The runtime only, not what this test project references: a sample declares the product types a rule
            // looks for itself, and one the real assembly also offered could not be left out to show the rule off.
            .Where(path => !Path.GetFullPath(path).StartsWith(AppContext.BaseDirectory, StringComparison.OrdinalIgnoreCase))
            .Select(path => MetadataReference.CreateFromFile(path)),
    ];

    // A sample that does not compile would leave the analyzer looking at error symbols, and silence
    // over a broken sample reads exactly like silence over a clean one.
    public static Task<ImmutableArray<Diagnostic>> DiagnosticsOf(DiagnosticAnalyzer analyzer, string source)
        => DiagnosticsOf(analyzer, ("Sample.cs", source));

    // Each file keeps its own name: the compiler decides by a file's name or header whether it is generated.
    public static async Task<ImmutableArray<Diagnostic>> DiagnosticsOf(
        DiagnosticAnalyzer analyzer,
        params (string Path, string Source)[] files)
    {
        var compilation = CSharpCompilation.Create(
            "Sample",
            files.Select(file => CSharpSyntaxTree.ParseText(
                file.Source,
                new CSharpParseOptions(LanguageVersion.Latest),
                file.Path)),
            Framework,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));

        var errors = compilation.GetDiagnostics(TestContext.Current.CancellationToken)
            .Where(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error)
            .ToArray();
        Assert.True(errors.Length == 0, string.Join(Environment.NewLine, errors.Select(error => error.ToString())));

        return await compilation
            .WithAnalyzers([analyzer])
            .GetAnalyzerDiagnosticsAsync(TestContext.Current.CancellationToken);
    }

    public static async Task<ImmutableArray<Diagnostic>> DiagnosticsAcross(
        DiagnosticAnalyzer analyzer,
        (string Assembly, string Source) library,
        (string Assembly, string Source) consumer)
    {
        var parse = new CSharpParseOptions(LanguageVersion.Latest);
        var options = new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary);
        var built = CSharpCompilation.Create(
            library.Assembly, [CSharpSyntaxTree.ParseText(library.Source, parse)], Framework, options);
        using var image = new MemoryStream();
        var emitted = built.Emit(image, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(emitted.Success, string.Join(Environment.NewLine, emitted.Diagnostics));

        var compilation = CSharpCompilation.Create(
            consumer.Assembly,
            [CSharpSyntaxTree.ParseText(consumer.Source, parse, "Consumer.cs")],
            [.. Framework, MetadataReference.CreateFromImage(image.ToArray())],
            options);

        var errors = compilation.GetDiagnostics(TestContext.Current.CancellationToken)
            .Where(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error)
            .ToArray();
        Assert.True(errors.Length == 0, string.Join(Environment.NewLine, errors.Select(error => error.ToString())));

        return await compilation
            .WithAnalyzers([analyzer])
            .GetAnalyzerDiagnosticsAsync(TestContext.Current.CancellationToken);
    }
}
