// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.AuthZen;

namespace Abblix.AuthZen.UnitTests;

// The smallest request of each operation the client sends, for tests about something else than the request.
internal static class SampleRequests
{
    private static AuthZenEntity User => new() { Type = "user", Id = "alice" };

    private static AuthZenEntity Document => new() { Type = "document", Id = "1" };

    private static AuthZenAction Read => new() { Name = "can_read" };

    public static AccessEvaluationRequest Evaluation => new() { Subject = User, Action = Read, Resource = Document };

    public static AccessEvaluationsRequest Batch => new() { Evaluations = [Evaluation] };

    public static SubjectSearchRequest Subjects
        => new() { Subject = new() { Type = "user" }, Action = Read, Resource = Document };

    public static ResourceSearchRequest Resources
        => new() { Subject = User, Action = Read, Resource = new() { Type = "document" } };

    public static ActionSearchRequest Actions => new() { Subject = User, Resource = Document };
}
