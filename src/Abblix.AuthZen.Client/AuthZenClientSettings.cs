// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

/// <summary>What one registration of the client works by, handed to each of its parts.</summary>
internal sealed record AuthZenClientSettings(
    AuthZenClientOptions Options, string DecisionClientName, string MetadataClientName);
