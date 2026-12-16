// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Text;
using Abblix.Jwt.Encryption;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.Features.PairwiseIdentifiers;

/// <summary>
/// Implements the OIDC Core Section 8 subject types. A public client's subject passes through unchanged. A pairwise
/// client's subject is sealed into a per-sector pseudonym that is stable (the same user and sector always map to
/// the same value), opaque and unlinkable to outsiders, yet reversible by this server - so the real subject rides
/// inside the pseudonym itself and no separate protected claim is needed. The seal is a deterministic (SIV-style)
/// authenticated encryption keyed by the pairwise salt and bound to the sector as associated data, so different
/// sectors seal the same user to unlinkable values and a pseudonym cannot be opened under the wrong sector.
/// </summary>
public class SubjectTypeConverter
{
    private readonly DeterministicAeadEncryptor? _encryptor;

    /// <summary>
    /// Creates the converter. When <paramref name="settings"/> is present, its salt keys the reversible pairwise
    /// seal and its hash selects the pseudorandom function; when absent, only public subjects are supported and a
    /// pairwise request fails loud.
    /// </summary>
    /// <param name="settings">The pairwise salt and hash, or null when pairwise identifiers are not configured.</param>
    /// <exception cref="ArgumentException">The settings name a hash or carry a salt the seal cannot use.</exception>
    public SubjectTypeConverter(PairwiseSubjectSettings? settings = null)
    {
        if (settings is null)
            return;

        var hashAlgorithm = PairwiseSubjectSettings.HashAlgorithmNamed(settings.HashAlgorithm) ??
            throw new ArgumentException(
                PairwiseSubjectSettings.HashAlgorithmRefusal(settings.HashAlgorithm), nameof(settings));

        if (PairwiseSubjectSettings.SaltRefusal(settings.Salt) is { } saltRefusal)
            throw new ArgumentException(saltRefusal, nameof(settings));

        _encryptor = new DeterministicAeadEncryptor(hashAlgorithm, System.Convert.FromBase64String(settings.Salt));
    }

    /// <summary>
    /// The OIDC Core Section 8 subject types this converter can issue: <c>public</c> (passes the local subject
    /// through unchanged) always, and <c>pairwise</c> (a reversible, per-sector sealed identifier) when it holds
    /// the key to seal one, so no client is offered or registered for a pseudonym it would never get.
    /// </summary>
    public IEnumerable<string> SubjectTypesSupported
    {
        get
        {
            yield return SubjectTypes.Public;
            if (_encryptor != null)
                yield return SubjectTypes.Pairwise;
        }
    }

    /// <summary>
    /// Converts the real subject into the client-facing subject: for a pairwise client, the reversible per-sector
    /// pseudonym; for a public client, the subject unchanged.
    /// </summary>
    public string Convert(string subject, ClientInfo clientInfo)
        => clientInfo.SubjectType switch
        {
            SubjectTypes.Pairwise => Base64Url.EncodeToString(
                Encryptor(clientInfo).Seal(Encoding.UTF8.GetBytes(subject), Sector(clientInfo))),
            _ => subject,
        };

    /// <summary>
    /// Recovers the real subject from the client-facing subject: for a pairwise client, opens the per-sector
    /// pseudonym; for a public client, returns the subject unchanged. Returns <c>null</c> when a pairwise pseudonym
    /// cannot be opened, so the caller can surface a protocol-level rejection instead of faulting.
    /// </summary>
    public string? ConvertBack(string subject, ClientInfo clientInfo) => clientInfo.SubjectType switch
    {
        SubjectTypes.Pairwise => ConvertBackPairwise(subject, clientInfo),
        _ => subject,
    };

    private string? ConvertBackPairwise(string pseudonym, ClientInfo clientInfo)
    {
        // The pseudonym is client-supplied, so one that does not open is rejected input (null), unlike a missing
        // pairwise configuration, which throws.
        var encryptor = Encryptor(clientInfo);

        byte[] sealedData;
        try
        {
            sealedData = Base64Url.DecodeFromChars(pseudonym);
        }
        catch (FormatException)
        {
            return null;
        }

        var subject = encryptor.Open(sealedData, Sector(clientInfo));
        return subject is not null ? Encoding.UTF8.GetString(subject) : null;
    }

    private DeterministicAeadEncryptor Encryptor(ClientInfo clientInfo)
        => _encryptor ?? throw new InvalidOperationException(
            "A pairwise key must be configured to use pairwise subject identifiers - the tenant's PairwiseSubject " +
            $"(client '{clientInfo.ClientId}' has {nameof(clientInfo.SubjectType)}={clientInfo.SubjectType}).");

    private static byte[] Sector(ClientInfo clientInfo)
        => Encoding.UTF8.GetBytes(PairwiseSectors.Of(clientInfo).Identifier);
}
