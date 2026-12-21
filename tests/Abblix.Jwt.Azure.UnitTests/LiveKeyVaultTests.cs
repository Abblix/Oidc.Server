// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Abblix.Jwt.Azure.UnitTests;

// A stub answers only what the test wrote into it, so only a real vault shows what Key Vault reports.
public sealed class LiveKeyVaultTests : IDisposable
{
    private const string VaultUriVariable = "ABBLIX_LIVE_KEY_VAULT_URI";

    private readonly HttpClient _httpClient = new();

    public void Dispose() => _httpClient.Dispose();

    // An interactive tail: without a managed identity or CLI sign-in, a browser prompt instead of a failure.
    // The token is cached on disk, so re-runs do not prompt again.
    private static TokenCredential Credential()
        => new ChainedTokenCredential(
            new AzureCliCredential(),
            new AzurePowerShellCredential(),
            new InteractiveBrowserCredential(new InteractiveBrowserCredentialOptions
            {
                TokenCachePersistenceOptions = new TokenCachePersistenceOptions { Name = "abblix-live-key-vault" },
            }));

    [Fact]
    public async Task GetKeyVersionsAsync_DoesNotPublishAVersionTheVaultReportsAsDisabled()
    {
        var vaultUri = Environment.GetEnvironmentVariable(VaultUriVariable);
        if (string.IsNullOrWhiteSpace(vaultUri))
        {
            Assert.Skip($"Set {VaultUriVariable} to a vault endpoint to run this against a live vault.");
            return;
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        var uri = new Uri(vaultUri);
        var credential = Credential();

        // Two readers of one vault: the SDK client supplies the expectation and the custodian is what the
        // expectation judges. Deriving both from the custodian would let one defect satisfy itself.
        var keyClient = new KeyClient(uri, credential);
        var custodian = new KeyVaultClient(
            NullLogger<KeyVaultClient>.Instance,
            new AzureKeyVaultOptions { KeyVaultUri = uri },
            credential,
            _httpClient,
            TimeProvider.System);

        var keyNames = await keyClient.GetPropertiesOfKeysAsync(cancellationToken)
            .Select(key => key.Name)
            .ToListAsync(cancellationToken);

        var disabledSeen = 0;
        var publishedAnything = 0;
        foreach (var keyName in keyNames)
        {
            var reported = new List<(string Version, bool Enabled)>();
            await foreach (var version in keyClient.GetPropertiesOfKeyVersionsAsync(keyName, cancellationToken))
                reported.Add((version.Version, version.Enabled == true));

            var published = new List<string>();
            await foreach (var version in custodian.GetKeyVersionsAsync(keyName, cancellationToken))
            {
                // A published version without a kid is itself a defect: the kid is how a verifier addresses the
                // version. Assert rather than suppress, so the run says which key produced one.
                var keyId = version.PublicKey.KeyId;
                Assert.NotNull(keyId);
                published.Add(keyId);
            }

            var expected = reported
                .Where(version => version.Enabled)
                .Select(version => $"{keyName}/{version.Version}")
                .OrderBy(id => id, StringComparer.Ordinal)
                .ToList();

            Assert.Equal(expected, published.OrderBy(id => id, StringComparer.Ordinal).ToList());

            disabledSeen += reported.Count(version => !version.Enabled);
            publishedAnything += published.Count;
        }

        // Checked after the comparisons, so a real mismatch is reported first. With every version enabled,
        // "published exactly the enabled ones" is trivially true.
        Assert.SkipWhen(
            disabledSeen == 0,
            $"No disabled key version in {uri}. Disable one version of any key there and re-run - with every " +
            "version enabled this test cannot fail.");

        // And a custodian that published nothing at all satisfies the comparison for every key, so passing must
        // mean "skips the disabled ones" rather than "returns nothing".
        Assert.True(
            publishedAnything > 0,
            $"The custodian published no key version at all from {uri}, so this run cannot tell a working " +
            "skip from a broken listing.");
    }
}
