// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Xunit;

namespace Abblix.Jwt.UnitTests;

public class FirstByAlgorithmTests
{
    private static readonly SigningAlgorithmsProvider Signing = RegisteredAlgorithms.Signing;

    private static async IAsyncEnumerable<JsonWebKey> Sequence(params JsonWebKey[] keys)
    {
        foreach (var key in keys)
        {
            await Task.Yield();
            yield return key;
        }
    }

    // Order of arrival decides: a key declaring the algorithm gets no preference over an undeclared one.
    [Fact]
    public async Task TheFirstKeyAbleToPerformTheAlgorithm_IsChosen()
    {
        var rsaDeclaringAnother = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS384);
        var undeclaredRsa = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        undeclaredRsa.Algorithm = null;
        var declaredRsa = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);

        var chosen = await Sequence(rsaDeclaringAnother, undeclaredRsa, declaredRsa)
            .FirstByAlgorithmAsync(SigningAlgorithms.RS256, keyId: null, Signing.CanSign);

        Assert.Same(undeclaredRsa, chosen);
    }

    [Fact]
    public async Task NoKeyAbleToPerformTheAlgorithm_Throws()
    {
        var undeclaredRsa = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        undeclaredRsa.Algorithm = null;

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Sequence(undeclaredRsa).FirstByAlgorithmAsync(SigningAlgorithms.ES256, keyId: null, Signing.CanSign));
    }

    [Fact]
    public async Task APinnedKeyIdMatchingNoKey_Throws()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        key.KeyId = "current";

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Sequence(key).FirstByAlgorithmAsync(SigningAlgorithms.RS256, "retired", Signing.CanSign));
    }

    [Fact]
    public async Task APinnedKeyIdOfAKeyUnableToPerformTheAlgorithm_Throws()
    {
        var ecdsa = JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256);
        ecdsa.KeyId = "k";

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Sequence(ecdsa).FirstByAlgorithmAsync(SigningAlgorithms.RS256, "k", Signing.CanSign));
    }

    // Throwing keeps an encryption pinned to a missing key from issuing the token unencrypted.
    [Fact]
    public async Task APinnedKeyIdMatchingNoKeyWithoutAnAlgorithm_Throws()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        key.KeyId = "current";

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Sequence(key).FirstByAlgorithmAsync(algorithm: null, keyId: "retired", Signing.CanSign));
    }

    [Fact]
    public async Task APinnedKeyId_ChoosesThatKey()
    {
        var current = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        current.KeyId = "current";
        var next = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        next.KeyId = "next";

        Assert.Same(next, await Sequence(current, next).FirstByAlgorithmAsync(SigningAlgorithms.RS256, "next", Signing.CanSign));
    }

    [Fact]
    public async Task TheNoneAlgorithm_ChoosesNoKey()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);

        Assert.Null(await Sequence(key).FirstByAlgorithmAsync(SigningAlgorithms.None, keyId: null, Signing.CanSign));
    }

    [Fact]
    public async Task NoFilterOverNoKeys_ChoosesNoKey()
    {
        Assert.Null(await Sequence().FirstByAlgorithmAsync(algorithm: null, keyId: null, Signing.CanSign));
    }
}
