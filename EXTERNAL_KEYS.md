# External key custodians

How signing and encryption keys that live outside the process - in an HSM, a cloud KMS, or a vault - are used. Vault or OpenBao Transit and Azure Key Vault ship as packages; any other plugs in through the same seam (see [Bringing your own custodian](#bringing-your-own-custodian)). This document is the shared model. It applies to every custodian package:

| Package                                                                 | Custodian                         |
|-------------------------------------------------------------------------|-----------------------------------|
| [Abblix.JWT.Vault](https://www.nuget.org/packages/Abblix.JWT.Vault) | HashiCorp Vault / OpenBao Transit |
| [Abblix.JWT.Azure](https://www.nuget.org/packages/Abblix.JWT.Azure) | Azure Key Vault                   |

Each package's README covers what is specific to its backend: how to provision the keys, how to authenticate, which algorithms it maps, and what the published `kid` looks like. Everything below is the same whichever one you pick.

## The model

A custodian is whatever holds your keys, or the key that seals them, and uses them on your behalf. With `UseKeysInCustodian` it never hands the private half over; with `UseKeysInProcess` it hands back only a key the library first sealed to it. The library talks to it through one seam, `IKeyCustodian`, with three private operations (sign, unwrap a Content Encryption Key, agree an ECDH-ES shared secret) plus an enumeration of a key's versions and a statement of which key management algorithms it serves. The public halves come back over that same seam, and an OpenID Provider publishes them at `/jwks`.

Wiring is two steps for `UseKeysInCustodian`, three for `UseKeysInProcess` (the third names where the sealed ring lives). They are separate on purpose:

```csharp
builder.Services
    .AddVaultCustodian(vault => { /* which custodian, and how to reach it */ })
    .UseKeysInCustodian();
```

The first step says *which* custodian holds the keys. The second says *how* the library uses it, and that is the security posture, so you name it at the call site. An OpenID Provider names the keys themselves for each tenant, in `TenantDefinition.CustodianKeys` (`new CustodianHeldKeys { SigningKeyName = "oidc-sign" }`), so no two tenants sign with one key, and it refuses to start with keys named for the whole server. A host without the OIDC server names them in the placement call instead: `UseKeysInCustodian(new CustodianHeldKeys { SigningKeyName = "sign" })`.

The second step is required. A custodian registered without it fails at startup, before the HTTP port opens. That failure exists because the alternative is silent and worse: the OIDC server's default key provider reads static keys from each tenant's settings (`TenantDefinition.SigningKeys`), so a half-wired custodian would otherwise serve local keys with a clean log and no complaint. Order matters in one direction only: chain these calls after `AddJsonWebTokens`, because the placement call composes the external crypto backends with their in-process peers, and those peers must already be registered. `AddOidcServices` and `AddOidcCore` perform `AddJsonWebTokens`, so for an OpenID Provider that means after the OIDC registration.

## You do not need the OIDC server for this

The *placement* step lives in [Abblix.JWT](https://www.nuget.org/packages/Abblix.JWT), and so does `AddCustodian<T>` for a custodian of your own; the two backend packages above add only the transport for their vault. Nothing in any of it mentions a client, an endpoint or a discovery document, and nothing in it needs one: a host that signs JSON Web Tokens without being an OpenID Provider - a transmitter signing Security Event Tokens, a service protecting its own state - wires a custodian without the OIDC server anywhere in its graph.

What such a host does not get is the key *provider* an OpenID Provider has, which decides what `/jwks` publishes and what each token is signed with. It reads the placement itself instead:

```csharp
// Which keys the placement named, and the custodian that holds them, are both resolvable.
var keys = provider.GetRequiredService<CustodianHeldKeys>();
var custodian = provider.GetRequiredService<IKeyCustodian>();

var versions = await custodian.GetKeyVersionsAsync(keys.SigningKeyName, cancellationToken).ToListAsync(cancellationToken);
var signingKey = versions
    .ProduceFirst(version => version.CreatedAt, timeProvider.GetUtcNow(), rolloverPropagation)
    .Select(version => version.PublicKey with
    {
        Algorithm = keys.SigningAlgorithm,

        // Falling back to the key NAME matters for a custodian that does not version its keys and leaves the kid
        // unset: signing refuses a key with no kid, because the kid is the custodian's handle for it.
        KeyId = version.PublicKey.KeyId ?? keys.SigningKeyName,
    })
    .First();
```

The key that comes back is public-only, which is the whole signal: the signing seam reads `HasPrivateKey`, finds nothing, and routes the signature to the custodian by `kid`.

The rest of this document is written from an OpenID Provider's side, because that is the host with the most moving parts. Read `/jwks` as "wherever you publish your public keys", `OidcOptions` as "your own settings", and the key provider as "whatever you wrote in place of the block above". Everything about the custodian, the placements, provisioning and rotation applies unchanged.

`rolloverPropagation` is yours to choose here - `OidcOptions.KeyRolloverPropagation`, which the [Rotation](#rotation) section names, belongs to the OIDC server this host does not have. Pick your slowest consumer's key-cache lifetime, and use the same value everywhere the key set is published, or publication and signing drift apart. `ProduceFirst` is the same arithmetic the OIDC server's provider runs, so with that one value chosen the schedule below applies unchanged.

## The two placements

The security posture is a choice, and it has two settings. They differ in one thing: whether the private half ever exists in your process.

`UseKeysInCustodian` keeps it outside. The custodian generates and holds the keys, and every signature and every Content Encryption Key unwrap is a round-trip to it. A compromised process has no long-term private key to leak, because there is none in it.

`UseKeysInProcess` brings it inside. The server generates each key, seals it to a key-encryption key the custodian holds, and keeps the sealed copies in a store you provide. Sealing runs locally on that key's public half, read from the custodian; opening a sealed key is one unwrap round-trip to the custodian, after which signing runs locally. So this is the weaker posture against a process compromise, which can reach every key the pod has opened, and the stronger one against a stolen store, which holds only ciphertext.

```csharp
builder.Services
    .AddVaultCustodian(vault => { /* which custodian, and how to reach it */ })
    .UseKeysInProcess(new MintedKeys { KeyEncryptionKeyName = "oidc-kek" })
    .PersistRingToVaultKeyValue(kv => { /* where the sealed keys live */ });
```

Pick `UseKeysInCustodian` when the private half must never touch the process, and you can pay a round-trip per token for it. Pick `UseKeysInProcess` when you want signing to stay local, at the cost of holding the opened keys in memory, and you have somewhere durable to keep the sealed copies. The rest of this document notes where the two diverge.

## What the guarantee covers

With `UseKeysInCustodian`, the private half never lands in your process, so a compromised process leaks no long-term private key: nothing to exfiltrate, and nothing that outlives the credential. The custodian sees every use and, once you turn its logging on, records it.

It is not a claim that a compromised process is harmless. The process still holds the credential that reaches the custodian, and can therefore ask the custodian to sign anything for as long as that credential is valid. It also holds each unwrapped Content Encryption Key and every token it produces. So scope the credential to the operations the provider actually makes, keep its lifetime short, and alert on the custodian's log: that log, not the process, is the record of what was signed.

With `UseKeysInProcess`, the guarantee moves from the process to the store. At rest, every key is sealed to the custodian's key-encryption key, so the store, its backups and its snapshots hold only ciphertext, and losing the store alone loses nothing usable. In memory is another matter: a pod opens every key in its ring to serve them, and the credential it holds will unwrap any entry the custodian decrypts. So a process compromise exposes the whole ring, not just the key in use, and the store's ciphertext stops protecting you once that credential is taken too. Treat a process compromise as a key-exposure event: rotate the signing keys and revoke the credential. Signing is also local here, so the custodian sees only unwraps, never a signature: the external, tamper-evident record of what was signed that `UseKeysInCustodian` gives you does not exist in this placement. If you need that record, keep the custodian-held placement, or emit and independently protect your own signing log.

## Cost of the guarantee

`UseKeysInCustodian` puts a network call on the path of every token, because the private half stays outside:

- Every issued token costs at least two round-trips: at least one to discover the signing key's versions (some backends read each version separately), and one to sign. Decrypting inbound encrypted material, an encrypted request object or client assertion, adds an unwrap; issuing an encrypted token adds nothing, because it is wrapped to the recipient's public key locally. The signature check itself is local, because it runs on the published public halves, but the server lists the key versions before checking a token it issued itself, at userinfo, introspection, revocation, refresh and token exchange.
- The provider does not cache: it lists key versions on every call, so without a short-lived cache in front of it, every `/jwks` hit, every token issuance and every check of a token the server issued reaches the custodian. `/jwks` is public and unauthenticated, so an uncached provider lets any client or scraper amplify load and cost onto the custodian and trip its rate limits, which then stops token issuance too. Wrap the registered `IAuthServiceKeysProvider` in a short-lived cache in production; versions change on human timescales, so the cache does not hide a rotation. Register the wrapper on the `IServiceCollection` the server is added to, not only through a third-party container's own API: that registration is how the server tells a provider of yours from its own without building it. Behind such a wrapper the server still refuses at startup a tenant that names no custodian key, two tenants naming one key, or an encryption algorithm the custodian does not serve.
- Availability is coupled. A custodian that is unreachable, sealed or throttling means no tokens issued: the token endpoint answers 503 (the Vault and Azure packages name no wait, so it carries no `Retry-After`). Through such a temporary failure `/jwks` keeps publishing the last key set the pod read, so relying parties keep verifying tokens already issued; a pod that has not read the set since it started has nothing to publish. A failure the custodian reports as permanent, such as a key that is gone, is not served from that copy, and `/jwks` answers 500. The copy can still hold a key you retired: one disabled after the pod's last read, and with Vault and a configured login, a key whose read you revoked, because Vault's refusal of the login's token counts as temporary. Restart the pods after retiring a key that way. Size the custodian for your peak token rate and set an explicit HTTP timeout.
- The latency lands on the token endpoint, not at startup.

`UseKeysInProcess` moves that cost off the token path and onto a schedule. Signing runs locally, so a token costs no round-trip. The custodian is reached on every refresh of the ring, which each pod runs at half the propagation window: one read of the key-encryption key's versions and one unwrap for every key the ring holds, for each tenant, whether or not that pod minted the key. Minting itself is local, but each mint reads the key-encryption key's public half from the custodian, so a pod cannot mint during an outage. A custodian outage does not stop a pod signing with keys it has already opened, but a pod starting cold does not start, and once a period rotates, a pod that did not mint the new key cannot open it until the custodian returns. Plan your outage tolerance around the rotation interval, not just steady state. In exchange you run a store: durable, reachable from every pod, and the one piece of shared state the other placement does without.

Your backend's README gives the concrete numbers and the store it uses.

## Provisioning

The keys are yours, not the library's, and what you create depends on the placement.

For `UseKeysInCustodian`, create the signing key (and an encryption key if you issue encrypted tokens) in the custodian before the first run, and keep them non-exportable: a key that can be exported, or backed up in the clear, defeats the point of holding it there. Grant the provider's credential only the operations it makes: read the key to publish its public halves, sign, and decrypt. It never needs to create, import, delete or export a key.

For `UseKeysInProcess`, create one key-encryption key instead. It must be asymmetric, so the server seals against its public half locally, asking the custodian only to read it, and it never signs anything: it only wraps and unwraps the keys the server mints. Grant the credential read and unwrap on that one key, and the store its own read, write, list and delete, since the server enumerates the ring when a pod loads and retires old entries itself. The signing keys are not provisioned by hand; the server mints them, RS256 over RSA-2048 by default, which `SigningAlgorithm` and `RsaKeySize` on `MintedKeys` change.

Nothing in the library can detect an exportable key or an over-broad grant, so both are decisions you own. Your backend's README gives the concrete policy or role for each placement.

## Rotation

Rotation differs by placement, but both overlap old and new so a client with a stale JWKS cache never meets a key it has not seen.

With `UseKeysInCustodian` you rotate in the custodian, and nothing redeploys. Every version of a key is published at `/jwks`, each under its own `kid`. The version the provider signs with is the newest one older than `OidcOptions.KeyRolloverPropagation` (default 1 hour): a new version is published immediately but starts signing only once that window has passed, unless no version has cleared it yet. Then the oldest one signs: the first version of a key signs at once, and one created soon after it still waits for the whole window. Older versions keep verifying and unwrapping until you retire them, so remove one only after every token signed by it has expired.

With `UseKeysInProcess` the server rotates on its own schedule: it mints the next key ahead of time, publishes it, and starts signing with it once the same propagation window and two refreshes of the ring have passed, two hours with the default window (the server sets the key ring's `KeyRingOptions.KeyRolloverPropagation` from `OidcOptions.KeyRolloverPropagation`, over the ring's own setting), then retires the previous one after it is no longer needed. You provision nothing per rotation. Pods do not elect a leader; the first to reach a new period wins it through the store's insert-if-absent write, and the rest read the winner's key. Rotating the key-encryption key needs no re-sealing either: each sealed entry names the version that sealed it, so a new version seals new keys while older entries keep opening under theirs.

To rotate before the schedule does, after a suspected compromise for instance, call `IKeyRings.RotateAsync` with the partitions to rotate: for an OpenID Provider the partition of each tenant, `TenantKey.PartitionOf(tenant)`. The call may come from the service or from a command run beside it, and a command registers the key ring exactly as the service does: the same tenants and tenant store, so it keeps the same partitions, the same key policy and key-encryption key, the same store, and the same `KeyRolloverPropagation`. A command registered otherwise rotates partitions the service does not serve or mints keys of another policy than the service mints.

A partition is refused, with nothing written, when no issuer can be served from it - one outside the ring's fixed set of partitions (`IKeyRingPartitions.Fixed`), or the unnamed one while the partitions come and go - when it holds no key, which is what a wrong store or a name no tenant has looks like, and when what it holds does not open. Otherwise the ring gets one new key for each role it mints, under an id of its own, so a second rotation within a period and two instances rotating at once each add their own key. The new key follows the same rules as a scheduled one: published at once, signing once the same wait has passed, and the key it replaces kept until the new one has signed for the retention period, so a rotation does not withdraw a compromised key; it brings its retirement forward. A rotation writes its keys, and the adopted keys a partition has still to take, and nothing more: the period's key and retirement are left to the service's own refresh, so the schedule does not move and nothing is removed under the command's settings. The instance that rotates serves the new key right away when it holds that ring, and every other instance picks it up on its next refresh without a restart. The answer names each partition whose rotation did not complete, and why (see `IKeyRings.RotateAsync`).

The `/jwks` response carries a `Cache-Control` max-age equal to the propagation window, so a client that honors it never holds a key set for longer than that. A client that keeps its own refresh interval ignores the header, so set the window to the longest JWKS cache lifetime among your clients. With `UseKeysInProcess` each pod re-reads the store at half the window, never more often than once a second and never less often than once a day. A key minted on one pod is missing from the key sets the others publish until they load it, and a client may hold such a set for a whole window, so a new key waits two refreshes on top of the window before it signs. An outage that keeps a pod from loading the key for longer than two refreshes uses that time up. Either way, every pod derives the same active version from the version creation times and these settings, so the deployment needs no coordination beyond the store `UseKeysInProcess` already relies on.

### Watching that rotation is still happening

A ring that has stopped rotating looks exactly like one that is working. It keeps serving the keys it already holds, every signature still verifies, and nothing goes red, while it drifts away from what the other pods hold. So the ring reports when its newest key for a role appeared (`IKeyRings.For(partition).NewestKeyCreatedAt(usage)`), and the age of that key is what separates the two: past the rotation period plus the propagation window, a rotation was due and did not happen.

Read it for a role the ring actually rotates. A role served by a key you adopted, or by one that names no role and so serves every role, has no rotation to be late for, and its age grows without bound while the deployment is perfectly healthy. And it answers about the ring rather than the store, so a custodian that goes briefly unreachable does not make the pod unhealthy - deliberately, because the refresh loop already treats that as a condition to log and carry on from.

No answer at all means the ring holds no key for that role: a pod that has not loaded yet, a custodian that has never answered, and a role nothing mints for are one answer between them. It says the ring cannot speak about the role, not that the role is well or unwell.

With `UseKeysInProcess` a background service refreshes the ring on a timer and mints the next key when its period comes, so the age it reports follows the rotation schedule and a health check can read it as one. The in-memory ring, whose keys never leave the process, mints when it is asked for a key instead, so the age it reports is the age of what it has been asked for.

## Bringing your own custodian

The seam is public. If your keys live somewhere these packages do not cover, implement `IKeyCustodian` and wire it the same way:

```csharp
builder.Services
    .AddCustodian<MyCustodian>()
    .UseKeysInCustodian();
```

`AddCustodian<T>` builds your custodian through the container, so it may depend on your own services. If you registered it yourself instead - as a typed `HttpClient`, or as an instance you built - call `RequireKeyPlacement()` in its place: it registers nothing and only opens the placement choice, which is the step that must not be skipped. Either way the custodian must be a singleton, because the signing and decryption backends that reach it are; a shorter lifetime is refused at the placement call rather than left to pin one scope's custodian for the life of the process.

Implement only the operations your keys need, and the placement narrows that further: `UseKeysInProcess` calls only `UnwrapKeyAsync` (or `AgreeKeyAsync` for an EC key encryption key) and the version enumeration, because the signing runs in the process, while `UseKeysInCustodian` also needs `SignAsync`. A signing-only custodian leaves unwrap and agree unreachable. Address every private operation by the `kid` you published for that key version. Direct encryption (`dir`) and password-based key management (PBES2) have no external form, since the CEK is the secret itself or is derived from it, so they never route to a custodian and fail closed. The key management algorithm of an inbound token is the sender's choice, so answer one your custodian does not serve with null from `UnwrapKeyAsync` or `AgreeKeyAsync`, as you answer a ciphertext that does not open, and log it for the operator: an exception there turns any sender's token into a server fault.

When the custodian itself cannot answer, say which kind of failure it is, because only the custodian knows. Throw `KeyCustodianUnavailableException` for one a later attempt may clear (sealed, unreachable, throttling), passing the wait the backend named if it named one: the OpenID Connect endpoints of both adapters answer 503 with that `Retry-After`. Throw `KeyCustodianFailedException` for one that waiting will not clear, such as a missing permission or a key that is gone: those endpoints answer 500. Neither message reaches their response body. Other endpoints, such as a Shared Signals transmitter's, do not map either exception, so it reaches the host's own error handling.

`ServesKeyManagement` says which key management algorithms your custodian opens, and its answer must match what `UnwrapKeyAsync` and `AgreeKeyAsync` actually open; a signing-only custodian answers false for every algorithm. The host is held to it at startup: a custodian-held encryption key published under an algorithm the custodian does not serve, or a key ring sealed under one, stops the host, and a tenant naming such an encryption key is refused when it is added.

`AgreeKeyAsync` is the seam's answer to ECDH-ES. Neither Vault Transit nor Azure Key Vault exposes a key-agreement primitive, so their packages answer it with null; a backend that does offer one (AWS KMS `DeriveSharedSecret`, or a PKCS#11 HSM) can implement it against the same seam.

## Related

- [Documentation](https://www.abblix.com/en/docs/introduction-to-abblix-oidc-server) and the [Getting Started Guide](https://www.abblix.com/en/docs/getting-started-guide)
- [Abblix.OIDC.Server](https://www.nuget.org/packages/Abblix.OIDC.Server) - the core OpenID Connect server
- [Abblix.JWT](https://www.nuget.org/packages/Abblix.JWT) - JWT signing, encryption and validation
