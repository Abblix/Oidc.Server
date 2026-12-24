// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.Json.Serialization;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using StackExchange.Redis;

namespace Abblix.SharedSignals.Redis;

/// <summary>
/// Stream registrations on a Redis hash: the durable <see cref="IStreamStore"/> for a transmitter
/// whose streams must outlive its process, without a database of its own.
/// </summary>
/// <remarks>
/// <para>One hash rather than a key per stream, because the dispatcher's view is "every stream at
/// once" on every event: HGETALL over a transmitter's registrations beats a SCAN walking a shared
/// keyspace, and a single key stays valid under Redis Cluster without hash-tag ceremony. The cost of
/// that shape is that the whole registry travels on every dispatched event and lives on one cluster
/// slot - fine for the tens of receivers a transmitter serves, and the reason this store is not the
/// answer for thousands.</para>
/// <para>The key carries the transmitter's own issuer, so two deployments sharing one Redis - a
/// staging and a production, two products - keep separate registries. Without it they would share a
/// hash, and each would read the other's streams out of <see cref="ListAllAsync"/> and deliver its own
/// signed events to the other's receivers.</para>
/// <para>Losing Redis loses registrations - deliberately a tier below a database. The consequence is
/// worth stating plainly: the transmitter stops delivering to everybody until each receiver creates
/// its stream again (SSF 1.0 Section 8.1.1.1), and whether a receiver ever does is a property of that
/// receiver, not of the protocol. A deployment that cannot accept that keeps its registrations in its
/// own database, which is what the interface is for.</para>
/// <para>Registrations carry the receivers' delivery credentials
/// (<c>authorization_header</c>), so this Redis holds secrets and deserves the protection of one:
/// TLS, authentication, and a database of its own.</para>
/// <para>Each partition keeps its streams on a hash of its own, named after the transmitter's hash and the partition,
/// so a transmitter serving tenants reads one tenant's streams without the others'.</para>
/// <para>A stream is written only when it can be read back. A subject in a format of the host's own can be once
/// <see cref="SharedSignalsTransmitterOptions.SubjectConverter"/> holds the converter that knows the format; without
/// it the write is refused with an <see cref="InvalidOperationException"/>, and the stream stays as it was
/// stored.</para>
/// </remarks>
/// <param name="connection">The Redis connection; opening and configuring it is the host's.</param>
/// <param name="options">The transmitter's options, whose issuer the key is scoped by. It is the configured issuer
/// rather than the one a request is answered as, so a deployment answering as many issuers keeps its streams under
/// one name, each tenant's on the partition it is handed where the deployment hands its tenants partitions, and a
/// tenant moving to another issuer keeps its streams.</param>
public sealed partial class RedisStreamStore(IConnectionMultiplexer connection, SharedSignalsTransmitterOptions options)
    : IPartitionedStreamStore
{
    /// <summary>
    /// The store of one partition's streams, on the hash of that partition.
    /// </summary>
    private RedisStreamStore(
        IConnectionMultiplexer connection,
        SharedSignalsTransmitterOptions options,
        string partition,
        RedisStreamStore whole)
        : this(connection, options)
    {
        _partition = partition;
        _serializerOptions = whole._serializerOptions;
        _logger = whole._logger;
    }

    /// <summary>
    /// Creates the store with a log for the streams a listing leaves out because they cannot be read.
    /// </summary>
    /// <param name="connection">The Redis connection; opening and configuring it is the host's.</param>
    /// <param name="options">The transmitter's options, whose issuer the key is scoped by.</param>
    /// <param name="logger">Logs a stored stream that could not be read.</param>
    [ActivatorUtilitiesConstructor]
    public RedisStreamStore(
        IConnectionMultiplexer connection,
        SharedSignalsTransmitterOptions options,
        ILogger<RedisStreamStore> logger)
        : this(connection, options)
    {
        _logger = logger;
    }

    private readonly ILogger _logger = NullLogger.Instance;

    /// <summary>
    /// The partition whose streams this store holds, or null for the transmitter's own hash.
    /// </summary>
    private readonly string? _partition;

    /// <summary>
    /// Enum members travel as their names. The default is the ordinal, which turns reordering a
    /// vocabulary - an edit with no wire consequence anywhere else - into a silent reinterpretation of
    /// every stored registration: <see cref="StreamSubjectsMode.All"/> would read back as
    /// <see cref="StreamSubjectsMode.None"/>, and a stream covering everyone would cover nobody.
    /// </summary>
    private static readonly JsonSerializerOptions BuiltInFormats = new()
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly JsonSerializerOptions _serializerOptions = options.SubjectConverter is { } subjects
        ? new JsonSerializerOptions(BuiltInFormats) { Converters = { subjects } }
        : BuiltInFormats;

    private RedisKey HashKey
        => _partition is null ? TransmitterKey : $"{TransmitterKey}:{Uri.EscapeDataString(_partition)}";

    private string TransmitterKey
        => $"{nameof(Abblix)}.{nameof(SharedSignals)}:{nameof(RedisStreamStore)}:"
           + Uri.EscapeDataString(options.Issuer);

    private readonly IDatabase _database = connection.GetDatabase();

    /// <inheritdoc />
    public IStreamStore Partition(string partition)
    {
        ArgumentException.ThrowIfNullOrEmpty(partition);
        return new RedisStreamStore(connection, options, partition, this);
    }

    /// <summary>
    /// The exact text a stored stream carries when its version is <paramref name="version"/>.
    /// </summary>
    /// <remarks>
    /// Compared as a substring of the stored document rather than by parsing it, so the script
    /// needs no JSON library and works on every server that speaks Lua. The property name and the
    /// quoting are what make the match exact: a version is a 32-character hex string, so the
    /// needle cannot occur anywhere else in the document. Nor can either needle be forged by
    /// anything a receiver supplies - a quote inside a JSON string value is escaped, so the raw
    /// sequence only ever appears where the serializer put it.
    /// </remarks>
    /// <param name="version">The version a caller believes is on record.</param>
    private static string VersionMarkerOf(string version) => $"{AnyVersionMarker}{version}\"";

    /// <summary>
    /// The text a stored stream carries when it has any version at all.
    /// </summary>
    /// <remarks>
    /// Its ABSENCE is what a caller holding no version is judged against. Versions arrived after this
    /// store had been shipping, so registrations written by the earlier build carry no such member,
    /// and a caller reading one is handed null - matching it against a version marker would refuse
    /// every write to that stream for as long as it exists, while telling the receiver it lost a race
    /// that never happened.
    /// </remarks>
    private const string AnyVersionMarker = "\"version\":\"";

    /// <summary>
    /// Joins receiver and stream into the hash field. Both parts are escaped before the separator
    /// joins them: the receiver id is whatever the host's authentication produced and may contain
    /// anything, and a composite key that trusts its inputs' alphabet is ambiguous the day one input
    /// widens - <c>("a|b", "c")</c> and <c>("a", "b|c")</c> address one field unescaped.
    /// </summary>
    private static RedisValue FieldOf(string receiverId, string streamId)
        => $"{Uri.EscapeDataString(receiverId)}|{Uri.EscapeDataString(streamId)}";

    /// <inheritdoc />
    public async Task<bool> TryCreateAsync(StreamState stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        cancellationToken.ThrowIfCancellationRequested();

        // HSETNX: only the field's first writer wins, and Redis itself is the arbiter - a prior
        // existence check would lose the race a concurrent create of the same stream opens.
        return await _database.HashSetAsync(
            HashKey,
            FieldOf(stream.ReceiverId, stream.StreamId),
            Serialize(stream),
            When.NotExists);
    }

    /// <inheritdoc />
    public async Task<StreamState?> FindAsync(
        string receiverId, string streamId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var field = FieldOf(receiverId, streamId);
        var stored = await _database.HashGetAsync(HashKey, field);

        // Unreadable is an error HERE, unlike in the listings below: the caller named this one stream,
        // so answering null would report it as absent and invite a create that then collides.
        return stored.IsNull ? null : Deserialize(stored, field);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<StreamState>> ListAsync(
        string receiverId, CancellationToken cancellationToken = default)
        => (await ListAllAsync(cancellationToken))
            .Where(stream => string.Equals(stream.ReceiverId, receiverId, StringComparison.Ordinal))
            .ToArray();

    /// <inheritdoc />
    public async Task<IReadOnlyList<StreamState>> ListAllAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var entries = await _database.HashGetAllAsync(HashKey);

        // Skipped, unlike in FindAsync: this list is read on EVERY event, and one unreadable entry would stop every
        // signal to every receiver.
        var streams = new List<StreamState>(entries.Length);
        foreach (var entry in entries)
        {
            if (TryDeserialize(entry.Value, out var stream, out var failure))
                streams.Add(stream);
            else
                LogStreamNotRead(failure, entry.Name.ToString(), HashKey.ToString());
        }

        return streams;
    }

    /// <inheritdoc />
    public async Task<bool> UpdateAsync(StreamState stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        cancellationToken.ThrowIfCancellationRequested();

        // One script, not a transaction watching the key: all streams share it, so unrelated writes would abort it and
        // read as a 404. It compares the version too, or an update is lost.
        var (needle, mustBeFound) = stream.Version is { } version
            ? (VersionMarkerOf(version), "1")
            : (AnyVersionMarker, "0");

        var replaced = await _database.ScriptEvaluateAsync(
            """
            local stored = redis.call('HGET', KEYS[1], ARGV[1])
            if not stored then
                return 0
            end
            local present = string.find(stored, ARGV[3], 1, true) ~= nil
            if present ~= (ARGV[4] == '1') then
                return 0
            end
            redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
            return 1
            """,
            [HashKey],
            [FieldOf(stream.ReceiverId, stream.StreamId),
             (RedisValue)Serialize(stream),
             (RedisValue)needle,
             (RedisValue)mustBeFound]);

        return (long)replaced == 1;
    }

    /// <inheritdoc />
    public async Task<bool> DeleteAsync(
        string receiverId, string streamId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return await _database.HashDeleteAsync(HashKey, FieldOf(receiverId, streamId));
    }

    /// <summary>
    /// The document a stream is stored as, carrying a version of its own.
    /// </summary>
    /// <exception cref="InvalidOperationException">The store could not read the document back.</exception>
    private byte[] Serialize(StreamState stream)
    {
        var document = JsonSerializer.SerializeToUtf8Bytes(
            stream with { Version = Guid.NewGuid().ToString("N") }, _serializerOptions);

        // An unreadable document would cost the receiver the whole stream, not just the subject that made it so.
        return TryDeserialize(document, out _, out var failure)
            ? document
            : throw new InvalidOperationException(
                $"The stream was not written to Redis, because it could not be read back. {OwnFormats}", failure);
    }

    private StreamState Deserialize(RedisValue stored, RedisValue field)
        => TryDeserialize(stored, out var stream, out var failure)
            ? stream
            : throw new InvalidOperationException(
                $"The stored stream registration '{field}' could not be read. {OwnFormats}", failure);

    private const string OwnFormats =
        "A subject in a format of the host's own is read with the converter set in "
        + $"{nameof(SharedSignalsTransmitterOptions)}.{nameof(SharedSignalsTransmitterOptions.SubjectConverter)}.";

    private bool TryDeserialize(
        RedisValue stored,
        [NotNullWhen(true)] out StreamState? stream,
        out JsonException? failure)
    {
        failure = null;
        try
        {
            stream = JsonSerializer.Deserialize<StreamState>((byte[]?)stored, _serializerOptions);
        }
        catch (JsonException exception)
        {
            stream = null;
            failure = exception;
        }

        return stream is not null;
    }
}
