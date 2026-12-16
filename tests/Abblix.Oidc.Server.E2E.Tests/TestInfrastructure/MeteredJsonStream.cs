// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// Valid JSON throughout, so a JSON reader never stops early. Produced counts what the client transport pulled:
// the server's reads plus whatever the transport buffers ahead.
public sealed class MeteredJsonStream(string member, long length) : Stream
{
    private readonly byte[] _prefix = Encoding.UTF8.GetBytes($"{{\"{member}\": \"");
    private static readonly byte[] Suffix = Encoding.UTF8.GetBytes("\"}");

    public long Produced { get; private set; }

    public override int Read(byte[] buffer, int offset, int count)
    {
        var written = 0;
        while (written < count && Produced < length)
        {
            buffer[offset + written] = ByteAt(Produced);
            written++;
            Produced++;
        }

        return written;
    }

    private byte ByteAt(long position)
    {
        if (position < _prefix.Length)
            return _prefix[position];

        var fromEnd = length - position;
        if (fromEnd <= Suffix.Length)
            return Suffix[Suffix.Length - fromEnd];

        return (byte)'a';
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
