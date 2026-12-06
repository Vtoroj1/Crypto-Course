namespace Crypto.Core.Twofish;

internal sealed class TwofishSBoxes : IDisposable
{
    private readonly byte[][] _tables;
    private bool _disposed;

    private TwofishSBoxes(byte[][] tables) => _tables = tables;

    public static TwofishSBoxes Create(ReadOnlySpan<uint> sWords)
    {
        if (sWords.Length is < 2 or > 4)
        {
            throw new ArgumentOutOfRangeException(
                nameof(sWords),
                "Количество слов S должно быть равно 2, 3 или 4.");
        }

        var tables = new byte[4][];
        try
        {
            for (int byteIndex = 0; byteIndex < 4; byteIndex++)
            {
                tables[byteIndex] = new byte[256];
                for (int value = 0; value < 256; value++)
                {
                    tables[byteIndex][value] = TwofishHFunction.ComputeSubstitutedByte(
                        byteIndex,
                        (byte)value,
                        sWords);
                }
            }

            return new TwofishSBoxes(tables);
        }
        catch
        {
            ClearTables(tables);
            throw;
        }
    }

    public uint ComputeG(uint input)
    {
        ThrowIfDisposed();

        Span<byte> substituted = stackalloc byte[4];
        substituted[0] = _tables[0][(byte)input];
        substituted[1] = _tables[1][(byte)(input >> 8)];
        substituted[2] = _tables[2][(byte)(input >> 16)];
        substituted[3] = _tables[3][(byte)(input >> 24)];

        return TwofishMds.Multiply(substituted);
    }

    public byte[] GetTable(int byteIndex)
    {
        ThrowIfDisposed();
        if ((uint)byteIndex >= 4)
        {
            throw new ArgumentOutOfRangeException(nameof(byteIndex));
        }

        return (byte[])_tables[byteIndex].Clone();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        ClearTables(_tables);
        _disposed = true;
    }

    private static void ClearTables(byte[][] tables)
    {
        foreach (byte[]? table in tables)
        {
            if (table is not null)
            {
                Array.Clear(table, 0, table.Length);
            }
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);
}
