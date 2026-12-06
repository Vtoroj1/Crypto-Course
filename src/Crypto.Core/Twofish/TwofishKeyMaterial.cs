using System.Buffers.Binary;

namespace Crypto.Core.Twofish;

internal sealed class TwofishKeyMaterial : IDisposable
{
    private readonly uint[] _evenWords;
    private readonly uint[] _oddWords;
    private readonly uint[] _sWords;
    private bool _disposed;

    private TwofishKeyMaterial(uint[] evenWords, uint[] oddWords, uint[] sWords)
    {
        _evenWords = evenWords;
        _oddWords = oddWords;
        _sWords = sWords;
    }

    public int K => _evenWords.Length;

    public ReadOnlySpan<uint> EvenWords
    {
        get
        {
            ThrowIfDisposed();
            return _evenWords;
        }
    }

    public ReadOnlySpan<uint> OddWords
    {
        get
        {
            ThrowIfDisposed();
            return _oddWords;
        }
    }

    public ReadOnlySpan<uint> SWords
    {
        get
        {
            ThrowIfDisposed();
            return _sWords;
        }
    }

    public static TwofishKeyMaterial Create(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException(
                "Twofish поддерживает ключи длиной 16, 24 или 32 байта.",
                nameof(key));
        }

        int k = key.Length / 8;
        var evenWords = new uint[k];
        var oddWords = new uint[k];
        var sWords = new uint[k];

        try
        {
            for (int i = 0; i < k; i++)
            {
                int evenWordOffset = 8 * i;
                int oddWordOffset = evenWordOffset + 4;

                evenWords[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(evenWordOffset, 4));
                oddWords[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(oddWordOffset, 4));

                uint sWord = TwofishRs.MultiplyToWord(key.Slice(8 * i, 8));
                sWords[k - 1 - i] = sWord;
            }

            return new TwofishKeyMaterial(evenWords, oddWords, sWords);
        }
        catch
        {
            Array.Clear(evenWords, 0, evenWords.Length);
            Array.Clear(oddWords, 0, oddWords.Length);
            Array.Clear(sWords, 0, sWords.Length);
            throw;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        Array.Clear(_evenWords, 0, _evenWords.Length);
        Array.Clear(_oddWords, 0, _oddWords.Length);
        Array.Clear(_sWords, 0, _sWords.Length);
        _disposed = true;
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
