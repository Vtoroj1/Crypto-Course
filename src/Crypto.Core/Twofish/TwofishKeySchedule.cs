using System.Numerics;

namespace Crypto.Core.Twofish;

internal sealed class TwofishKeySchedule : IDisposable
{
    private readonly uint[] _subkeys;
    private readonly TwofishSBoxes _sBoxes;
    private bool _disposed;

    private TwofishKeySchedule(uint[] subkeys, TwofishSBoxes sBoxes)
    {
        _subkeys = subkeys;
        _sBoxes = sBoxes;
    }

    public ReadOnlySpan<uint> Subkeys
    {
        get
        {
            ThrowIfDisposed();
            return _subkeys;
        }
    }

    public TwofishSBoxes SBoxes
    {
        get
        {
            ThrowIfDisposed();
            return _sBoxes;
        }
    }

    public static TwofishKeySchedule Create(ReadOnlySpan<byte> key)
    {
        using TwofishKeyMaterial material = TwofishKeyMaterial.Create(key);
        var subkeys = new uint[40];
        TwofishSBoxes? sBoxes = null;

        try
        {
            const uint rho = 0x01010101u;

            for (uint i = 0; i < 20; i++)
            {
                uint aInput = unchecked((2u * i) * rho);
                uint bInput = unchecked((2u * i + 1u) * rho);

                uint a = TwofishHFunction.Compute(aInput, material.EvenWords);
                uint b = BitOperations.RotateLeft(
                    TwofishHFunction.Compute(bInput, material.OddWords),
                    8);

                subkeys[2 * i] = unchecked(a + b);
                subkeys[2 * i + 1] = BitOperations.RotateLeft(
                    unchecked(a + 2u * b),
                    9);
            }

            sBoxes = TwofishSBoxes.Create(material.SWords);
            return new TwofishKeySchedule(subkeys, sBoxes);
        }
        catch
        {
            Array.Clear(subkeys, 0, subkeys.Length);
            sBoxes?.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        Array.Clear(_subkeys, 0, _subkeys.Length);
        _sBoxes.Dispose();
        _disposed = true;
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);
}
