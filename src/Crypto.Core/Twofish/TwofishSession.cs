using System.Buffers.Binary;
using System.Numerics;
using Crypto.Core.Abstractions;

namespace Crypto.Core.Twofish;

internal sealed class TwofishSession : IBlockCipherSession
{
    private readonly TwofishKeySchedule _keySchedule;
    private bool _disposed;

    public TwofishSession(ReadOnlySpan<byte> key)
    {
        _keySchedule = TwofishKeySchedule.Create(key);
    }

    public int BlockSizeBytes => 16;

    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        ThrowIfDisposed();
        ValidateBlockLengths(plaintext, ciphertext);

        ReadOnlySpan<uint> subkeys = _keySchedule.Subkeys;

        uint r0 = BinaryPrimitives.ReadUInt32LittleEndian(plaintext[..4]) ^ subkeys[0];
        uint r1 = BinaryPrimitives.ReadUInt32LittleEndian(plaintext[4..8]) ^ subkeys[1];
        uint r2 = BinaryPrimitives.ReadUInt32LittleEndian(plaintext[8..12]) ^ subkeys[2];
        uint r3 = BinaryPrimitives.ReadUInt32LittleEndian(plaintext[12..16]) ^ subkeys[3];

        for (int round = 0; round < 16; round++)
        {
            TwofishFOutput f = TwofishRoundFunction.Compute(r0, r1, round, _keySchedule);

            uint next0 = BitOperations.RotateRight(r2 ^ f.First, 1);
            uint next1 = BitOperations.RotateLeft(r3, 1) ^ f.Second;
            uint next2 = r0;
            uint next3 = r1;

            r0 = next0;
            r1 = next1;
            r2 = next2;
            r3 = next3;
        }

        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext[..4], r2 ^ subkeys[4]);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext[4..8], r3 ^ subkeys[5]);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext[8..12], r0 ^ subkeys[6]);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext[12..16], r1 ^ subkeys[7]);
    }

    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        ThrowIfDisposed();
        ValidateBlockLengths(ciphertext, plaintext);

        ReadOnlySpan<uint> subkeys = _keySchedule.Subkeys;

        uint r2 = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext[..4]) ^ subkeys[4];
        uint r3 = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext[4..8]) ^ subkeys[5];
        uint r0 = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext[8..12]) ^ subkeys[6];
        uint r1 = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext[12..16]) ^ subkeys[7];

        for (int round = 15; round >= 0; round--)
        {
            uint previous0 = r2;
            uint previous1 = r3;

            TwofishFOutput f = TwofishRoundFunction.Compute(
                previous0,
                previous1,
                round,
                _keySchedule);

            uint previous2 = BitOperations.RotateLeft(r0, 1) ^ f.First;
            uint previous3 = BitOperations.RotateRight(r1 ^ f.Second, 1);

            r0 = previous0;
            r1 = previous1;
            r2 = previous2;
            r3 = previous3;
        }

        BinaryPrimitives.WriteUInt32LittleEndian(plaintext[..4], r0 ^ subkeys[0]);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext[4..8], r1 ^ subkeys[1]);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext[8..12], r2 ^ subkeys[2]);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext[12..16], r3 ^ subkeys[3]);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _keySchedule.Dispose();
        _disposed = true;
    }

    private static void ValidateBlockLengths(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != 16)
        {
            throw new ArgumentException("Twofish обрабатывает блоки ровно по 16 байт.", nameof(input));
        }

        if (output.Length != 16)
        {
            throw new ArgumentException("Буфер результата должен иметь длину ровно 16 байт.", nameof(output));
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);
}
