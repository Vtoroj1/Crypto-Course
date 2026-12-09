using Crypto.Core.Abstractions;
using System.Security.Cryptography;

namespace Crypto.Core.Modes;

public sealed class CipherModeProcessor : IDisposable
{
    private readonly IBlockCipherSession _session;
    private readonly BlockCipherMode _mode;
    private readonly int _blockSize;
    private readonly int _delta;
    private byte[]? _state;
    private bool _disposed;
    private bool _counterExhausted;

    public CipherModeProcessor(
        IBlockCipher cipher,
        ReadOnlySpan<byte> key,
        BlockCipherMode mode,
        ReadOnlySpan<byte> iv,
        int delta = 1)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        _mode = mode;
        _blockSize = cipher.BlockSizeBytes;
        _delta = delta;

        if (_blockSize <= 0)
        {
            throw new ArgumentException("Размер блока алгоритма должен быть положительным.", nameof(cipher));
        }

        if (mode == BlockCipherMode.RandomDelta && delta <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(delta), "Шаг счётчика должен быть положительным.");
        }

        if (mode == BlockCipherMode.ECB)
        {
            if (!iv.IsEmpty)
            {
                throw new ArgumentException("Режим ECB не использует IV; передайте пустой массив.", nameof(iv));
            }
        }
        else
        {
            if (iv.Length != _blockSize)
            {
                throw new ArgumentException(
                    $"Для режима {mode} IV должен иметь длину {_blockSize} байт.",
                    nameof(iv));
            }

            _state = iv.ToArray();
        }

        _session = cipher.CreateSession(key);
    }

    public int BlockSizeBytes => _blockSize;

    public BlockCipherMode Mode => _mode;

    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        ThrowIfDisposed();
        EnsureBlockLengths(plaintext, ciphertext);

        byte[] input = plaintext.ToArray();
        byte[] temporary = new byte[_blockSize];
        Span<byte> state = _state is null ? Span<byte>.Empty : _state.AsSpan();

        try
        {
            switch (_mode)
            {
                case BlockCipherMode.ECB:
                    _session.EncryptBlock(input, ciphertext);
                    break;

                case BlockCipherMode.CBC:
                    Xor(input, state, temporary);
                    _session.EncryptBlock(temporary, ciphertext);
                    ciphertext.CopyTo(state);
                    break;

                case BlockCipherMode.PCBC:
                    Xor(input, state, temporary);
                    _session.EncryptBlock(temporary, ciphertext);
                    Xor(input, ciphertext, temporary);
                    temporary.AsSpan().CopyTo(state);
                    break;

                case BlockCipherMode.CFB:
                    _session.EncryptBlock(state, temporary);
                    Xor(input, temporary, ciphertext);
                    ciphertext.CopyTo(state);
                    break;

                case BlockCipherMode.OFB:
                    _session.EncryptBlock(state, temporary);
                    temporary.AsSpan().CopyTo(state);
                    Xor(input, state, ciphertext);
                    break;

                case BlockCipherMode.CTR:
                case BlockCipherMode.RandomDelta:
                    EnsureCounterAvailable();
                    _session.EncryptBlock(state, temporary);
                    Xor(input, temporary, ciphertext);
                    _counterExhausted = IncrementCounter(state, _mode == BlockCipherMode.CTR ? 1 : _delta);
                    break;

                default:
                    throw new InvalidOperationException($"Режим {_mode} не поддерживается.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(temporary);
        }
    }

    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        ThrowIfDisposed();
        EnsureBlockLengths(ciphertext, plaintext);

        byte[] input = ciphertext.ToArray();
        byte[] temporary = new byte[_blockSize];
        Span<byte> state = _state is null ? Span<byte>.Empty : _state.AsSpan();

        try
        {
            switch (_mode)
            {
                case BlockCipherMode.ECB:
                    _session.DecryptBlock(input, plaintext);
                    break;

                case BlockCipherMode.CBC:
                    _session.DecryptBlock(input, temporary);
                    Xor(temporary, state, plaintext);
                    input.AsSpan().CopyTo(state);
                    break;

                case BlockCipherMode.PCBC:
                    _session.DecryptBlock(input, temporary);
                    Xor(temporary, state, plaintext);
                    Xor(plaintext, input, temporary);
                    temporary.AsSpan().CopyTo(state);
                    break;

                case BlockCipherMode.CFB:
                    _session.EncryptBlock(state, temporary);
                    Xor(input, temporary, plaintext);
                    input.AsSpan().CopyTo(state);
                    break;

                case BlockCipherMode.OFB:
                    _session.EncryptBlock(state, temporary);
                    temporary.AsSpan().CopyTo(state);
                    Xor(input, state, plaintext);
                    break;

                case BlockCipherMode.CTR:
                case BlockCipherMode.RandomDelta:
                    EnsureCounterAvailable();
                    _session.EncryptBlock(state, temporary);
                    Xor(input, temporary, plaintext);
                    _counterExhausted = IncrementCounter(state, _mode == BlockCipherMode.CTR ? 1 : _delta);
                    break;

                default:
                    throw new InvalidOperationException($"Режим {_mode} не поддерживается.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(temporary);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _session.Dispose();
        if (_state is not null)
        {
            CryptographicOperations.ZeroMemory(_state);
            _state = null;
        }

        _disposed = true;
    }

    private void EnsureBlockLengths(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != _blockSize)
        {
            throw new ArgumentException($"Ожидается входной блок длиной {_blockSize} байт.", nameof(input));
        }

        if (output.Length != _blockSize)
        {
            throw new ArgumentException($"Ожидается выходной буфер длиной {_blockSize} байт.", nameof(output));
        }
    }

    private static void Xor(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination)
    {
        for (int i = 0; i < destination.Length; i++)
        {
            destination[i] = (byte)(left[i] ^ right[i]);
        }
    }

    private static bool IncrementCounter(Span<byte> counter, int delta)
    {
        long carry = delta;
        for (int i = counter.Length - 1; i >= 0 && carry > 0; i--)
        {
            long sum = counter[i] + (carry & 0xFF);
            counter[i] = (byte)(sum & 0xFF);
            carry = (carry >> 8) + (sum >> 8);
        }

        return carry > 0;
    }

    private void EnsureCounterAvailable()
    {
        if (_counterExhausted)
        {
            throw new CryptographicException("Счётчик режима CTR исчерпан; продолжение привело бы к повторному использованию гаммы.");
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(nameof(CipherModeProcessor));
        }
    }
}
