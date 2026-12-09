using System.Text;
using Crypto.Core.Abstractions;
using Crypto.Core.Camellia;
using Crypto.Core.Modes;
using Crypto.Core.Padding;
using Crypto.Core.Twofish;
using Xunit;

namespace Crypto.Tests.Modes;

public sealed class CipherModesTests
{
    public static IEnumerable<object[]> RoundTripCases()
    {
        string[] algorithms = ["Camellia", "Twofish"];
        BlockCipherMode[] modes = Enum.GetValues<BlockCipherMode>();
        PaddingScheme[] paddings =
        [
            PaddingScheme.Zeros,
            PaddingScheme.AnsiX923,
            PaddingScheme.PKCS7,
            PaddingScheme.ISO10126
        ];

        foreach (string algorithm in algorithms)
        foreach (BlockCipherMode mode in modes)
        foreach (PaddingScheme padding in paddings)
        {
            yield return [algorithm, mode, padding];
        }
    }

    [Theory]
    [MemberData(nameof(RoundTripCases))]
    public void EncryptThenDecrypt_RestoresPlaintext(
        string algorithmName,
        BlockCipherMode mode,
        PaddingScheme padding)
    {
        IBlockCipher cipher = CreateCipher(algorithmName);
        byte[] key = Enumerable.Range(0, 16).Select(i => (byte)(i * 7 + 3)).ToArray();
        byte[] iv = mode == BlockCipherMode.ECB
            ? Array.Empty<byte>()
            : Enumerable.Range(0, cipher.BlockSizeBytes).Select(i => (byte)(i * 11 + 1)).ToArray();
        byte[] plaintext = Encoding.UTF8.GetBytes("Two block ciphers should share the same mode processor.");
        const int delta = 7;

        byte[] encrypted = CipherModes.Encrypt(cipher, key, plaintext, mode, iv, padding, delta);
        byte[] decrypted = CipherModes.Decrypt(cipher, key, encrypted, mode, iv, padding, delta);

        Assert.Equal(plaintext, decrypted);
        Assert.NotEmpty(encrypted);
        Assert.Equal(0, encrypted.Length % cipher.BlockSizeBytes);
    }

    [Theory]
    [InlineData("Camellia")]
    [InlineData("Twofish")]
    public void NoPadding_WorksForAlignedInput(string algorithmName)
    {
        IBlockCipher cipher = CreateCipher(algorithmName);
        byte[] key = new byte[16];
        byte[] iv = new byte[16];
        byte[] plaintext = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

        byte[] encrypted = CipherModes.Encrypt(
            cipher, key, plaintext, BlockCipherMode.CTR, iv, PaddingScheme.None);
        byte[] decrypted = CipherModes.Decrypt(
            cipher, key, encrypted, BlockCipherMode.CTR, iv, PaddingScheme.None);

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void NoPadding_RejectsUnalignedInput()
    {
        IBlockCipher cipher = new CamelliaCipher();
        byte[] key = new byte[16];
        byte[] iv = new byte[16];

        Assert.Throws<ArgumentException>(() => CipherModes.Encrypt(
            cipher, key, new byte[17], BlockCipherMode.CBC, iv, PaddingScheme.None));
    }

    [Fact]
    public void Ecb_RejectsIv()
    {
        IBlockCipher cipher = new CamelliaCipher();
        byte[] key = new byte[16];

        Assert.Throws<ArgumentException>(() => CipherModes.Encrypt(
            cipher, key, new byte[1], BlockCipherMode.ECB, new byte[16], PaddingScheme.PKCS7));
    }

    [Fact]
    public void AnsiX923_RejectsNonZeroInteriorPaddingByte()
    {
        byte[] invalidPaddedData = new byte[16];
        invalidPaddedData[^3] = 0x55;
        invalidPaddedData[^1] = 3;

        Assert.Throws<InvalidOperationException>(() =>
            Paddings.RemovePadding(invalidPaddedData, 16, PaddingScheme.AnsiX923));
    }

    [Fact]
    public void Pkcs7_RejectsInconsistentPaddingBytes()
    {
        byte[] invalidPaddedData = new byte[16];
        invalidPaddedData[^1] = 4;
        invalidPaddedData[^2] = 3;
        invalidPaddedData[^3] = 4;
        invalidPaddedData[^4] = 4;

        Assert.Throws<InvalidOperationException>(() =>
            Paddings.RemovePadding(invalidPaddedData, 16, PaddingScheme.PKCS7));
    }

    [Fact]
    public void PaddingToExactBlockLength_AddsFullBlock()
    {
        byte[] data = new byte[16];
        byte[] padded = Paddings.AddPadding(data, 16, PaddingScheme.PKCS7);

        Assert.Equal(32, padded.Length);
        Assert.Equal(16, padded[^1]);
    }

    [Fact]
    public void ZeroPadding_IsLossyForTrailingZeroBytes()
    {
        byte[] original = [0x11, 0x22, 0x00];
        byte[] padded = Paddings.AddPadding(original, 16, PaddingScheme.Zeros);
        byte[] restored = Paddings.RemovePadding(padded, 16, PaddingScheme.Zeros);

        Assert.Equal(new byte[] { 0x11, 0x22 }, restored);
    }

    private static IBlockCipher CreateCipher(string name) => name switch
    {
        "Camellia" => new CamelliaCipher(),
        "Twofish" => new TwofishCipher(),
        _ => throw new ArgumentOutOfRangeException(nameof(name))
    };
}
