using Crypto.Core.Abstractions;
using Crypto.Core.Twofish;
using Xunit;

namespace Crypto.Tests.Twofish;

public sealed class TwofishCipherTests
{
    [Theory]
    [InlineData(16, "9F589F5CF6122C32B6BFEC2F2AE8C35A")]
    [InlineData(24, "EFA71F788965BD4453F860178FC19101")]
    [InlineData(32, "57FF739D4DC92C1BD7FC01700CC8216F")]
    public void ZeroKeyAndZeroPlaintext_MatchPublishedFullEncryptionVectors(
        int keyLengthBytes,
        string expectedCiphertextHex)
    {
        var cipher = new TwofishCipher();
        byte[] key = new byte[keyLengthBytes];
        byte[] plaintext = new byte[16];
        byte[] ciphertext = new byte[16];

        using IBlockCipherSession session = cipher.CreateSession(key);
        session.EncryptBlock(plaintext, ciphertext);

        Assert.Equal(Convert.FromHexString(expectedCiphertextHex), ciphertext);
    }

    [Theory]
    [InlineData(16, "9F589F5CF6122C32B6BFEC2F2AE8C35A")]
    [InlineData(24, "EFA71F788965BD4453F860178FC19101")]
    [InlineData(32, "57FF739D4DC92C1BD7FC01700CC8216F")]
    public void PublishedCiphertext_DecryptsToZeroPlaintext(
        int keyLengthBytes,
        string ciphertextHex)
    {
        var cipher = new TwofishCipher();
        byte[] key = new byte[keyLengthBytes];
        byte[] ciphertext = Convert.FromHexString(ciphertextHex);
        byte[] plaintext = new byte[16];

        using IBlockCipherSession session = cipher.CreateSession(key);
        session.DecryptBlock(ciphertext, plaintext);

        Assert.Equal(new byte[16], plaintext);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void EncryptThenDecrypt_RestoresArbitraryBlock(int keyLengthBytes)
    {
        var cipher = new TwofishCipher();
        byte[] key = Enumerable.Range(0, keyLengthBytes)
            .Select(index => (byte)(index * 13 + 7))
            .ToArray();
        byte[] plaintext = Enumerable.Range(0, 16)
            .Select(index => (byte)(index * 17 + 3))
            .ToArray();
        byte[] ciphertext = new byte[16];
        byte[] recovered = new byte[16];

        using IBlockCipherSession session = cipher.CreateSession(key);
        session.EncryptBlock(plaintext, ciphertext);
        session.DecryptBlock(ciphertext, recovered);

        Assert.Equal(plaintext, recovered);
        Assert.NotEqual(plaintext, ciphertext);
    }

    [Fact]
    public void EncryptBlock_SupportsSameInputAndOutputBuffer()
    {
        var cipher = new TwofishCipher();
        byte[] key = new byte[16];
        byte[] block = new byte[16];
        byte[] expected = Convert.FromHexString("9F589F5CF6122C32B6BFEC2F2AE8C35A");

        using IBlockCipherSession session = cipher.CreateSession(key);
        session.EncryptBlock(block, block);

        Assert.Equal(expected, block);
    }

    [Fact]
    public void DecryptBlock_SupportsSameInputAndOutputBuffer()
    {
        var cipher = new TwofishCipher();
        byte[] key = new byte[16];
        byte[] block = Convert.FromHexString("9F589F5CF6122C32B6BFEC2F2AE8C35A");

        using IBlockCipherSession session = cipher.CreateSession(key);
        session.DecryptBlock(block, block);

        Assert.Equal(new byte[16], block);
    }

    [Fact]
    public void Cipher_ExposesExpectedMetadata()
    {
        var cipher = new TwofishCipher();

        Assert.Equal("Twofish", cipher.Name);
        Assert.Equal(16, cipher.BlockSizeBytes);
        Assert.Equal(new[] { 128, 192, 256 }, cipher.SupportedKeySizesBits);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(33)]
    public void CreateSession_RejectsInvalidKeyLength(int keyLengthBytes)
    {
        var cipher = new TwofishCipher();

        Assert.Throws<ArgumentException>(() => cipher.CreateSession(new byte[keyLengthBytes]));
    }

    [Fact]
    public void EncryptBlock_RejectsInvalidBlockSize()
    {
        var cipher = new TwofishCipher();
        using IBlockCipherSession session = cipher.CreateSession(new byte[16]);

        Assert.Throws<ArgumentException>(() => session.EncryptBlock(new byte[15], new byte[16]));
        Assert.Throws<ArgumentException>(() => session.EncryptBlock(new byte[16], new byte[15]));
    }

    [Fact]
    public void DecryptBlock_RejectsInvalidBlockSize()
    {
        var cipher = new TwofishCipher();
        using IBlockCipherSession session = cipher.CreateSession(new byte[16]);

        Assert.Throws<ArgumentException>(() => session.DecryptBlock(new byte[15], new byte[16]));
        Assert.Throws<ArgumentException>(() => session.DecryptBlock(new byte[16], new byte[15]));
    }

    [Fact]
    public void Session_RejectsOperationsAfterDispose()
    {
        var cipher = new TwofishCipher();
        IBlockCipherSession session = cipher.CreateSession(new byte[16]);
        session.Dispose();

        Assert.Throws<ObjectDisposedException>(() => session.EncryptBlock(new byte[16], new byte[16]));
        Assert.Throws<ObjectDisposedException>(() => session.DecryptBlock(new byte[16], new byte[16]));
    }
}
