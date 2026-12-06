using System.Security.Cryptography;
using Crypto.Core.Twofish;
using Xunit;

namespace Crypto.Tests.Twofish;

public sealed class TwofishPrimitiveTests
{
    [Theory]
    [InlineData((byte)0x00, (byte)0xA9, (byte)0x75)]
    [InlineData((byte)0x01, (byte)0x67, (byte)0xF3)]
    [InlineData((byte)0x02, (byte)0xB3, (byte)0xC6)]
    [InlineData((byte)0x03, (byte)0xE8, (byte)0xF4)]
    [InlineData((byte)0x04, (byte)0x04, (byte)0xDB)]
    [InlineData((byte)0x05, (byte)0xFD, (byte)0x7B)]
    [InlineData((byte)0x06, (byte)0xA3, (byte)0xFB)]
    [InlineData((byte)0x07, (byte)0x76, (byte)0xC8)]
    [InlineData((byte)0x08, (byte)0x9A, (byte)0x4A)]
    [InlineData((byte)0x09, (byte)0x92, (byte)0xD3)]
    [InlineData((byte)0x0A, (byte)0x80, (byte)0xE6)]
    [InlineData((byte)0x0B, (byte)0x78, (byte)0x6B)]
    [InlineData((byte)0x0C, (byte)0xE4, (byte)0x45)]
    [InlineData((byte)0x0D, (byte)0xDD, (byte)0x7D)]
    [InlineData((byte)0x0E, (byte)0xD1, (byte)0xE8)]
    [InlineData((byte)0x0F, (byte)0x38, (byte)0x4B)]
    public void QPermutations_MatchReferencePrefix(byte input, byte expectedQ0, byte expectedQ1)
    {
        Assert.Equal(expectedQ0, TwofishQPermutations.Q0(input));
        Assert.Equal(expectedQ1, TwofishQPermutations.Q1(input));
    }

    [Fact]
    public void QPermutations_AreBijectiveOnAllByteValues()
    {
        byte[] q0 = TwofishQPermutations.GetQ0Table();
        byte[] q1 = TwofishQPermutations.GetQ1Table();

        Assert.Equal(256, q0.Distinct().Count());
        Assert.Equal(256, q1.Distinct().Count());
        Assert.Equal(256, q0.Length);
        Assert.Equal(256, q1.Length);

        Assert.Equal(
            "0E645A5E8AF7A03377460F11FB62DCCBE409D403259AF4BE5FDFA22641938FD9",
            Convert.ToHexString(SHA256.HashData(q0)));
        Assert.Equal(
            "FB231E7FD8F1F24B5B212DB76EFE657CA1E2E660429021755ED6ACE57FB49A01",
            Convert.ToHexString(SHA256.HashData(q1)));
    }

    [Theory]
    [InlineData((byte)0x57, (byte)0x83, (byte)0x46)]
    [InlineData((byte)0x01, (byte)0xEF, (byte)0xEF)]
    [InlineData((byte)0x01, (byte)0x5B, (byte)0x5B)]
    [InlineData((byte)0x00, (byte)0xA7, (byte)0x00)]
    public void GfMultiply_UsesTwofishMdsField(byte left, byte right, byte expected)
    {
        Assert.Equal(expected, TwofishField.Multiply(left, right));
    }

    [Fact]
    public void MdsMatrix_MatchesExpectedColumns()
    {
        Assert.Equal(0xEFEF5B01u, TwofishMds.Multiply([0x01, 0x00, 0x00, 0x00]));
        Assert.Equal(0x015BEFEFu, TwofishMds.Multiply([0x00, 0x01, 0x00, 0x00]));
        Assert.Equal(0xEF01EF5Bu, TwofishMds.Multiply([0x00, 0x00, 0x01, 0x00]));
        Assert.Equal(0x5BEF015Bu, TwofishMds.Multiply([0x00, 0x00, 0x00, 0x01]));
    }

    [Fact]
    public void MdsMatrix_ProcessesFourByteVector()
    {
        Assert.Equal(0xB05DB05Eu, TwofishMds.Multiply([0x01, 0x02, 0x03, 0x04]));
    }

    [Fact]
    public void MdsMatrix_RejectsWrongInputLength()
    {
        Assert.Throws<ArgumentException>(() => TwofishMds.Multiply([0x01, 0x02, 0x03]));
    }

    [Fact]
    public void RsMatrix_TransformsEightByteVector()
    {
        Assert.Equal(0x2F062AD7u, TwofishRs.MultiplyToWord([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]));
        Assert.Equal(0xF204791Au, TwofishRs.MultiplyToWord([0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F]));
    }

    [Fact]
    public void RsMatrix_RejectsWrongInputLength()
    {
        Assert.Throws<ArgumentException>(() => TwofishRs.MultiplyToWord([0x00, 0x01, 0x02, 0x03]));
    }

    [Fact]
    public void KeyMaterial_UsesLittleEndianWordsAndReversedRsWords()
    {
        byte[] key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();

        using TwofishKeyMaterial material = TwofishKeyMaterial.Create(key);

        Assert.Equal(new uint[] { 0x03020100u, 0x0B0A0908u }, material.EvenWords.ToArray());
        Assert.Equal(new uint[] { 0x07060504u, 0x0F0E0D0Cu }, material.OddWords.ToArray());
        Assert.Equal(new uint[] { 0xF204791Au, 0x2F062AD7u }, material.SWords.ToArray());
    }

    [Theory]
    [InlineData(16, "F204791A2F062AD7")]
    [InlineData(24, "D8028C00F204791A2F062AD7")]
    [InlineData(32, "0500DFCDD8028C00F204791A2F062AD7")]
    public void KeyMaterial_SupportsAllDefinedKeyLengths(int keyLength, string expectedSWords)
    {
        byte[] key = Enumerable.Range(0, keyLength).Select(value => (byte)value).ToArray();

        using TwofishKeyMaterial material = TwofishKeyMaterial.Create(key);

        uint[] expected = Enumerable.Range(0, expectedSWords.Length / 8)
            .Select(index => Convert.ToUInt32(expectedSWords.Substring(index * 8, 8), 16))
            .ToArray();

        Assert.Equal(expected, material.SWords.ToArray());
    }

    [Fact]
    public void HFunction_MatchesFirstPublishedZeroKeySubkeys()
    {
        using TwofishKeyMaterial material = TwofishKeyMaterial.Create(new byte[16]);

        uint a0 = TwofishHFunction.Compute(0x00000000u, material.EvenWords);
        uint hOdd = TwofishHFunction.Compute(0x01010101u, material.OddWords);
        uint b0 = System.Numerics.BitOperations.RotateLeft(hOdd, 8);

        uint k0 = unchecked(a0 + b0);
        uint k1 = System.Numerics.BitOperations.RotateLeft(unchecked(a0 + 2u * b0), 9);

        Assert.Equal(0x52C54DDEu, k0);
        Assert.Equal(0x11F0626Du, k1);
    }

    [Fact]
    public void HFunction_RejectsUnsupportedWordCount()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => TwofishHFunction.Compute(0, [0x00000000u]));
        Assert.Throws<ArgumentOutOfRangeException>(() => TwofishHFunction.Compute(0, [0u, 0u, 0u, 0u, 0u]));
    }

    [Fact]
    public void KeyMaterial_ClearsDerivedWordsOnDispose()
    {
        TwofishKeyMaterial material = TwofishKeyMaterial.Create(new byte[16]);
        material.Dispose();

        Assert.Throws<ObjectDisposedException>(() => _ = material.EvenWords.Length);
        Assert.Throws<ObjectDisposedException>(() => _ = material.OddWords.Length);
        Assert.Throws<ObjectDisposedException>(() => _ = material.SWords.Length);
    }
}
