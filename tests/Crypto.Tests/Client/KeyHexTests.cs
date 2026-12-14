using Crypto.Client.Security;
using Xunit;

namespace Crypto.Tests.Client;

public sealed class KeyHexTests
{
    [Theory]
    [InlineData(128, 16)]
    [InlineData(192, 24)]
    [InlineData(256, 32)]
    public void Parse_AcceptsSupportedKeySizes(int bits, int expectedBytes)
    {
        string hex = new string('A', expectedBytes * 2);

        byte[] key = KeyHex.Parse(hex, bits);

        Assert.Equal(expectedBytes, key.Length);
        Assert.All(key, value => Assert.Equal((byte)0xAA, value));
    }

    [Fact]
    public void Parse_AcceptsPrefixSpacesAndHyphens()
    {
        byte[] key = KeyHex.Parse("0x0011-2233 4455 6677 8899 AABB CCDD EEFF", 128);

        Assert.Equal(Convert.FromHexString("00112233445566778899AABBCCDDEEFF"), key);
    }

    [Theory]
    [InlineData("001122", 128)]
    [InlineData("GG112233445566778899AABBCCDDEEFF", 128)]
    [InlineData("00112233445566778899AABBCCDDEEFF", 192)]
    public void Parse_RejectsInvalidLengthOrCharacters(string value, int bits)
    {
        Assert.Throws<FormatException>(() => KeyHex.Parse(value, bits));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(64)]
    [InlineData(160)]
    public void Parse_RejectsUnsupportedKeySize(int bits)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => KeyHex.Parse("00", bits));
    }
}
