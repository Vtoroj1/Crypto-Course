using Crypto.Core.Metadata;
using Crypto.Core.Modes;
using Crypto.Core.Padding;

namespace Crypto.Core.Files;

public sealed record FileContainerMetadata(
    CipherAlgorithm Algorithm,
    BlockCipherMode Mode,
    PaddingScheme Padding,
    int KeySizeBits,
    int Delta,
    long PlaintextLength,
    long CiphertextLength,
    int SaltLength,
    int IvLength);
