using System;
using System.IO;

namespace Il2CppDumper
{
    // A zero-based view over the original bytes; never rewrites the input file.
    internal static class MetadataInput
    {
        private const uint Magic = 0xFAB11BAF;
        private const uint WrapperMagic = 0x1357FEDA;
        private const int PayloadOffset = 0x150;

        public static bool IsMetadata(byte[] bytes) =>
            bytes.Length >= 4 && (BitConverter.ToUInt32(bytes, 0) == Magic ||
                                 BitConverter.ToUInt32(bytes, 0) == WrapperMagic ||
                                 BitConverter.ToUInt32(bytes, 0) == NexusMetadata.Magic);

        public static Stream Open(byte[] bytes)
        {
            if (bytes.Length >= 4 && BitConverter.ToUInt32(bytes, 0) == Magic)
                return new MemoryStream(bytes);
            if (bytes.Length < PayloadOffset + 256 ||
                BitConverter.ToUInt32(bytes, 0) != WrapperMagic)
                throw new InvalidDataException("ERROR: Unrecognized metadata input.");
            if (BitConverter.ToUInt32(bytes, PayloadOffset) != Magic)
                throw new InvalidDataException("ERROR: Recognized 0x1357FEDA wrapper, but payload at 0x150 is still encrypted. Supply the decrypted wrapped dat.");
            if (BitConverter.ToUInt32(bytes, PayloadOffset - 8) != 0x45444F43 ||
                BitConverter.ToUInt32(bytes, PayloadOffset - 4) != 0x4C494850)
                throw new InvalidDataException("ERROR: Unexpected wrapped metadata signature.");
            int version = BitConverter.ToInt32(bytes, PayloadOffset + 4);
            int headerSize = BitConverter.ToInt32(bytes, PayloadOffset + 8);
            if (version != 31 || headerSize != 256)
                throw new NotSupportedException($"ERROR: Wrapped metadata layout not validated: version={version}, headerSize={headerSize}.");
            long declaredLength = BitConverter.ToUInt32(bytes, 4);
            if (declaredLength < 264 || declaredLength > bytes.Length - (PayloadOffset - 8))
                throw new InvalidDataException("ERROR: Wrapped metadata length is out of bounds.");
            int payloadLength = checked((int)declaredLength - 8);
            for (int i = 8; i < headerSize; i += 8)
            {
                uint offset = BitConverter.ToUInt32(bytes, PayloadOffset + i);
                uint size = BitConverter.ToUInt32(bytes, PayloadOffset + i + 4);
                if (offset < headerSize || (ulong)offset + size > (ulong)payloadLength)
                    throw new InvalidDataException($"ERROR: Wrapped metadata table {(i - 8) / 8} is out of bounds.");
            }
            Console.WriteLine($"Wrapped metadata: base=0x{PayloadOffset:X}, length={payloadLength}, version={version} (input unchanged).");
            return new MemoryStream(bytes, PayloadOffset, payloadLength, true);
        }
    }
}
