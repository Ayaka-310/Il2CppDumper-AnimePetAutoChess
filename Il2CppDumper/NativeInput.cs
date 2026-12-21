using System;
using System.IO;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;

namespace Il2CppDumper
{
    internal static class NativeInput
    {
        internal sealed class Mapping
        {
            public string Sha256 { get; set; }
            public int BlockSize { get; set; }
            public int Xor { get; set; }
            public string CodeRegistration { get; set; }
            public string MetadataRegistration { get; set; }
            public Dictionary<string, string> Blocks { get; set; }
        }

        public static void RestoreInMemory(byte[] bytes, string mappingPath)
        {
            if (string.IsNullOrEmpty(mappingPath)) return;
            var map = JsonSerializer.Deserialize<Mapping>(File.ReadAllText(mappingPath));
            string actualHash = Convert.ToHexString(SHA256.HashData(bytes));
            if (!actualHash.Equals(map.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Native mapping rejected: input SHA256 mismatch.");
            if (map.BlockSize <= 0 || map.BlockSize > 0x10000 || map.Xor < 0 || map.Xor > 255 || map.Blocks == null)
                throw new InvalidDataException("Native mapping rejected: invalid settings.");
            int Address(string value) => Convert.ToInt32(value.StartsWith("0x") ? value.Substring(2) : value, 16);
            // Capture every source before writing any destination, including overlapping cycles.
            var patches = new List<(int destination, byte[] data)>();
            var occupied = new HashSet<int>();
            foreach (var pair in map.Blocks)
            {
                int dst = Address(pair.Key), src = Address(pair.Value);
                if (dst < 0 || src < 0 || (long)dst + map.BlockSize > bytes.Length || (long)src + map.BlockSize > bytes.Length)
                    throw new InvalidDataException("Native mapping rejected: block outside file.");
                for (int n = 0; n < map.BlockSize; n++)
                    if (!occupied.Add(dst + n)) throw new InvalidDataException("Native mapping rejected: destinations overlap.");
                var data = new byte[map.BlockSize];
                for (int n = 0; n < data.Length; n++) data[n] = (byte)(bytes[src + n] ^ map.Xor);
                patches.Add((dst, data));
            }
            foreach (var patch in patches) Buffer.BlockCopy(patch.data, 0, bytes, patch.destination, patch.data.Length);
            Console.WriteLine($"Restored {patches.Count} native blocks in memory; source SO unchanged.");
        }
    }
}
