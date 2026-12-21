using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Globalization;

namespace Il2CppDumper
{
    public sealed class NexusTypeDef
    {
        public int Index;
        public string Name, Namespace, FullName;
        public uint Flags, Bitfield;
        public int ParentType, DeclaringType, ByvalType, GenericContainer;
        public int FieldStart, FieldCount, MethodStart, MethodCount;
        public int PropertyStart, PropertyCount, EventStart, EventCount;
        public int InterfaceStart, InterfaceCount;
        public bool IsEnum => (Bitfield & 1u) != 0 && (Bitfield & 2u) == 0;
        public bool IsValueType => (Bitfield & 1u) != 0;
        public bool IsInterface => (Flags & 0x20u) != 0;
    }

    public sealed class NexusField
    {
        public int Index, Owner;
        public string Name;
        public int TypeIndex;
        public ushort TypeAttrs;
        public uint Offset, OffsetFlags;
        public string DefaultValue;
    }

    public sealed class NexusParam
    {
        public int Index;
        public string Name;
        public int TypeIndex;
        public string DefaultValue;
    }

    public sealed class NexusMethod
    {
        public int Index, Owner;
        public string Name;
        public int ReturnType;
        public List<NexusParam> Params = new List<NexusParam>();
        public ushort Flags, Flags2;
        public ulong Rva;
        public int GenericContainer;
    }

    public sealed class NexusProperty
    {
        public int Index, Owner;
        public string Name;
        public uint Flags;
        public int GetterIndex, SetterIndex;
    }

    public sealed class NexusEvent
    {
        public int Index, Owner;
        public string Name;
        public int TypeIndex;
    }

    public sealed class NexusImage
    {
        public int Index;
        public string Name;
        public uint ClassCount, TypeStart;
    }

    public sealed class NexusGenericParam
    {
        public int Index;
        public string Name;
        public uint OwnerIndex;
        public ushort FlagsRaw;
    }

    public sealed class NexusGenericContainer
    {
        public int Index, Count, Start, OwnerIndex;
        public bool IsMethod;
    }

    public sealed class NexusTypeStruct
    {
        public ulong Data;
        public ushort Attrs;
        public byte Type;
        public byte Flags;
    }

    public sealed class NexusMetadata
    {
        public const uint Magic = 0x0159484Du;
        public const int TypeDefCount = 30432;
        public const int ImageCount = 96;
        public const int GenericParamCount = 4052;
        public const int TypeHandleCount = 114661;

        private const ulong SC1 = 0x02c1a4991bf6aedeUL;
        private const ulong SC2 = 0x1f1c4b2b341ae034UL;
        private const ulong SC3 = 0x34fef1b758798b39UL;
        private const ulong SC4C = 0x782afed033294dafUL;
        private const ulong SC4 = 0x3933edb40e66e596UL;
        private const ulong SC5 = 0x7773ff1f46507b3bUL;
        private const uint SCInc = 0x46507b3bu;
        private const int StringTable = 0xce65c4;
        private const int TypeDefBase = 0xd637cc, TypeDefStride = 0x5c;
        private const int FieldBase = 0x160f820, FieldStride = 12;
        private const int MethodBase = 0x16c308, MethodStride = 32;
        private const int ParamBase = 0xab24a0, ParamStride = 12;
        private const int PropertyBase = 0x14fc980, PropertyStride = 20;
        private const int EventBase = 0x102b368, EventStride = 24;
        private const int InterfaceBase = 0x8f13e0;
        private const int ImageBase = 0x888198, ImageStride = 0x28;
        private const int GenericParamBase = 0xcd2934, GenericParamStride = 20;
        private const int AttributeRangeBase = 0x125dbf4;
        private const uint AttributeRangeBaseId = 0x140cb71fu;
        private const int AttributeDataBase = 0x109edec;
        private const int MethodPointerIndexBase = 0x13123ec;
        private const int FieldDefaultBase = 0x914644, FieldDefaultCount = 0x5035, FieldDefaultStride = 12;
        private const int FieldDefaultDataBase = 0x15de4e0;
        private const int ParamDefaultBase = 0xa9dae8, ParamDefaultCount = 0x1b7a, ParamDefaultStride = 12;
        private const ulong MethodPointerTableVa = 0xbcae720UL;
        private const ulong TypeHandleTableVa = 0xbe59ae0UL;

        private readonly byte[] md;
        private readonly byte[] so;
        private readonly List<ElfSection> sections = new List<ElfSection>();
        private readonly Dictionary<ulong, ulong> relocs = new Dictionary<ulong, ulong>();
        private readonly Dictionary<ulong, string> stringCache = new Dictionary<ulong, string>();
        private readonly Dictionary<int, string> typeNameCache = new Dictionary<int, string>();
        private readonly Dictionary<int, NexTypeCache> typeStructCache = new Dictionary<int, NexTypeCache>();

        public readonly List<NexusImage> Images = new List<NexusImage>();
        public readonly NexusTypeDef[] Types = new NexusTypeDef[TypeDefCount];
        public readonly NexusGenericParam[] GenericParams = new NexusGenericParam[GenericParamCount];
        public readonly NexusGenericContainer[] GenericContainers = new NexusGenericContainer[2540];
        public NexusField[] Fields;
        public NexusMethod[] Methods;
        public NexusProperty[] Properties;
        public NexusEvent[] Events;
        public uint[] InterfaceHandles;
        public Dictionary<uint, List<string>> AttributeMap = new Dictionary<uint, List<string>>();
        public int FieldCount, MethodCount, PropertyCount, EventCount, InterfaceCount;

        private sealed class ElfSection
        {
            public string Name;
            public uint Type;
            public ulong Flags, Addr, Offset, Size;
        }

        private sealed class NexTypeCache
        {
            public ulong Va;
            public NexusTypeStruct Value;
        }

        public static bool HasMagic(byte[] bytes) => bytes != null && bytes.Length >= 4 && BitConverter.ToUInt32(bytes, 0) == Magic;

        public NexusMetadata(string metadataPath, string soPath)
        {
            md = File.ReadAllBytes(metadataPath);
            so = File.ReadAllBytes(soPath);
            if (!HasMagic(md)) throw new InvalidDataException("Not a MHY01 global-metadata.dat");
            ParseSections();
            BuildRelocations();
            ParseGenericParams();
            ParseGenericContainers();
            ParseImages();
            ParseTypeDefs();
            ParseFields();
            ParseMethods();
            ParseProperties();
            ParseEvents();
            ParseInterfaces();
            ParseAttributes();
        }

        private byte U8(int off) => md[off];
        private ushort U16(int off) => BitConverter.ToUInt16(md, off);
        private uint U32(int off) => BitConverter.ToUInt32(md, off);
        private ulong U64(int off) => BitConverter.ToUInt64(md, off);

        private void ParseSections()
        {
            int shoff = (int)BitConverter.ToUInt64(so, 0x28);
            int shentsize = BitConverter.ToUInt16(so, 0x3a);
            int shnum = BitConverter.ToUInt16(so, 0x3c);
            int shstrndx = BitConverter.ToUInt16(so, 0x3e);
            if (shnum == 0 || shstrndx >= shnum || shentsize < 64) return;
            int shstrOff = (int)BitConverter.ToUInt64(so, shoff + shstrndx * shentsize + 0x18);
            for (int i = 0; i < shnum; i++)
            {
                int p = shoff + i * shentsize;
                uint nameOff = BitConverter.ToUInt32(so, p);
                string name = ReadCString(so, shstrOff + (int)nameOff);
                var sec = new ElfSection
                {
                    Name = name,
                    Type = BitConverter.ToUInt32(so, p + 4),
                    Flags = BitConverter.ToUInt64(so, p + 8),
                    Addr = BitConverter.ToUInt64(so, p + 0x10),
                    Offset = BitConverter.ToUInt64(so, p + 0x18),
                    Size = BitConverter.ToUInt64(so, p + 0x20)
                };
                sections.Add(sec);
            }
        }

        private static string ReadCString(byte[] data, int off)
        {
            int end = off;
            while (end < data.Length && data[end] != 0) end++;
            return Encoding.UTF8.GetString(data, off, end - off);
        }

        private long Va2Off(ulong va)
        {
            foreach (var s in sections)
            {
                if (s.Type == 8 || s.Size == 0) continue;
                if (va >= s.Addr && va < s.Addr + s.Size) return (long)(s.Offset + (va - s.Addr));
            }
            return -1;
        }

        private void BuildRelocations()
        {
            var rela = sections.FirstOrDefault(x => x.Name == ".rela.dyn");
            if (rela == null) return;
            long count = (long)(rela.Size / 24);
            for (long i = 0; i < count; i++)
            {
                long p = (long)rela.Offset + i * 24;
                ulong off = BitConverter.ToUInt64(so, (int)p);
                ulong info = BitConverter.ToUInt64(so, (int)p + 8);
                ulong addend = BitConverter.ToUInt64(so, (int)p + 16);
                if ((off >= 0x1971800UL && off < 0x2347bdcUL) ||
                    (off >= 0xba1cf30UL && off < 0xc1b0590UL) ||
                    (off >= 0xc1b7700UL && off < 0xc4e1980UL))
                    relocs[off] = addend;
            }
        }

        private ulong RawQ(ulong va)
        {
            long off = Va2Off(va);
            if (off < 0 || off + 8 > so.Length) return 0;
            return BitConverter.ToUInt64(so, (int)off);
        }

        private ulong ReadPointer(ulong va)
        {
            if (relocs.TryGetValue(va, out var addend)) return addend;
            return RawQ(va);
        }

        public string DecodeToken(ulong tok)
        {
            if (tok == 0x00000000ffffffffUL) return string.Empty;
            if ((tok >> 63) != 0) return tok.ToString("X16");
            if (stringCache.TryGetValue(tok, out var cached)) return cached;
            int length = (int)((tok >> 24) & 0xff);
            int off = StringTable + (int)(tok & 0xffffff);
            uint seed = unchecked((uint)(tok >> 32) ^ (uint)tok);
            ulong Mix(uint s, bool addC5)
            {
                ulong x = unchecked(((ulong)s * SC1) ^ SC3);
                x = unchecked(x * SC2);
                x ^= SC4C;
                x = unchecked(x * SC4);
                if (addC5) x = unchecked(x + SC5);
                return x;
            }
            ulong key = Mix(seed, false);
            var bytes = new byte[length];
            for (int i = 0; i < length; i += 8)
            {
                ulong blk = BitConverter.ToUInt64(md, off + i);
                ulong x = blk ^ key;
                for (int j = 0; j < 8 && i + j < length; j++)
                    bytes[i + j] = (byte)(x >> (8 * j));
                key = Mix(unchecked(seed + (uint)(i / 8 + 1) * SCInc), true);
            }
            int zero = Array.IndexOf(bytes, (byte)0);
            string result = Encoding.UTF8.GetString(bytes, 0, zero >= 0 ? zero : bytes.Length);
            stringCache[tok] = result;
            return result;
        }

        private void ParseGenericParams()
        {
            for (int i = 0; i < GenericParamCount; i++)
            {
                int off = GenericParamBase + i * GenericParamStride;
                ulong nt = unchecked(U64(off) + 0x8d4254b0f7d4ba10UL);
                GenericParams[i] = new NexusGenericParam
                {
                    Index = i,
                    Name = DecodeToken(nt),
                    OwnerIndex = U32(off + 8) ^ 0x67977b3cu,
                    FlagsRaw = U16(off + 0x10)
                };
            }
        }

        private void ParseGenericContainers()
        {
            for (int i = 0; i < 2540; i++)
            {
                int off = 0x1010dac + i * 16;
                uint a = U32(off), b = U32(off + 4), c = U32(off + 8), e = U32(off + 12);
                GenericContainers[i] = new NexusGenericContainer
                {
                    Index = i,
                    Count = (int)(a ^ 0x133518b6u),
                    Start = unchecked((int)(b + 0xfe7783d2u)),
                    IsMethod = c == 0x2541ab4cu,
                    OwnerIndex = unchecked((int)(e ^ 0x412b92c7u))
                };
            }
        }

        private void ParseImages()
        {
            for (int i = 0; i < ImageCount; i++)
            {
                int off = ImageBase + i * ImageStride;
                ulong nt = unchecked(U64(off + 0x10) + 0xaf0dfced9257e8c3UL);
                Images.Add(new NexusImage
                {
                    Index = i,
                    Name = DecodeToken(nt),
                    ClassCount = unchecked(U32(off) + 0xe9d81ed8u),
                    TypeStart = unchecked(U32(off + 0x24) + 0xf0f5f6b7u)
                });
            }
        }

        private void ParseTypeDefs()
        {
            for (int i = 0; i < TypeDefCount; i++)
            {
                int off = TypeDefBase + i * TypeDefStride;
                string name = DecodeToken(unchecked(U64(off + 0x28) ^ 0x5cf9d5684e035d1cUL));
                string ns = DecodeToken(unchecked(U64(off + 0x3c) ^ 0x4d0ff48a5567230dUL));
                var t = new NexusTypeDef
                {
                    Index = i,
                    Name = name,
                    Namespace = ns,
                    FullName = string.IsNullOrEmpty(ns) ? name : ns + "." + name,
                    Flags = unchecked(U32(off + 0x44) + 0xe19421dbu),
                    Bitfield = U32(off + 0x58),
                    ParentType = unchecked((int)(U32(off + 0x14) + 0xd9a76edfu)),
                    DeclaringType = unchecked((int)(U32(off + 0x18) ^ 0x45be70a7u)),
                    ByvalType = unchecked((int)(U32(off + 0x0c) + 0xba3c2d86u)),
                    GenericContainer = unchecked((int)(U32(off + 0x24) + 0xfaf62808u)),
                    FieldStart = unchecked((int)(U32(off + 0x1c) ^ 0x1cb5a4b5u)),
                    FieldCount = U16(off + 0x52) ^ 0xc88f,
                    MethodStart = unchecked((int)(U32(off + 0x30) + 0x9e06f2b5u)),
                    MethodCount = U16(off + 0x56) ^ 0x8d90,
                    PropertyStart = unchecked((int)(U32(off + 0x04) ^ 0x6779b2fau)),
                    PropertyCount = U16(off + 0x50) ^ 0x0ebf,
                    EventStart = unchecked((int)(U32(off + 0x08) + 0xd72af8f7u)),
                    EventCount = (U16(off + 0x4c) + 0x51c8) & 0xffff,
                    InterfaceStart = unchecked((int)(U32(off + 0x10) + 0xa8ec84edu)),
                    InterfaceCount = (U16(off + 0x48) + 0x4953) & 0xffff
                };
                Types[i] = t;
            }
        }

        private uint ReadCompressedUInt32(ref int pos)
        {
            byte read = md[pos++];
            if ((read & 0x80) == 0) return read;
            if ((read & 0xc0) == 0x80) return ((uint)(read & 0x3f) << 8) | md[pos++];
            if ((read & 0xe0) == 0xc0) return ((uint)(read & 0x1f) << 24) | ((uint)md[pos++] << 16) | ((uint)md[pos++] << 8) | md[pos++];
            if (read == 0xf0) { var v = BitConverter.ToUInt32(md, pos); pos += 4; return v; }
            if (read == 0xfe) return uint.MaxValue - 1;
            if (read == 0xff) return uint.MaxValue;
            throw new InvalidDataException("Invalid compressed integer");
        }

        private int ReadCompressedInt32(ref int pos)
        {
            uint encoded = ReadCompressedUInt32(ref pos);
            if (encoded == uint.MaxValue) return int.MinValue;
            bool neg = (encoded & 1) != 0;
            encoded >>= 1;
            return neg ? -(int)(encoded + 1) : (int)encoded;
        }

        private string DecodeDefaultValue(int typeIndex, uint dataIndex)
        {
            var ts = GetTypeStruct(typeIndex);
            if (ts == null) return null;
            int pos = FieldDefaultDataBase + (int)dataIndex;
            if (pos < 0 || pos >= md.Length) return null;
            var inv = CultureInfo.InvariantCulture;
            try
            {
                switch (ts.Type)
                {
                    case 2: return md[pos] != 0 ? "true" : "false";
                    case 3: return "'\\x" + U16(pos).ToString("x") + "'";
                    case 4: return ((sbyte)md[pos]).ToString(inv);
                    case 5: return md[pos].ToString(inv);
                    case 6: return BitConverter.ToInt16(md, pos).ToString(inv);
                    case 7: return BitConverter.ToUInt16(md, pos).ToString(inv);
                    case 8: return ReadCompressedInt32(ref pos).ToString(inv);
                    case 9: return ReadCompressedUInt32(ref pos).ToString(inv);
                    case 10: return BitConverter.ToInt64(md, pos).ToString(inv);
                    case 11: return BitConverter.ToUInt64(md, pos).ToString(inv);
                    case 12: return BitConverter.ToSingle(md, pos).ToString(inv);
                    case 13: return BitConverter.ToDouble(md, pos).ToString(inv);
                    case 14:
                        {
                            int len = ReadCompressedInt32(ref pos);
                            if (len < 0) return "null";
                            if (len > 1000000 || pos + len > md.Length) return null;
                            string s = Encoding.UTF8.GetString(md, pos, len);
                            return "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n").Replace("\r", "\\r").Replace("\t", "\\t") + "\"";
                        }
                    default: return null;
                }
            }
            catch { return null; }
        }

        private void ParseFields()
        {
            int max = 0;
            foreach (var t in Types) if (t.FieldCount > 0) max = Math.Max(max, t.FieldStart + t.FieldCount);
            FieldCount = max;
            Fields = new NexusField[max];
            var fieldDefaults = new Dictionary<int, (int typeIndex, uint dataIndex)>();
            for (int i = 0; i < FieldDefaultCount; i++)
            {
                int off = FieldDefaultBase + i * FieldDefaultStride;
                uint a = U32(off), b = U32(off + 4), c = U32(off + 8);
                if (b == 0xf3d336f7u) continue;
                int fi = (int)(c ^ 0x13a827a3u);
                int ti = unchecked((int)(a + 0x8ff031f2u));
                uint di = b ^ 0x0c2cc908u;
                fieldDefaults[fi] = (ti, di);
            }
            foreach (var t in Types)
            {
                if (t.FieldCount <= 0) continue;
                uint group = (uint)(U32(0x15c095c + t.Index * 4));
                uint block = (uint)U32((int)(0x8f6b20 + (long)group * 12));
                for (int i = 0; i < t.FieldCount; i++)
                {
                    int idx = t.FieldStart + i;
                    int off = FieldBase + idx * FieldStride;
                    ulong nt = unchecked(U64(off) + 0xc35a05a0e8e65f0aUL);
                    int type = unchecked((int)(U32(off + 8) ^ 0x16a84f2au));
                    uint rawOff = (uint)U32((int)(0x819e08 + ((long)block + i) * 4));
                    var ts = GetTypeStruct(type);
                    Fields[idx] = new NexusField
                    {
                        Index = idx, Owner = t.Index, Name = DecodeToken(nt),
                        TypeIndex = type, TypeAttrs = ts != null ? ts.Attrs : (ushort)0,
                        Offset = rawOff & 0xffffffu, OffsetFlags = rawOff & 0xff000000u
                    };
                    if (fieldDefaults.TryGetValue(idx, out var dv))
                        Fields[idx].DefaultValue = DecodeDefaultValue(dv.typeIndex, dv.dataIndex);
                }
            }
        }

        private void ParseMethods()
        {
            var paramDefaults = new Dictionary<int, string>();
            for (int i = 0; i < ParamDefaultCount; i++)
            {
                int off = ParamDefaultBase + i * ParamDefaultStride;
                uint a = U32(off), b = U32(off + 4), c = U32(off + 8);
                if (a == 0x8b447bb5u) continue;
                int pi = unchecked((int)(c - 0x17226edeu));
                uint typeRaw = b ^ 0x0d8eba0du;
                if (typeRaw == 0xffffffffu) continue;
                uint di = a ^ 0x74bb844au;
                paramDefaults[pi] = DecodeDefaultValue((int)typeRaw, di);
            }
            int max = 0;
            foreach (var t in Types) if (t.MethodCount > 0) max = Math.Max(max, t.MethodStart + t.MethodCount);
            MethodCount = max;
            Methods = new NexusMethod[max];
            foreach (var t in Types)
            {
                for (int i = 0; i < t.MethodCount; i++)
                {
                    int idx = t.MethodStart + i;
                    int off = MethodBase + idx * MethodStride;
                    ulong nt = unchecked(U64(off + 0x10) ^ 0x1db2fa8b6038b216UL);
                    var m = new NexusMethod
                    {
                        Index = idx, Owner = t.Index, Name = DecodeToken(nt),
                        ReturnType = unchecked((int)(U32(off + 4) ^ 0x55acb57bu)),
                        Flags = (ushort)(U16(off + 0x18) ^ 0x6c77),
                        Flags2 = (ushort)((U16(off + 0x1a) + 0x3aae) & 0xffff)
                    };
                    int paramStart = unchecked((int)(U32(off + 8) + 0xd95603f0u));
                    int pc = (U8(off + 0x1e) - 0x23) & 0xff;
                    for (int j = 0; j < pc; j++)
                    {
                        int pi = paramStart + j;
                        int po = ParamBase + pi * ParamStride;
                        ulong pnt = unchecked(U64(po) + 0xd5f9637bacb20e76UL);
                        int pt = unchecked((int)(U32(po + 8) + 0x8dff0053u));
                        m.Params.Add(new NexusParam { Index = pi, Name = DecodeToken(pnt), TypeIndex = pt,
                            DefaultValue = paramDefaults.TryGetValue(pi, out var pv) ? pv : null });
                    }
                    uint genericContainer = unchecked(U32(off) + 0xec3099b9u);
                    m.GenericContainer = genericContainer == 0xffffffffu ? -1 : (int)genericContainer;
                    int ptrIdx = U16(MethodPointerIndexBase + idx * 2);
                    if (ptrIdx != 0xffff)
                    {
                        ulong va = ReadPointer(MethodPointerTableVa + (ulong)ptrIdx * 8UL);
                        if (va >= 0x3a48200UL && va < 0xba15f04UL) m.Rva = va;
                    }
                    if ((m.Flags & 0x400) != 0 || genericContainer != 0xffffffffu || t.GenericContainer != -1)
                        m.Rva = 0x3a93598UL;
                    Methods[idx] = m;
                }
            }
        }

        private void ParseProperties()
        {
            int max = 0;
            foreach (var t in Types) if (t.PropertyCount > 0) max = Math.Max(max, t.PropertyStart + t.PropertyCount);
            PropertyCount = max;
            Properties = new NexusProperty[max];
            foreach (var t in Types)
            {
                for (int i = 0; i < t.PropertyCount; i++)
                {
                    int idx = t.PropertyStart + i;
                    int off = PropertyBase + idx * PropertyStride;
                    ulong nt = unchecked(U64(off + 4) + 0xc38e01ccb65ef25fUL);
                    Properties[idx] = new NexusProperty
                    {
                        Index = idx, Owner = t.Index, Name = DecodeToken(nt),
                        Flags = U32(off) ^ 0x5fdd651eu,
                        GetterIndex = unchecked((int)(U32(off + 16) + 0xf4d9c294u)),
                        SetterIndex = unchecked((int)(U32(off + 12) + 0xadc02effu))
                    };
                }
            }
        }

        private void ParseEvents()
        {
            int max = 0;
            foreach (var t in Types) if (t.EventCount > 0) max = Math.Max(max, t.EventStart + t.EventCount);
            EventCount = max;
            Events = new NexusEvent[max];
            foreach (var t in Types)
            {
                for (int i = 0; i < t.EventCount; i++)
                {
                    int idx = t.EventStart + i;
                    int off = EventBase + idx * EventStride;
                    ulong nt = unchecked(U64(off) ^ 0x1ff5b9b66e912282UL);
                    uint raw = U32(off + 0x10);
                    int ti = raw == 0xae79c8b7u ? -1 : unchecked((int)(raw ^ 0x51863748u));
                    Events[idx] = new NexusEvent { Index = idx, Owner = t.Index, Name = DecodeToken(nt), TypeIndex = ti };
                }
            }
        }

        private void ParseInterfaces()
        {
            int max = 0;
            foreach (var t in Types) if (t.InterfaceCount > 0) max = Math.Max(max, t.InterfaceStart + t.InterfaceCount);
            InterfaceCount = max;
            InterfaceHandles = new uint[max];
            for (int i = 0; i < max; i++) InterfaceHandles[i] = U32(InterfaceBase + i * 4);
        }

        private int GetEnumUnderlyingCode(int enumTypeHandle)
        {
            var ts = GetTypeStruct(enumTypeHandle);
            if (ts == null || !IsClassLike(ts.Type) || ts.Data >= (ulong)TypeDefCount) return 8;
            var td = Types[(int)ts.Data];
            if (td == null) return 8;
            for (int i = 0; i < td.FieldCount; i++)
            {
                int fi = td.FieldStart + i;
                if (fi < 0 || fi >= Fields.Length || Fields[fi] == null) continue;
                if (Fields[fi].Name == "value__")
                {
                    var vts = GetTypeStruct(Fields[fi].TypeIndex);
                    if (vts != null) return vts.Type;
                }
            }
            return 8;
        }

        private int ReadEncodedTypeCode(ref int p)
        {
            byte code = md[p++];
            if (code == 0x55)
            {
                int enumTypeHandle = ReadCompressedInt32(ref p);
                return GetEnumUnderlyingCode(enumTypeHandle);
            }
            return code;
        }

        private string RenderConstant(int code, ref int p, int end, out bool ok)
        {
            ok = true;
            var inv = CultureInfo.InvariantCulture;
            if (p < 0 || p >= end) { ok = false; return null; }
            switch (code)
            {
                case 2: { var v = md[p++] != 0; return v ? "true" : "false"; }
                case 3: { if (p + 2 > end) { ok = false; return null; } char c = (char)BitConverter.ToUInt16(md, p); p += 2; return "'" + c + "'"; }
                case 4: { sbyte v = (sbyte)md[p++]; return v.ToString(inv); }
                case 5: { byte v = md[p++]; return v.ToString(inv); }
                case 6: { if (p + 2 > end) { ok = false; return null; } short v = BitConverter.ToInt16(md, p); p += 2; return v.ToString(inv); }
                case 7: { if (p + 2 > end) { ok = false; return null; } ushort v = BitConverter.ToUInt16(md, p); p += 2; return v.ToString(inv); }
                case 8: return ReadCompressedInt32(ref p).ToString(inv);
                case 9: return ReadCompressedUInt32(ref p).ToString(inv);
                case 10: if (p + 8 > end) { ok = false; return null; } { long v = BitConverter.ToInt64(md, p); p += 8; return v.ToString(inv); }
                case 11: if (p + 8 > end) { ok = false; return null; } { ulong v = BitConverter.ToUInt64(md, p); p += 8; return v.ToString(inv); }
                case 12: if (p + 4 > end) { ok = false; return null; } { float v = BitConverter.ToSingle(md, p); p += 4; return v.ToString(inv); }
                case 13: if (p + 8 > end) { ok = false; return null; } { double v = BitConverter.ToDouble(md, p); p += 8; return v.ToString(inv); }
                case 14:
                    {
                        int len = ReadCompressedInt32(ref p);
                        if (len < 0) return "null";
                        if (len > 1000000 || p + len > end) { ok = false; return null; }
                        string st = Encoding.UTF8.GetString(md, p, len);
                        p += len;
                        return "\"" + st.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n").Replace("\r", "\\r").Replace("\t", "\\t") + "\"";
                    }
                case 0xff:
                    {
                        int ti = ReadCompressedInt32(ref p);
                        if (ti < 0) return "null";
                        return "typeof(" + TypeName(ti) + ")";
                    }
            }
            ok = false;
            return null;
        }

        private string RenderAttributeValue(ref int p, int end, out bool ok)
        {
            ok = false;
            if (p < 0 || p >= end) return null;
            int code = md[p++];
            if (code == 0x55)
            {
                int enumTypeHandle = ReadCompressedInt32(ref p);
                code = GetEnumUnderlyingCode(enumTypeHandle);
            }
            if (code == 0xff)
            {
                int ti = ReadCompressedInt32(ref p);
                ok = true;
                if (ti < 0) return "null";
                return "typeof(" + TypeName(ti) + ")";
            }
            if (code == 29)
            {
                int n = ReadCompressedInt32(ref p);
                if (n == -1) { ok = true; return "null"; }
                if (n < 0 || n > 100000) return null;
                int elemCode = ReadEncodedTypeCode(ref p);
                if (p >= end) return null;
                byte different = md[p++];
                var arr = new List<string>();
                for (int i = 0; i < n; i++)
                {
                    if (different == 1) elemCode = ReadEncodedTypeCode(ref p);
                    string v = RenderConstant(elemCode, ref p, end, out bool vok);
                    if (!vok) return null;
                    arr.Add(v);
                }
                ok = true;
                return "new[] { " + string.Join(", ", arr) + " }";
            }
            return RenderConstant(code, ref p, end, out ok);
        }

        private string ReadNamedMemberName(NexusTypeDef owner, bool field, ref int p, int end)
        {
            var decl = owner;
            int memberIndex = ReadCompressedInt32(ref p);
            if (memberIndex < 0)
            {
                memberIndex = -(memberIndex + 1);
                int typeIndex = (int)ReadCompressedUInt32(ref p);
                if (typeIndex >= 0 && typeIndex < Types.Length) decl = Types[typeIndex];
            }
            if (decl == null) return "?";
            if (field)
            {
                int fi = decl.FieldStart + memberIndex;
                if (fi >= 0 && fi < Fields.Length && Fields[fi] != null) return Fields[fi].Name;
            }
            else
            {
                int pi = decl.PropertyStart + memberIndex;
                if (pi >= 0 && pi < Properties.Length && Properties[pi] != null) return Properties[pi].Name;
            }
            return "?";
        }

        private string RenderAttribute(string typeName, NexusTypeDef owner, ref int pos, int end)
        {
            try
            {
                int p = pos;
                uint argumentCount = ReadCompressedUInt32(ref p);
                uint fieldCount = ReadCompressedUInt32(ref p);
                uint propertyCount = ReadCompressedUInt32(ref p);
                var vals = new List<string>();
                for (int i = 0; i < argumentCount; i++)
                {
                    string v = RenderAttributeValue(ref p, end, out bool ok);
                    if (!ok) { pos = p; return typeName; }
                    vals.Add(v);
                }
                for (int i = 0; i < fieldCount; i++)
                {
                    string v = RenderAttributeValue(ref p, end, out bool ok);
                    if (!ok) { pos = p; return typeName; }
                    string mn = ReadNamedMemberName(owner, true, ref p, end);
                    vals.Add(mn + " = " + v);
                }
                for (int i = 0; i < propertyCount; i++)
                {
                    string v = RenderAttributeValue(ref p, end, out bool ok);
                    if (!ok) { pos = p; return typeName; }
                    string mn = ReadNamedMemberName(owner, false, ref p, end);
                    vals.Add(mn + " = " + v);
                }
                pos = p;
                return vals.Count > 0 ? typeName + "(" + string.Join(", ", vals) + ")" : typeName;
            }
            catch
            {
                return typeName;
            }
        }

        private void ParseAttributes()
        {
            var ranges = new List<uint[]>();
            for (int img = 0; img < ImageCount; img++)
            {
                int off = ImageBase + img * ImageStride;
                uint count = unchecked(U32(off + 4) + 0x02ead3f6u + 0xc1e820d8u);
                uint start = U32(off + 0x1c) ^ 0x04b32d91u;
                for (int j = 0; j < count; j++)
                {
                    int roff = AttributeRangeBase + (int)(start + (uint)j) * 8;
                    uint a = U32(roff);
                    uint t = U32(roff + 4) ^ 0x73868762u;
                    ranges.Add(new uint[] { (uint)img, (uint)j, unchecked(a - AttributeRangeBaseId), t });
                }
            }
            int ReadCompressed(int pos, out int next)
            {
                byte x = md[pos]; int p = pos + 1;
                if (x < 0x80) { next = p; return x; }
                if ((x & 0xc0) == 0x80) { next = p + 1; return ((x & 0x3f) << 8) | md[p]; }
                if ((x & 0xe0) == 0xc0) { next = p + 3; return ((x & 0x1f) << 24) | (md[p] << 16) | (md[p + 1] << 8) | md[p + 2]; }
                if (x == 0xf0) { next = p + 4; return (int)BitConverter.ToUInt32(md, p); }
                if (x == 0xff) { next = p; return -1; }
                if (x == 0xfe) { next = p; return -2; }
                next = p; return 0;
            }
            for (int idx = 0; idx < ranges.Count; idx++)
            {
                var r = ranges[idx];
                uint img = r[0], local = r[1], st = r[2], token = r[3];
                uint imageCount = unchecked(U32(ImageBase + (int)img * ImageStride + 4) + 0x02ead3f6u + 0xc1e820d8u);
                if (local + 1 == imageCount) continue;
                uint nextSt = idx + 1 < ranges.Count ? ranges[idx + 1][2] : st + 1;
                if (nextSt < st) nextSt = st;
                int apos = AttributeDataBase + (int)st;
                if (apos < 0 || apos >= md.Length) continue;
                int c = ReadCompressed(apos, out int pos);
                if (c < 0 || c > 100000) c = 0;
                int end = AttributeDataBase + (int)nextSt;
                var attrNames = new List<string>();
                int dataPos = pos + c * 4;
                for (int k = 0; k < c; k++)
                {
                    int cp = pos + k * 4;
                    if (cp + 4 > end || cp + 4 > md.Length) break;
                    uint ctor = BitConverter.ToUInt32(md, cp);
                    if (ctor < (uint)Methods.Length && Methods[ctor] != null)
                    {
                        var owner = Types[Methods[ctor].Owner];
                        if (owner == null) continue;
                        attrNames.Add(RenderAttribute(owner.Name, owner, ref dataPos, end));
                    }
                }
                if (attrNames.Count > 0)
                {
                    if (!AttributeMap.TryGetValue(token, out var list))
                    {
                        list = new List<string>();
                        AttributeMap[token] = list;
                    }
                    list.AddRange(attrNames);
                }
            }
        }

        public string GetGenericContainerParams(int containerIndex)
        {
            if (containerIndex < 0 || containerIndex >= GenericContainers.Length) return string.Empty;
            var c = GenericContainers[containerIndex];
            if (c == null || c.Count <= 0) return string.Empty;
            var names = new List<string>();
            for (int i = 0; i < c.Count; i++)
            {
                int pi = c.Start + i;
                if (pi >= 0 && pi < GenericParams.Length) names.Add(GenericParams[pi].Name);
            }
            return names.Count > 0 ? "<" + string.Join(", ", names) + ">" : string.Empty;
        }

        public string DisplayTypeDefName(int typeIndex, bool includeGenericParams)
        {
            if (typeIndex < 0 || typeIndex >= Types.Length || Types[typeIndex] == null) return "?";
            var t = Types[typeIndex];
            string name = t.Name;
            if (t.GenericContainer != -1)
            {
                int tick = name.IndexOf('`');
                if (tick >= 0) name = name.Substring(0, tick);
                if (includeGenericParams) name += GetGenericContainerParams(t.GenericContainer);
            }
            if (t.DeclaringType != -1)
            {
                int d = TypeDefIndexFromHandle(t.DeclaringType);
                if (d >= 0 && d != typeIndex) name = DisplayTypeDefName(d, includeGenericParams) + "." + name;
            }
            return name;
        }

        public NexusTypeStruct GetTypeStruct(int handle)
        {
            if (handle < 0 || handle >= TypeHandleCount) return null;
            if (typeStructCache.TryGetValue(handle, out var cached)) return cached.Value;
            ulong va = ReadPointer(TypeHandleTableVa + (ulong)handle * 8UL);
            var v = ReadTypeStructAtVa(va);
            typeStructCache[handle] = new NexTypeCache { Va = va, Value = v };
            return v;
        }

        public NexusTypeStruct ReadTypeStructAtVa(ulong va)
        {
            long off = Va2Off(va);
            if (off < 0 || off + 16 > so.Length) return null;
            return new NexusTypeStruct
            {
                Data = ReadPointer(va),
                Attrs = BitConverter.ToUInt16(so, (int)off + 8),
                Type = so[off + 10],
                Flags = so[off + 11]
            };
        }

        private static bool IsClassLike(int code)
        {
            return (code >= 1 && code <= 14) || code == 17 || code == 18 || code == 22 || code == 24 || code == 25 || code == 28;
        }

        public string TypeNameAtVa(ulong va)
        {
            var t = ReadTypeStructAtVa(va);
            if (t == null) return "?";
            return TypeNameFromStruct(t);
        }

        private string TypeNameFromStruct(NexusTypeStruct t)
        {
            string s = TypeNameCore(t);
            if ((t.Flags & 0x20) != 0 && !s.EndsWith("&")) s += "&";
            return s;
        }

        private string TypeNameCore(NexusTypeStruct t)
        {
            int code = t.Type;
            ulong data = t.Data;
            if (IsClassLike(code))
            {
                if (data < (ulong)TypeDefCount) return DisplayTypeDefName((int)data, false);
                return "<type" + code + ">";
            }
            if (code == 15) return TypeNameAtVa(data) + "*";
            if (code == 16) return TypeNameAtVa(data) + "&";
            if (code == 29) return TypeNameAtVa(data) + "[]";
            if (code == 20)
            {
                long off = Va2Off(data);
                if (off < 0) return "?";
                ulong etype = ReadPointer(data);
                int rank = so[off + 8];
                string element = TypeNameAtVa(etype);
                return element + (rank > 1 ? "[" + new string(',', rank - 1) + "]" : "[,]");
            }
            if (code == 21)
            {
                long off = Va2Off(data);
                if (off < 0) return "<genericinst>";
                ulong typePtr = ReadPointer(data);
                ulong instPtr = ReadPointer(data + 8);
                string baseName = TypeNameAtVa(typePtr);
                int tick = baseName.IndexOf('`');
                if (tick >= 0) baseName = baseName.Substring(0, tick);
                if (instPtr == 0) return baseName;
                long ioff = Va2Off(instPtr);
                if (ioff < 0) return baseName;
                int argc = BitConverter.ToInt32(so, (int)ioff);
                ulong argv = ReadPointer(instPtr + 8);
                var args = new List<string>();
                for (int i = 0; i < argc && i < 64; i++)
                {
                    ulong ava = ReadPointer(argv + (ulong)i * 8UL);
                    args.Add(TypeNameAtVa(ava));
                }
                return baseName + "<" + string.Join(",", args) + ">";
            }
            if (code == 19 || code == 30)
            {
                if (data < (ulong)GenericParamCount) return GenericParams[(int)data].Name;
                return (code == 19 ? "!" : "!!") + data;
            }
            if (code == 27) return "fnptr";
            return "<type" + code + ">";
        }

        public string TypeName(int handle)
        {
            if (handle < 0 || handle == -1) return string.Empty;
            if (typeNameCache.TryGetValue(handle, out var cached)) return cached;
            var t = GetTypeStruct(handle);
            string result = t == null ? "?" : TypeNameFromStruct(t);
            result = AliasTypeName(result);
            typeNameCache[handle] = result;
            return result;
        }

        private static string AliasTypeName(string s)
        {
            return s switch
            {
                "Void" => "void",
                "Boolean" => "bool",
                "Char" => "char",
                "SByte" => "sbyte",
                "Byte" => "byte",
                "Int16" => "short",
                "UInt16" => "ushort",
                "Int32" => "int",
                "UInt32" => "uint",
                "Int64" => "long",
                "UInt64" => "ulong",
                "Single" => "float",
                "Double" => "double",
                "String" => "string",
                "Object" => "object",
                "Decimal" => "decimal",
                "IntPtr" => "IntPtr",
                "UIntPtr" => "UIntPtr",
                _ => s
            };
        }

        public int TypeDefIndexFromHandle(int handle)
        {
            var t = GetTypeStruct(handle);
            if (t == null) return -1;
            if (IsClassLike(t.Type) && t.Data < (ulong)TypeDefCount) return (int)t.Data;
            return -1;
        }

        public string NestedTypeName(int typeIndex)
        {
            if (typeIndex < 0 || typeIndex >= TypeDefCount) return "?";
            var t = Types[typeIndex];
            if (t == null) return "?";
            if (t.DeclaringType != -1)
            {
                int d = TypeDefIndexFromHandle(t.DeclaringType);
                if (d >= 0 && d != typeIndex) return NestedTypeName(d) + "." + t.Name;
            }
            return t.Name;
        }

        public IEnumerable<string> GetAttributes(uint token)
        {
            return AttributeMap.TryGetValue(token, out var list) ? list : Enumerable.Empty<string>();
        }
    }
}