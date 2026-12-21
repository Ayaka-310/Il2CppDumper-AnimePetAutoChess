using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace Il2CppDumper
{
    public static class NexusDumper
    {
        public static void Run(string il2cppPath, string metadataPath, string outputDir)
        {
            Console.WriteLine("Initializing MHY01 metadata...");
            var meta = new NexusMetadata(metadataPath, il2cppPath);
            Directory.CreateDirectory(outputDir);
            string outFile = Path.Combine(outputDir, "dump.cs");
            using (var w = new StreamWriter(new FileStream(outFile, FileMode.Create), new UTF8Encoding(false)))
            {
                foreach (var img in meta.Images)
                    w.Write($"// Image {img.Index}: {img.Name} - {img.TypeStart}\n");
                w.Write("\n");
                foreach (var img in meta.Images)
                {
                    for (int ti = (int)img.TypeStart; ti < (int)(img.TypeStart + img.ClassCount); ti++)
                    {
                        if (ti < 0 || ti >= meta.Types.Length) continue;
                        WriteType(w, meta, ti);
                    }
                }
            }
            Console.WriteLine($"Metadata dump complete: {meta.Types.Length} types, {meta.Methods.Length} methods, {meta.Fields.Length} fields -> {outFile}");
            NexusAuxDumper.Run(meta, outputDir);
        }

        private static string ClassMods(NexusTypeDef t)
        {
            var sb = new StringBuilder();
            uint vis = t.Flags & 7u;
            if (vis == 1u || vis == 2u) sb.Append("public ");
            else if (vis == 3u) sb.Append("private ");
            else if (vis == 4u) sb.Append("protected ");
            else if (vis == 5u) sb.Append("internal ");
            else if (vis == 6u) sb.Append("private protected ");
            else if (vis == 7u) sb.Append("protected internal ");
            else sb.Append("internal ");
            bool isInterface = (t.Flags & 0x20u) != 0;
            bool isAbstract = (t.Flags & 0x80u) != 0;
            bool isSealed = (t.Flags & 0x100u) != 0;
            if (isAbstract && isSealed) sb.Append("static ");
            else if (!isInterface && isAbstract) sb.Append("abstract ");
            else if (!t.IsValueType && !t.IsEnum && isSealed) sb.Append("sealed ");
            if (isInterface) sb.Append("interface ");
            else if (t.IsEnum) sb.Append("enum ");
            else if (t.IsValueType) sb.Append("struct ");
            else sb.Append("class ");
            return sb.ToString();
        }

        private static string FieldMods(ushort flags)
        {
            int acc = flags & 7;
            string s = acc switch
            {
                2 => "private protected ",
                3 => "internal ",
                4 => "protected ",
                5 => "protected internal ",
                6 => "public ",
                _ => "private "
            };
            if ((flags & 0x40) != 0) return s + "const ";
            if ((flags & 0x10) != 0) s += "static ";
            if ((flags & 0x20) != 0) s += "readonly ";
            return s;
        }

        private static string MethodMods(ushort flags, bool property = false)
        {
            int acc = flags & 7;
            string s = acc switch
            {
                2 => "private protected ",
                3 => "internal ",
                4 => "protected ",
                5 => "protected internal ",
                6 => "public ",
                _ => "private "
            };
            if ((flags & 0x10) != 0) s += "static ";
            if ((flags & 0x400) != 0) s += "abstract ";
            else if ((flags & 0x40) != 0) s += (flags & 0x100) != 0 ? "virtual " : "override ";
            return s;
        }

        private static void WriteAttributes(TextWriter w, NexusMetadata meta, uint token, string indent)
        {
            foreach (var attr in meta.GetAttributes(token))
                w.Write(indent + "[" + attr + "]\n");
        }

        private static void WriteType(TextWriter w, NexusMetadata meta, int typeIndex)
        {
            var t = meta.Types[typeIndex];
            if (t == null) return;
            var extends = new List<string>();
            if (t.ParentType != -1)
            {
                string parent = meta.TypeName(t.ParentType);
                if (!t.IsValueType && !t.IsEnum && !string.IsNullOrEmpty(parent) && parent != "Object" && parent != "object" && parent != "System.Object")
                    extends.Add(parent);
            }
            for (int i = 0; i < t.InterfaceCount; i++)
            {
                int idx = t.InterfaceStart + i;
                if (idx < 0 || idx >= meta.InterfaceHandles.Length) continue;
                uint h = meta.InterfaceHandles[idx];
                if (h == 0xffffffffu) continue;
                extends.Add(meta.TypeName(unchecked((int)h)));
            }
            w.Write($"\n// Namespace: {t.Namespace}\n");
            WriteAttributes(w, meta, 0x02000000u | (uint)(typeIndex + 1), "");
            w.Write(ClassMods(t));
            w.Write(meta.DisplayTypeDefName(typeIndex, true));
            if (extends.Count > 0) w.Write(" : " + string.Join(", ", extends));
            w.Write($" // TypeDefIndex: {typeIndex}\n{{");

            if (t.FieldCount > 0)
            {
                w.Write("\n\t// Fields\n");
                for (int i = 0; i < t.FieldCount; i++)
                {
                    var f = meta.Fields[t.FieldStart + i];
                    if (f == null) continue;
                    WriteAttributes(w, meta, 0x04000000u | (uint)(f.Index + 1), "\t");
                    string mods = FieldMods(f.TypeAttrs);
                    string nm = meta.TypeName(f.TypeIndex);
                    bool literal = (f.TypeAttrs & 0x40) != 0;
                    string val = f.DefaultValue;
                    if (val != null)
                    {
                        if (literal) w.Write($"\t{mods}{nm} {f.Name} = {val};\n");
                        else w.Write($"\t{mods}{nm} {f.Name} = {val}; // 0x{f.Offset:x}\n");
                    }
                    else if (literal) w.Write($"\t{mods}{nm} {f.Name};\n");
                    else w.Write($"\t{mods}{nm} {f.Name}; // 0x{f.Offset:x}\n");
                }
            }

            if (t.PropertyCount > 0)
            {
                w.Write("\n\t// Properties\n");
                for (int i = 0; i < t.PropertyCount; i++)
                {
                    var p = meta.Properties[t.PropertyStart + i];
                    if (p == null) continue;
                    WriteAttributes(w, meta, 0x17000000u | (uint)(p.Index + 1), "\t");
                    NexusMethod getter = null, setter = null;
                    if (p.GetterIndex != -1 && p.GetterIndex < t.MethodCount)
                        getter = meta.Methods[t.MethodStart + p.GetterIndex];
                    if (p.SetterIndex != -1 && p.SetterIndex < t.MethodCount)
                        setter = meta.Methods[t.MethodStart + p.SetterIndex];
                    bool hasGet = getter != null, hasSet = setter != null;
                    string ptype = hasGet ? meta.TypeName(getter.ReturnType) : string.Empty;
                    if (string.IsNullOrEmpty(ptype) && hasSet && setter.Params.Count > 0) ptype = meta.TypeName(setter.Params[0].TypeIndex);
                    if (string.IsNullOrEmpty(ptype)) ptype = "object";
                    ushort flags = hasGet ? getter.Flags : (hasSet ? setter.Flags : (ushort)0x6);
                    var accs = new List<string>();
                    if (hasGet) accs.Add("get;");
                    if (hasSet) accs.Add("set;");
                    w.Write($"\t{MethodMods(flags, true)}{ptype} {p.Name} {{ {string.Join(" ", accs)} }}\n");
                }
            }

            if (t.MethodCount > 0)
            {
                w.Write("\n\t// Methods\n");
                for (int i = 0; i < t.MethodCount; i++)
                {
                    var m = meta.Methods[t.MethodStart + i];
                    if (m == null) continue;
                    WriteAttributes(w, meta, 0x06000000u | (uint)(m.Index + 1), "\t");
                    if (m.Rva != 0)
                    {
                        string rvah = m.Rva.ToString("X");
                        w.Write($"\n\t// RVA: 0x{rvah} Offset: 0x{rvah} VA: 0x{rvah}\n");
                    }
                    else w.Write("\n\t// RVA: -1 Offset: -1\n");
                    string ret = meta.TypeName(m.ReturnType);
                    if (string.IsNullOrEmpty(ret)) ret = "void";
                    var rts = meta.GetTypeStruct(m.ReturnType);
                    if (rts != null && (rts.Flags & 0x20) != 0)
                    {
                        if (ret.EndsWith("&")) ret = ret.Substring(0, ret.Length - 1);
                        ret = "ref " + ret;
                    }
                    var ps = new List<string>();
                    foreach (var p in m.Params)
                    {
                        var pts = meta.GetTypeStruct(p.TypeIndex);
                        string pt = meta.TypeName(p.TypeIndex);
                        string prefix = "";
                        if (pts != null && (pts.Flags & 0x20) != 0)
                        {
                            if (pt.EndsWith("&")) pt = pt.Substring(0, pt.Length - 1);
                            bool isIn = (pts.Attrs & 1) != 0;
                            bool isOut = (pts.Attrs & 2) != 0;
                            if (isOut && !isIn) prefix = "out ";
                            else if (isIn && !isOut) prefix = "in ";
                            else prefix = "ref ";
                        }
                        else if (pts != null)
                        {
                            if ((pts.Attrs & 1) != 0) prefix += "[In] ";
                            if ((pts.Attrs & 2) != 0) prefix += "[Out] ";
                        }
                        string one = prefix + pt + (string.IsNullOrEmpty(p.Name) || p.Name == "?" ? "" : " " + p.Name);
                        if (p.DefaultValue != null) one += " = " + p.DefaultValue;
                        ps.Add(one);
                    }
                    w.Write($"	{MethodMods(m.Flags)}{ret} {m.Name}{meta.GetGenericContainerParams(m.GenericContainer)}({string.Join(", ", ps)}) {{ }}\n");
                }
            }
            w.Write("}\n");
        }
    }
}
