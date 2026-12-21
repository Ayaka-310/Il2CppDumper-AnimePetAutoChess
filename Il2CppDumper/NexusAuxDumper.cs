using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Il2CppDumper
{
    public static class NexusAuxDumper
    {
        private static readonly HashSet<string> Keywords = new HashSet<string>(StringComparer.Ordinal)
        { "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor", "bool", "break", "case", "catch", "char", "char16_t", "char32_t", "class", "compl", "const", "constexpr", "const_cast", "continue", "decltype", "default", "delete", "do", "double", "dynamic_cast", "else", "enum", "explicit", "export", "extern", "false", "float", "for", "friend", "goto", "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept", "not", "not_eq", "nullptr", "operator", "or", "or_eq", "private", "protected", "public", "register", "reinterpret_cast", "return", "short", "signed", "sizeof", "static", "static_assert", "static_cast", "struct", "switch", "template", "this", "thread_local", "throw", "true", "try", "typedef", "typeid", "typename", "union", "unsigned", "using", "virtual", "void", "volatile", "wchar_t", "while", "xor", "xor_eq" };

        public static void Run(NexusMetadata meta, string outputDir)
        {
            var gen = new AuxGenerator(meta, outputDir);
            gen.WriteScript();
            gen.WriteHeader();
            Console.WriteLine($"Auxiliary output: script.json, il2cpp.h -> {outputDir}");
        }

        private sealed class AuxGenerator
        {
            private readonly NexusMetadata meta;
            private readonly string outputDir;
            private readonly string[] typeCNames;
            private readonly Dictionary<int, string> typeCName = new Dictionary<int, string>();
            private readonly Dictionary<string, int> usedNames = new Dictionary<string, int>(StringComparer.Ordinal);

            public AuxGenerator(NexusMetadata meta, string outputDir)
            {
                this.meta = meta;
                this.outputDir = outputDir;
                typeCNames = new string[meta.Types.Length];
                for (int i = 0; i < meta.Types.Length; i++)
                {
                    var t = meta.Types[i];
                    if (t == null) continue;
                    string display = meta.DisplayTypeDefName(i, true);
                    string full = string.IsNullOrEmpty(t.Namespace) ? display : t.Namespace + "." + display;
                    string baseName = FixName(full);
                    string name = baseName;
                    int n = 1;
                    while (usedNames.ContainsKey(name)) name = baseName + "_" + (n++);
                    usedNames[name] = i;
                    typeCName[i] = name;
                    typeCNames[i] = name;
                }
            }

            private static string FixName(string str)
            {
                if (string.IsNullOrEmpty(str)) return "_";
                if (Keywords.Contains(str)) str = "_" + str;
                if (Regex.IsMatch(str, "^[0-9]")) return "_" + str;
                return Regex.Replace(str, "[^a-zA-Z0-9_]", "_");
            }

            private bool IsObjectType(int handle)
            {
                int td = meta.TypeDefIndexFromHandle(handle);
                if (td >= 0 && meta.Types[td] != null)
                {
                    var t = meta.Types[td];
                    return t.Name == "Object" && (string.IsNullOrEmpty(t.Namespace) || t.Namespace == "System");
                }
                var ts = meta.GetTypeStruct(handle);
                return ts != null && ts.Type == 28;
            }

            private string CTypeName(int handle, int depth = 0)
            {
                if (depth > 16) return "void*";
                var ts = meta.GetTypeStruct(handle);
                if (ts == null) return "void*";
                switch (ts.Type)
                {
                    case 1: return "void";
                    case 2: return "bool";
                    case 3: return "uint16_t";
                    case 4: return "int8_t";
                    case 5: return "uint8_t";
                    case 6: return "int16_t";
                    case 7: return "uint16_t";
                    case 8: return "int32_t";
                    case 9: return "uint32_t";
                    case 10: return "int64_t";
                    case 11: return "uint64_t";
                    case 12: return "float";
                    case 13: return "double";
                    case 14: return ClassCName(ts, depth);
                    case 15:
                    case 16: return "void*";
                    case 17: return ValueTypeCName(ts, depth);
                    case 18: return ClassCName(ts, depth);
                    case 19:
                    case 30: return "Il2CppObject*";
                    case 20:
                    case 29: return "Il2CppArray*";
                    case 21: return "Il2CppObject*";
                    case 22: return "Il2CppObject*";
                    case 24: return "intptr_t";
                    case 25: return "uintptr_t";
                    case 27: return "void*";
                    case 28: return "Il2CppObject*";
                    default: return "void*";
                }
            }

            private string ClassCName(NexusTypeStruct ts, int depth)
            {
                if (ts.Data < (ulong)meta.Types.Length && meta.Types[(int)ts.Data] != null)
                    return typeCNames[(int)ts.Data] + "_o*";
                return "void*";
            }

            private string ValueTypeCName(NexusTypeStruct ts, int depth)
            {
                if (ts.Data >= (ulong)meta.Types.Length || meta.Types[(int)ts.Data] == null) return "void*";
                var td = meta.Types[(int)ts.Data];
                if (td.IsEnum)
                {
                    for (int i = 0; i < td.FieldCount; i++)
                    {
                        var f = meta.Fields[td.FieldStart + i];
                        if (f != null && f.Name == "value__")
                            return CTypeName(f.TypeIndex, depth + 1);
                    }
                    return "int32_t";
                }
                return typeCNames[(int)ts.Data] + "_o";
            }

            private bool IsByRef(int handle)
            {
                var ts = meta.GetTypeStruct(handle);
                if (ts == null) return false;
                return ts.Type == 16 || (ts.Flags & 0x20) != 0;
            }

            private static string SigChar(NexusTypeStruct ts)
            {
                if (ts == null) return "i";
                switch (ts.Type)
                {
                    case 1: return "v";
                    case 2:
                    case 3:
                    case 4:
                    case 5:
                    case 6:
                    case 7:
                    case 8:
                    case 9: return "i";
                    case 10:
                    case 11: return "j";
                    case 12: return "f";
                    case 13: return "d";
                    default: return "i";
                }
            }

            private int ValueTypeDependency(int handle)
            {
                var ts = meta.GetTypeStruct(handle);
                if (ts == null) return -1;
                if ((ts.Type == 17 || ts.Type == 18) && ts.Data < (ulong)meta.Types.Length)
                {
                    var td = meta.Types[(int)ts.Data];
                    if (td != null && td.IsValueType && !td.IsEnum) return (int)ts.Data;
                }
                return -1;
            }

            private int ParentTypeDefIndex(NexusTypeDef t)
            {
                if (t == null || t.ParentType == -1 || t.IsValueType || t.IsEnum) return -1;
                if (IsObjectType(t.ParentType)) return -1;
                int p = meta.TypeDefIndexFromHandle(t.ParentType);
                if (p < 0 || p == t.Index) return -1;
                return p;
            }

            private string ScriptTypeName(int idx)
            {
                var t = meta.Types[idx];
                string display = meta.DisplayTypeDefName(idx, true);
                return string.IsNullOrEmpty(t.Namespace) ? display : t.Namespace + "." + display;
            }

            public void WriteScript()
            {
                var json = new ScriptJson();
                var addresses = new HashSet<ulong>();
                foreach (var img in meta.Images)
                {
                    int end = (int)(img.TypeStart + img.ClassCount);
                    for (int ti = (int)img.TypeStart; ti < end && ti < meta.Types.Length; ti++)
                    {
                        var td = meta.Types[ti];
                        if (td == null) continue;
                        string typeName = ScriptTypeName(ti);
                        for (int j = 0; j < td.MethodCount; j++)
                        {
                            int mi = td.MethodStart + j;
                            if (mi < 0 || mi >= meta.Methods.Length) continue;
                            var m = meta.Methods[mi];
                            if (m == null || m.Rva == 0 || m.Rva == 0x3a93598UL) continue;
                            string methodName = m.Name + meta.GetGenericContainerParams(m.GenericContainer);
                            string fullName = typeName + "$$" + methodName;
                            var sm = new ScriptMethod
                            {
                                Address = m.Rva,
                                Name = fullName
                            };
                            var typeSignature = new List<string>();
                            var returnTs = meta.GetTypeStruct(m.ReturnType);
                            string ret = CTypeName(m.ReturnType);
                            if (IsByRef(m.ReturnType) && !ret.EndsWith("*")) ret += "*";
                            typeSignature.Add(SigChar(returnTs));
                            var parameterStrs = new List<string>();
                            if ((m.Flags & 0x10) == 0)
                            {
                                var byval = td.ByvalType;
                                string thisType = CTypeName(byval);
                                var thisTs = meta.GetTypeStruct(byval);
                                typeSignature.Add(SigChar(thisTs));
                                parameterStrs.Add(thisType + " __this");
                            }
                            for (int k = 0; k < m.Params.Count; k++)
                            {
                                var p = m.Params[k];
                                string pt = CTypeName(p.TypeIndex);
                                if (IsByRef(p.TypeIndex) && !pt.EndsWith("*")) pt += "*";
                                var pts = meta.GetTypeStruct(p.TypeIndex);
                                typeSignature.Add(SigChar(pts));
                                string pn = string.IsNullOrEmpty(p.Name) ? "p" + k : FixName(p.Name);
                                parameterStrs.Add(pt + " " + pn);
                            }
                            typeSignature.Add("i");
                            parameterStrs.Add("const MethodInfo* method");
                            sm.Signature = ret + " " + FixName(fullName) + " (" + string.Join(", ", parameterStrs) + ");";
                            sm.TypeSignature = string.Concat(typeSignature);
                            json.ScriptMethod.Add(sm);
                            addresses.Add(m.Rva);
                        }
                    }
                }
                json.Addresses = addresses.OrderBy(x => x).ToArray();
                var options = new JsonSerializerOptions { WriteIndented = true, IncludeFields = true };
                File.WriteAllText(Path.Combine(outputDir, "script.json"), JsonSerializer.Serialize(json, options), new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(outputDir, "stringliteral.json"), "[]", new UTF8Encoding(false));
            }

            public void WriteHeader()
            {
                var sb = new StringBuilder();
                sb.Append(HeaderConstants.GenericHeader);
                sb.Append(HeaderConstants.HeaderV29);
                sb.AppendLine("struct Il2CppArray");
                sb.AppendLine("{");
                sb.AppendLine("    Il2CppObject obj;");
                sb.AppendLine("    Il2CppArrayBounds* bounds;");
                sb.AppendLine("    il2cpp_array_size_t max_length;");
                sb.AppendLine("};");
                sb.AppendLine();

                var typeCount = meta.Types.Length;
                var deps = new List<int>[typeCount];
                for (int i = 0; i < typeCount; i++)
                {
                    deps[i] = new List<int>();
                    var t = meta.Types[i];
                    if (t == null) continue;
                    int parent = ParentTypeDefIndex(t);
                    if (parent >= 0) deps[i].Add(parent);
                    for (int j = 0; j < t.FieldCount; j++)
                    {
                        int fi = t.FieldStart + j;
                        if (fi < 0 || fi >= meta.Fields.Length || meta.Fields[fi] == null) continue;
                        var f = meta.Fields[fi];
                        if ((f.TypeAttrs & 0x40) != 0) continue;
                        int dep = ValueTypeDependency(f.TypeIndex);
                        if (dep >= 0 && dep != i) deps[i].Add(dep);
                    }
                }

                for (int i = 0; i < typeCount; i++)
                {
                    if (meta.Types[i] == null) continue;
                    string name = typeCNames[i];
                    sb.AppendLine("struct " + name + "_Fields;");
                    sb.AppendLine("struct " + name + "_c;");
                    sb.AppendLine("struct " + name + "_o;");
                    sb.AppendLine("struct " + name + "_StaticFields;");
                }
                sb.AppendLine();

                var order = new List<int>();
                var state = new byte[typeCount];
                Action<int> visit = null;
                visit = i =>
                {
                    if (state[i] != 0) return;
                    state[i] = 1;
                    foreach (var d in deps[i])
                        if (d >= 0 && d < typeCount && state[d] == 0) visit(d);
                    state[i] = 2;
                    order.Add(i);
                };
                for (int i = 0; i < typeCount; i++)
                    if (meta.Types[i] != null) visit(i);

                foreach (int i in order)
                {
                    var t = meta.Types[i];
                    if (t == null) continue;
                    string name = typeCNames[i];
                    int parent = ParentTypeDefIndex(t);
                    string baseName = parent >= 0 ? typeCNames[parent] + "_Fields" : null;

                    sb.Append("struct " + name + "_Fields");
                    if (!string.IsNullOrEmpty(baseName)) sb.Append(" : " + baseName);
                    sb.AppendLine();
                    sb.AppendLine("{");
                    var usedFieldNames = new HashSet<string>(StringComparer.Ordinal);
                    var staticFields = new List<(string type, string name)>();
                    for (int j = 0; j < t.FieldCount; j++)
                    {
                        int fi = t.FieldStart + j;
                        if (fi < 0 || fi >= meta.Fields.Length || meta.Fields[fi] == null) continue;
                        var f = meta.Fields[fi];
                        if ((f.TypeAttrs & 0x40) != 0) continue;
                        string fname = FixName(f.Name);
                        if (!usedFieldNames.Add(fname)) fname = "_" + (fi - t.FieldStart) + "_" + fname;
                        string ftype = CTypeName(f.TypeIndex);
                        if ((f.TypeAttrs & 0x10) != 0)
                        {
                            staticFields.Add((ftype, fname));
                        }
                        else
                        {
                            sb.AppendLine("    " + ftype + " " + fname + ";");
                        }
                    }
                    sb.AppendLine("};");
                    sb.AppendLine("struct " + name + "_c");
                    sb.AppendLine("{");
                    sb.AppendLine("    Il2CppClass_1 _1;");
                    if (staticFields.Count > 0) sb.AppendLine("    struct " + name + "_StaticFields* static_fields;");
                    else sb.AppendLine("    void* static_fields;");
                    sb.AppendLine("    Il2CppRGCTXData* rgctx_data;");
                    sb.AppendLine("    Il2CppClass_2 _2;");
                    sb.AppendLine("    VirtualInvokeData vtable[32];");
                    sb.AppendLine("};");
                    sb.AppendLine("struct " + name + "_o");
                    sb.AppendLine("{");
                    if (!t.IsValueType)
                    {
                        sb.AppendLine("    " + name + "_c* klass;");
                        sb.AppendLine("    void* monitor;");
                    }
                    sb.AppendLine("    " + name + "_Fields fields;");
                    sb.AppendLine("};");
                    if (staticFields.Count > 0)
                    {
                        sb.AppendLine("struct " + name + "_StaticFields");
                        sb.AppendLine("{");
                        foreach (var sf in staticFields) sb.AppendLine("    " + sf.type + " " + sf.name + ";");
                        sb.AppendLine("};");
                    }
                    sb.AppendLine();
                }
                File.WriteAllText(Path.Combine(outputDir, "il2cpp.h"), sb.ToString(), new UTF8Encoding(false));
            }
        }
    }
}
