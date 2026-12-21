using System;
using System.IO;
using System.Text.Json;

namespace Il2CppDumper
{
    internal static class MetadataExport
    {
        public static void Run(Metadata m, string directory)
        {
            Directory.CreateDirectory(directory);
            using var output = new StreamWriter(Path.Combine(directory, "metadata.jsonl"));
            void Write(object value) => output.WriteLine(JsonSerializer.Serialize(value));
            Write(new { kind = "summary", version = m.Version, images = m.imageDefs.Length, types = m.typeDefs.Length, methods = m.methodDefs.Length, fields = m.fieldDefs.Length, nativeAddressesAvailable = false });
            for (int i = 0; i < m.imageDefs.Length; i++)
            {
                var d = m.imageDefs[i];
                Write(new { kind = "image", index = i, name = m.GetStringFromIndex(d.nameIndex), d.typeStart, d.typeCount });
            }
            for (int i = 0; i < m.typeDefs.Length; i++)
            {
                var t = m.typeDefs[i];
                if (t.method_count > 0 && (t.methodStart < 0 || (long)t.methodStart + t.method_count > m.methodDefs.Length)) throw new InvalidDataException($"Invalid method span for type {i}");
                if (t.field_count > 0 && (t.fieldStart < 0 || (long)t.fieldStart + t.field_count > m.fieldDefs.Length)) throw new InvalidDataException($"Invalid field span for type {i}");
                Write(new { kind = "type", index = i, name = m.GetStringFromIndex(t.nameIndex), ns = m.GetStringFromIndex(t.namespaceIndex), t.byvalTypeIndex, t.parentIndex, t.declaringTypeIndex, t.flags, t.token });
                for (int j = 0; j < t.field_count; j++)
                {
                    int index = t.fieldStart + j; var d = m.fieldDefs[index];
                    Write(new { kind = "field", index, owner = i, name = m.GetStringFromIndex(d.nameIndex), d.typeIndex, d.token });
                }
                for (int j = 0; j < t.method_count; j++)
                {
                    int index = t.methodStart + j; var d = m.methodDefs[index];
                    if (d.declaringType != i) throw new InvalidDataException($"Method {index} owner mismatch");
                    if (d.parameterCount > 0 && (d.parameterStart < 0 || (long)d.parameterStart + d.parameterCount > m.parameterDefs.Length)) throw new InvalidDataException($"Method {index} parameter span invalid");
                    var parameters = new object[d.parameterCount];
                    for (int k = 0; k < parameters.Length; k++)
                    {
                        var p = m.parameterDefs[d.parameterStart + k];
                        parameters[k] = new { name = m.GetStringFromIndex(p.nameIndex), p.typeIndex, p.token };
                    }
                    Write(new { kind = "method", index, owner = i, name = m.GetStringFromIndex(d.nameIndex), d.returnType, d.flags, d.token, parameters });
                }
            }
            Console.WriteLine("Metadata-only export complete (no native addresses): " + directory);
        }
    }
}
