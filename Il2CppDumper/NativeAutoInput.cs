using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace Il2CppDumper
{
    // Empirical stripe formats, selected by metadata names AND native relocation references.
    // Detection is read-only; no byte is changed until one unambiguous plan is validated.
    internal static class NativeAutoInput
    {
        private const int Stripe = 0x4000, Step = 0x10000, Group = 8 * Step;
        // Permutations are inferred from this input; no server-specific table is trusted.
        private sealed class Section
        {
            public uint Name, Type;
            public ulong Flags, Address, Offset, Size, EntrySize;
        }
        private sealed class Hit
        {
            public int Offset, Key, Name;
        }
        private sealed class Plan
        {
            public int Key, Phase, Start, End, Score, Pages;
            public int[] Permutation;
            public bool Shuffle => Permutation != null;
            public override string ToString() =>
                $"key=0x{Key:X2}, mode={(Shuffle ? "P8=[" + string.Join(",", Permutation) + "]" : "identity")}, phase=0x{Phase:X4}, start=0x{Start:X}, end=0x{End:X}, referencedNames={Score}, pages={Pages}";
        }

        public static void Restore(byte[] bytes, Metadata metadata)
        {
            if (bytes == null) throw new ArgumentNullException(nameof(bytes));
            if (metadata == null) throw new ArgumentNullException(nameof(metadata));
            var sections = ReadSections(bytes);
            var ro = sections.SingleOrDefault(s => SectionName(bytes, sections, s) == ".rodata");
            if (ro == null || ro.Type != 1 || (ro.Flags & 2) == 0)
                throw Unsupported("missing file-backed allocated .rodata");
            int lo = checked((int)ro.Offset), hi = checked((int)(ro.Offset + ro.Size));
            Console.WriteLine($"Native auto: ELF64 LE .rodata file=0x{lo:X}..0x{hi:X}, VA=0x{ro.Address:X}, size=0x{ro.Size:X}.");
            var names = metadata.imageDefs.Select(d => metadata.GetStringFromIndex(d.nameIndex))
                .Where(n => !string.IsNullOrEmpty(n)).Distinct(StringComparer.Ordinal)
                .Select(n => Encoding.UTF8.GetBytes(n + "\0")).Where(n => n.Length >= 6 && n.Length <= 1024).ToArray();
            if (names.Length < 16) throw Unsupported("too few metadata image names");
            var references = ReadReferences(bytes, sections, ro);
            if (references.Count < 16) throw Unsupported("too few native RELA references into .rodata");
            var hits = FindNames(bytes, lo, hi, names);
            Console.WriteLine($"Native auto: {names.Length} image names, {references.Count} distinct relative relocation targets, {hits.Count} XOR name occurrences (occurrences alone are not evidence).");
            var plans = new List<Plan>();
            foreach (var keyHits in hits.Where(h => h.Key != 0).GroupBy(h => h.Key))
            {
                if (keyHits.Select(h => h.Name).Distinct().Count() < 12) continue;
                int key = keyHits.Key;
                int phase = FindPhase(bytes, lo, hi, key);
                int first = (lo & ~(Step - 1)) + phase;
                if (first < lo) first += Step;
                // Identity must establish all eight slots too; it is not an unvalidated fallback.
                var corpus = StringCorpus(bytes, lo, hi, first, key);
                for (int g = 0; g < 8; g++)
                {
                    int start = first + g * Step;
                    int end = start + Math.Max(0, (hi - start) / Group) * Group;
                    var plan = new Plan { Key = key, Phase = phase, Start = start, End = end };
                    plan.Permutation = InferPermutation(bytes, plan, keyHits, names, references, corpus);
                    if (plan.Permutation == null) continue;
                    if (plan.Permutation.Select((v, i) => v == i).All(v => v))
                    {
                        if (g != 0) continue;
                        plan.Permutation = null;
                        plan.End = hi;
                    }
                    ScorePlan(plan, keyHits, names, references);
                    plans.Add(plan);
                }
            }
            plans = plans.OrderByDescending(p => p.Score).ToList();
            foreach (var p in plans.Take(4)) Console.WriteLine("Native auto candidate: " + p);
            if (plans.Count == 0) throw Unsupported("no nonzero XOR key has sufficient metadata name evidence");
            var best = plans[0];
            // Multiple distinct module names, spread over multiple independently referenced pages.
            if (best.Score < 12 || best.Pages < 4)
                throw Unsupported("insufficient relocation-constrained module evidence");
            if (plans.Count > 1 && best.Score - plans[1].Score < Math.Max(8, (best.Score + 4) / 5))
                throw Unsupported("ambiguous key, stripe phase or permutation");
            int encryptedNames = hits.Where(h => h.Key == best.Key).Select(h => h.Name).Distinct().Count();
            if (best.Score * 10 < encryptedNames * 9)
                throw Unsupported($"only {best.Score}/{encryptedNames} encrypted image names agree with native pointers");
            // Also require the untouched and restored references together to account for most metadata images.
            var allNames = new HashSet<int>();
            foreach (var h in hits)
            {
                if (h.Key == 0 && references.Contains(h.Offset) && Destination(h.Offset, names[h.Name].Length, best) < 0)
                    allNames.Add(h.Name);
                if (h.Key == best.Key)
                {
                    int dst = Destination(h.Offset, names[h.Name].Length, best);
                    if (dst >= 0 && references.Contains(dst)) allNames.Add(h.Name);
                }
            }
            if (allNames.Count * 10 < names.Length * 9)
                throw Unsupported($"native references cover only {allNames.Count}/{names.Length} metadata images");
            // Build the entire patch before modifying the caller's byte array (including overlapping P8 cycles).
            var patch = new byte[hi - lo];
            Buffer.BlockCopy(bytes, lo, patch, 0, patch.Length);
            int count = 0;
            for (int dst = best.Start; (long)dst + Stripe <= best.End; dst += Step)
            {
                int relative = dst - best.Start;
                int src = best.Shuffle ? best.Start + relative / Group * Group + best.Permutation[relative / Step % 8] * Step : dst;
                if (src < lo || (long)src + Stripe > hi) throw Unsupported("permutation source outside .rodata");
                for (int i = 0; i < Stripe; i++) patch[dst - lo + i] = (byte)(bytes[src + i] ^ best.Key);
                count++;
            }
            // Verify exact native pointer targets against the fully materialized result.
            int verified = 0;
            foreach (int name in allNames)
            {
                bool found = hits.Any(h => h.Name == name &&
                    ((h.Key == 0 && references.Contains(h.Offset) && Matches(patch, h.Offset - lo, names[name], 0)) ||
                     (h.Key == best.Key && Destination(h.Offset, names[name].Length, best) is int d && d >= 0 &&
                      references.Contains(d) && Matches(patch, d - lo, names[name], 0))));
                if (!found) throw Unsupported("post-restoration module reference validation failed");
                verified++;
            }
            Buffer.BlockCopy(patch, 0, bytes, lo, patch.Length);
            Console.WriteLine($"Native auto selected: {best}; restored {count} complete 16KiB stripes in memory; verified {verified}/{names.Length} referenced metadata images. Input file unchanged.");
            if (best.Shuffle)
                Console.WriteLine($"Native auto limitation: only complete P8 groups restored; prefix 0x{lo:X}..0x{best.Start:X} and suffix 0x{best.End:X}..0x{hi:X} retained. Partial-group permutation is unsupported; this is not a claim that all .rodata bytes are restored.");
            else
                Console.WriteLine("Native auto: section prefix and any incomplete final stripe retained; no shuffle applied.");
        }

        private static void ScorePlan(Plan plan, IEnumerable<Hit> hits, byte[][] names, HashSet<int> references)
        {
            var matched = new HashSet<int>();
            var pages = new HashSet<int>();
            foreach (var h in hits)
            {
                int dst = Destination(h.Offset, names[h.Name].Length, plan);
                if (dst < 0 || !references.Contains(dst)) continue;
                matched.Add(h.Name);
                pages.Add((dst - plan.Start) / Step);
            }
            plan.Score = matched.Count;
            plan.Pages = pages.Count;
        }

        private static bool Word(int b) => b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
            b >= '0' && b <= '9' || b == '_';

        // Only complete tokens wholly within an unchanged region or a decoded stripe enter the corpus.
        // A seam must reproduce an exact token independently, not merely look like plausible English.
        private static Dictionary<string, HashSet<int>> StringCorpus(byte[] bytes, int lo, int hi, int first, int key)
        {
            var corpus = new Dictionary<string, HashSet<int>>(StringComparer.Ordinal);
            int begin = lo;
            while (begin < hi)
            {
                bool encrypted = begin >= first && (begin - first) % Step < Stripe;
                int end = begin < first ? first : first + (begin - first) / Step * Step + (encrypted ? Stripe : Step);
                end = Math.Min(end, hi);
                int xor = encrypted ? key : 0;
                for (int q = begin; q < end;)
                {
                    if (!Word(bytes[q] ^ xor)) { q++; continue; }
                    int a = q++;
                    while (q < end && Word(bytes[q] ^ xor)) q++;
                    if (a == begin || q == end || q - a < 12 || q - a > 256) continue;
                    var token = new char[q - a];
                    for (int i = 0; i < token.Length; i++) token[i] = (char)(bytes[a + i] ^ xor);
                    string word = new string(token);
                    if (!corpus.TryGetValue(word, out var offsets)) corpus[word] = offsets = new HashSet<int>();
                    offsets.Add(a);
                }
                begin = end;
            }
            return corpus;
        }

        private static string Seam(byte[] bytes, int left, int leftXor, int leftLimit,
            int right, int rightXor, int rightLimit, Dictionary<string, HashSet<int>> corpus, int dst, int src)
        {
            int a = left, b = right;
            while (a > leftLimit && left - a < 256 && Word(bytes[a - 1] ^ leftXor)) a--;
            while (b < rightLimit && b - right < 256 && Word(bytes[b] ^ rightXor)) b++;
            int l = left - a, r = b - right;
            if (l < 2 || r < 2 || l + r < 12 || l + r > 256 || a == leftLimit || b == rightLimit) return null;
            var token = new char[l + r];
            for (int i = 0; i < l; i++) token[i] = (char)(bytes[a + i] ^ leftXor);
            for (int i = 0; i < r; i++) token[l + i] = (char)(bytes[right + i] ^ rightXor);
            string word = new string(token);
            if (!corpus.TryGetValue(word, out var offsets)) return null;
            // The witness cannot be either of the two participating pages.
            return offsets.Any(o => o / Step != dst / Step && o / Step != src / Step) ? word : null;
        }

        private static IEnumerable<string> NumericSeams(byte[] b, int left, int lx, int right, int rx)
        {
            long Value(int at, int key) => (uint)((b[at] ^ key) | ((b[at + 1] ^ key) << 8) |
                ((b[at + 2] ^ key) << 16) | ((b[at + 3] ^ key) << 24));
            for (int stride = 1; stride <= 8; stride++) for (int lane = 0; lane < stride; lane++)
            {
                long a = Value(left + (lane - 4 * stride) * 4, lx);
                long delta = Value(left + (lane - 3 * stride) * 4, lx) - a;
                if (delta == 0) continue;
                bool exact = true;
                for (int i = 1; i < 8; i++)
                {
                    int at = i < 4 ? left + (lane + (i - 4) * stride) * 4 : right + (lane + (i - 4) * stride) * 4;
                    if (Value(at, i < 4 ? lx : rx) != a + i * delta) { exact = false; break; }
                }
                if (exact) yield return $"numeric:{stride}:{lane}:{a}:{delta}";
            }
        }

        private static int[] InferPermutation(byte[] bytes, Plan p, IEnumerable<Hit> hits, byte[][] names,
            HashSet<int> references, Dictionary<string, HashSet<int>> corpus)
        {
            var modules = new HashSet<int>[8, 8];
            var seams = new HashSet<string>[8, 8];
            var groups = new HashSet<int>[8, 8];
            for (int d = 0; d < 8; d++) for (int s = 0; s < 8; s++)
            {
                modules[d, s] = new HashSet<int>();
                seams[d, s] = new HashSet<string>(StringComparer.Ordinal);
                groups[d, s] = new HashSet<int>();
            }
            foreach (var h in hits)
            {
                if (h.Offset < p.Start || h.Offset >= p.End) continue;
                int rel = h.Offset - p.Start, within = rel % Step, s = rel / Step % 8;
                if (within + names[h.Name].Length > Stripe) continue;
                int group = p.Start + rel / Group * Group;
                for (int d = 0; d < 8; d++)
                    if (references.Contains(group + d * Step + within)) modules[d, s].Add(h.Name);
            }
            for (int group = p.Start; group < p.End; group += Group)
                for (int d = 0; d < 8; d++) for (int s = 0; s < 8; s++)
                {
                    int dst = group + d * Step, src = group + s * Step;
                    string left = Seam(bytes, dst, 0, Math.Max(0, dst - 512), src, p.Key, src + Stripe, corpus, dst, src);
                    string right = Seam(bytes, src + Stripe, p.Key, src, dst + Stripe, 0,
                        Math.Min(bytes.Length, dst + Step), corpus, dst, src);
                    if (left != null) { seams[d, s].Add(left); groups[d, s].Add(group); }
                    if (right != null) { seams[d, s].Add(right); groups[d, s].Add(group); }
                    foreach (string evidence in NumericSeams(bytes, dst, 0, src, p.Key)
                        .Concat(NumericSeams(bytes, src + Stripe, p.Key, dst + Stripe, 0)))
                    { seams[d, s].Add(evidence); groups[d, s].Add(group); }
                }
            var weights = new int[8, 8];
            for (int d = 0; d < 8; d++) for (int s = 0; s < 8; s++)
                weights[d, s] = modules[d, s].Count >= 2 || seams[d, s].Count >= 2 && groups[d, s].Count >= 2
                    ? modules[d, s].Count * 1000 + Math.Min(99, seams[d, s].Count) : -1;
            int best = -1, ties = 0;
            int[] result = null, current = new int[8];
            void Search(int d, int used, int score)
            {
                if (d == 8)
                {
                    if (score > best) { best = score; ties = 1; result = (int[])current.Clone(); }
                    else if (score == best) ties++;
                    return;
                }
                for (int s = 0; s < 8; s++) if ((used & (1 << s)) == 0 && weights[d, s] >= 0)
                {
                    current[d] = s;
                    Search(d + 1, used | (1 << s), score + weights[d, s]);
                }
            }
            Search(0, 0, 0);
            if (ties != 1) return null;
            Console.WriteLine($"Native auto permutation start=0x{p.Start:X}: [{string.Join(",", result)}]; slot evidence " +
                string.Join("; ", Enumerable.Range(0, 8).Select(d => $"{d}->{result[d]}:modules={modules[d, result[d]].Count},seams={seams[d, result[d]].Count},groups={groups[d, result[d]].Count}")));
            return result;
        }

        private static NotSupportedException Unsupported(string reason)
        {
            Console.WriteLine("Native auto unsupported: " + reason + "; input memory has not been modified.");
            return new NotSupportedException("Native auto unsupported: " + reason);
        }

        private static int Destination(int source, int length, Plan p)
        {
            if (source < p.Start || source >= p.End) return -1;
            int relative = source - p.Start, within = relative % Step;
            if (within + length > Stripe || (long)source - within + Stripe > p.End) return -1;
            if (!p.Shuffle) return source;
            int slot = relative / Step % 8;
            return p.Start + relative / Group * Group + Array.IndexOf(p.Permutation, slot) * Step + within;
        }

        // A constant-XOR invariant over the first five bytes enumerates all 256 keys in one pass.
        // Full UTF-8 bytes including NUL are checked before recording an occurrence.
        private static uint Signature(byte[] b, int p) =>
            (uint)((b[p + 1] ^ b[p]) | ((b[p + 2] ^ b[p]) << 8) |
                   ((b[p + 3] ^ b[p]) << 16) | ((b[p + 4] ^ b[p]) << 24));
        private static List<Hit> FindNames(byte[] bytes, int lo, int hi, byte[][] names)
        {
            var index = new Dictionary<uint, List<int>>();
            for (int n = 0; n < names.Length; n++)
            {
                uint signature = Signature(names[n], 0);
                if (!index.TryGetValue(signature, out var list)) index[signature] = list = new List<int>();
                list.Add(n);
            }
            var hits = new List<Hit>();
            for (int p = lo; p <= hi - 5; p++)
            {
                if (!index.TryGetValue(Signature(bytes, p), out var list)) continue;
                foreach (int n in list)
                {
                    int key = bytes[p] ^ names[n][0];
                    if ((long)p + names[n].Length <= hi && Matches(bytes, p, names[n], key))
                        hits.Add(new Hit { Offset = p, Key = key, Name = n });
                }
                if (hits.Count > 100000) throw Unsupported("excessive candidate string matches");
            }
            return hits;
        }
        private static bool Matches(byte[] bytes, int p, byte[] name, int key)
        {
            if (p < 0 || (long)p + name.Length > bytes.Length) return false;
            for (int n = 0; n < name.Length; n++) if ((bytes[p + n] ^ key) != name[n]) return false;
            return true;
        }

        private static int FindPhase(byte[] bytes, int lo, int hi, int key)
        {
            // XORed NUL distribution locates the exact 16KiB stripe boundary; names then validate it.
            var histogram = new int[Step];
            for (int p = lo; p < hi; p++)
            {
                if (bytes[p] == key) histogram[p & (Step - 1)]++;
                else if (bytes[p] == 0) histogram[p & (Step - 1)]--;
            }
            int score = 0, best = int.MinValue, phase = -1, ties = 0;
            for (int i = 0; i < Stripe; i++) score += histogram[i];
            for (int p = 0; p < Step; p++)
            {
                if (score > best) { best = score; phase = p; ties = 1; }
                else if (score == best) ties++;
                score += histogram[(p + Stripe) & (Step - 1)] - histogram[p];
            }
            if (ties != 1 || best < (hi - lo) / 200)
                throw Unsupported($"key 0x{key:X2} has no uniquely established stripe boundary");
            Console.WriteLine($"Native auto: key=0x{key:X2} stripe phase=0x{phase:X4}, NUL boundary evidence={best}.");
            return phase;
        }

        private static List<Section> ReadSections(byte[] b)
        {
            Range(b, 0, 64);
            if (b[0] != 0x7f || b[1] != 'E' || b[2] != 'L' || b[3] != 'F' || b[4] != 2 || b[5] != 1 || b[6] != 1)
                throw Unsupported("expected ELF64 little-endian file");
            if (U16(b, 18) != 183 && U16(b, 18) != 62) throw Unsupported("only AArch64/x86-64 relative relocations supported");
            ulong table = U64(b, 40);
            int entry = U16(b, 58), count = U16(b, 60), strings = U16(b, 62);
            if (entry < 64 || count == 0 || strings == 0 || strings >= count)
                throw Unsupported("missing/extended section table is unsupported");
            Range(b, table, (ulong)entry * (ulong)count);
            var result = new List<Section>();
            for (int i = 0; i < count; i++)
            {
                int p = checked((int)(table + (ulong)(i * entry)));
                var s = new Section { Name = U32(b, p), Type = U32(b, p + 4), Flags = U64(b, p + 8), Address = U64(b, p + 16), Offset = U64(b, p + 24), Size = U64(b, p + 32), EntrySize = U64(b, p + 56) };
                if (s.Type != 8) Range(b, s.Offset, s.Size);
                if (s.Address > ulong.MaxValue - s.Size) throw Unsupported("section VA overflow");
                result.Add(s);
            }
            if (result[strings].Type != 3) throw Unsupported("invalid section name string table");
            return result;
        }
        private static string SectionName(byte[] b, List<Section> sections, Section s)
        {
            var strings = sections[U16(b, 62)];
            if (s.Name >= strings.Size) throw Unsupported("section name outside string table");
            int p = checked((int)(strings.Offset + s.Name)), end = checked((int)(strings.Offset + strings.Size)), q = p;
            while (q < end && b[q] != 0) q++;
            if (q == end) throw Unsupported("unterminated section name");
            return Encoding.ASCII.GetString(b, p, q - p);
        }
        private static HashSet<int> ReadReferences(byte[] b, List<Section> sections, Section ro)
        {
            var refs = new HashSet<int>();
            uint relativeType = U16(b, 18) == 183 ? 1027u : 8u;
            foreach (var s in sections.Where(s => s.Type == 4))
            {
                if (s.EntrySize != 24 || s.Size % 24 != 0) throw Unsupported("invalid ELF64 RELA section");
                int end = checked((int)(s.Offset + s.Size));
                for (int p = checked((int)s.Offset); p < end; p += 24)
                {
                    ulong info = U64(b, p + 8), value = U64(b, p + 16);
                    if ((uint)info != relativeType || info >> 32 != 0 || value < ro.Address || value - ro.Address >= ro.Size) continue;
                    ulong target = U64(b, p);
                    // Require a real aligned pointer storage location in allocated file-backed data.
                    if ((target & 7) != 0 || !sections.Any(t => t.Type != 8 && (t.Flags & 3) == 3 &&
                        target >= t.Address && t.Size >= 8 && target - t.Address <= t.Size - 8)) continue;
                    refs.Add(checked((int)(ro.Offset + value - ro.Address)));
                }
            }
            return refs;
        }
        private static void Range(byte[] b, ulong offset, ulong size)
        {
            if (offset > (ulong)b.Length || size > (ulong)b.Length - offset) throw Unsupported("ELF range outside input");
        }
        private static ushort U16(byte[] b, int p) => (ushort)(b[p] | b[p + 1] << 8);
        private static uint U32(byte[] b, int p) => (uint)(b[p] | b[p + 1] << 8 | b[p + 2] << 16 | b[p + 3] << 24);
        private static ulong U64(byte[] b, int p) => U32(b, p) | (ulong)U32(b, p + 4) << 32;
    }
}
