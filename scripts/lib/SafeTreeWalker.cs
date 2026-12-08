using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace StorageOptimizer
{
    public sealed class WalkResult
    {
        public long Logical;
        public long Allocated;
        public long Files;
        public long Dirs;
        public long Errors;
        public long AccessDenied;
        public long ReparseSkipped;
        public long DepthLimited;
        public long LargeWritten;
        public bool LargeTruncated;
        public string MaxWriteUtc;
        public long AgeBytes0;
        public long AgeBytes1;
        public long AgeBytes2;
        public long AgeBytes3;
        public long AgeBytes4;
        public long AgeBytes5;
        public long AgeFiles0;
        public long AgeFiles1;
        public long AgeFiles2;
        public long AgeFiles3;
        public long AgeFiles4;
        public long AgeFiles5;
        public long CloudLogical;
        public long CloudAllocated;
        public long SparseLogical;
        public long SparseAllocated;
        public string TopExtensionsJson;
    }

    public static class SafeTreeWalker
    {
        const int FILE_ATTRIBUTE_SPARSE = 0x200;
        const int FILE_ATTRIBUTE_REPARSE = 0x400;
        const int FILE_ATTRIBUTE_COMPRESSED = 0x800;
        const int FILE_ATTRIBUTE_OFFLINE = 0x1000;
        const int FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000;
        const int FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000;
        const long OneMb = 1024L * 1024L;
        const long NotableBytes = 256L * OneMb;
        const long ChildListBytes = 1024L * OneMb;
        const long SpecialNotableBytes = 10L * OneMb;
        const long SpecialFileFloor = 100L * OneMb;
        const int MaxDepth = 120;
        const int MaxLarge = 50000;
        const int MaxSensitive = 500;
        const int MaxMarkers = 8000;
        const int MaxChildLines = 40;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern uint GetCompressedFileSizeW(string lpFileName, out uint lpFileSizeHigh);

        public static WalkResult Execute(
            string root,
            string largePath,
            string notablePath,
            string markerPath,
            string sensitivePath,
            string heartbeatPath,
            string excludePrefix,
            long minFileBytes,
            bool rich,
            string[] expandPaths)
        {
            var ctx = new Ctx();
            ctx.MinFileBytes = minFileBytes;
            ctx.Rich = rich;
            ctx.ExcludePrefix = excludePrefix ?? "";
            ctx.HeartbeatPath = heartbeatPath;
            ctx.LastBeat = DateTime.UtcNow;
            ctx.Expand = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (expandPaths != null)
            {
                foreach (string p in expandPaths)
                {
                    if (!string.IsNullOrEmpty(p)) ctx.Expand.Add(Normalize(p));
                }
            }
            ctx.ExtBytes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            ctx.Large = new StreamWriter(largePath, false, new UTF8Encoding(false));
            ctx.Notable = new StreamWriter(notablePath, false, new UTF8Encoding(false));
            ctx.Marker = new StreamWriter(markerPath, false, new UTF8Encoding(false));
            ctx.Sensitive = new StreamWriter(sensitivePath, false, new UTF8Encoding(false));
            WalkResult result = new WalkResult();
            try
            {
                Agg agg = ScanDir(root, 0, false, null, ctx);
                result.Logical = agg.Logical;
                result.Allocated = agg.Allocated;
                result.Files = agg.Files;
                result.Dirs = agg.Dirs;
                result.Errors = agg.Errors;
                result.AccessDenied = agg.AccessDenied;
                result.ReparseSkipped = agg.ReparseSkipped;
                result.DepthLimited = agg.DepthLimited;
                result.LargeWritten = ctx.LargeWritten;
                result.LargeTruncated = ctx.LargeTruncated;
                result.MaxWriteUtc = FormatTime(agg.MaxWriteUtc);
                result.AgeBytes0 = agg.AgeBytes[0];
                result.AgeBytes1 = agg.AgeBytes[1];
                result.AgeBytes2 = agg.AgeBytes[2];
                result.AgeBytes3 = agg.AgeBytes[3];
                result.AgeBytes4 = agg.AgeBytes[4];
                result.AgeBytes5 = agg.AgeBytes[5];
                result.AgeFiles0 = agg.AgeFiles[0];
                result.AgeFiles1 = agg.AgeFiles[1];
                result.AgeFiles2 = agg.AgeFiles[2];
                result.AgeFiles3 = agg.AgeFiles[3];
                result.AgeFiles4 = agg.AgeFiles[4];
                result.AgeFiles5 = agg.AgeFiles[5];
                result.CloudLogical = ctx.CloudLogical;
                result.CloudAllocated = ctx.CloudAllocated;
                result.SparseLogical = ctx.SparseLogical;
                result.SparseAllocated = ctx.SparseAllocated;
                result.TopExtensionsJson = TopExtensions(ctx.ExtBytes, 20);
                Beat(ctx, root, true);
            }
            finally
            {
                ctx.Large.Dispose();
                ctx.Notable.Dispose();
                ctx.Marker.Dispose();
                ctx.Sensitive.Dispose();
            }
            return result;
        }

        static Agg ScanDir(string path, int depth, bool inSpecial, string specialKind, Ctx ctx)
        {
            var agg = new Agg();
            string norm = Normalize(path);
            if (depth > MaxDepth)
            {
                agg.DepthLimited = 1;
                return agg;
            }
            if (!string.IsNullOrEmpty(ctx.ExcludePrefix) &&
                norm.StartsWith(ctx.ExcludePrefix, StringComparison.OrdinalIgnoreCase))
            {
                return agg;
            }

            int attrs;
            try
            {
                attrs = (int)File.GetAttributes(path);
            }
            catch (UnauthorizedAccessException)
            {
                agg.AccessDenied = 1;
                return agg;
            }
            catch
            {
                agg.Errors = 1;
                return agg;
            }

            if ((attrs & FILE_ATTRIBUTE_REPARSE) != 0)
            {
                agg.ReparseSkipped = 1;
                return agg;
            }

            agg.Dirs = 1;
            string name = Path.GetFileName(norm);
            bool startSpecial = false;
            string kind = specialKind;
            if (!inSpecial)
            {
                kind = ClassifySpecial(norm, name);
                startSpecial = kind != null;
            }
            bool collapsed = inSpecial || startSpecial;
            long fileFloor = collapsed ? Math.Max(ctx.MinFileBytes, SpecialFileFloor) : ctx.MinFileBytes;

            DirectoryInfo di;
            try
            {
                di = new DirectoryInfo(path);
            }
            catch (UnauthorizedAccessException)
            {
                agg.AccessDenied++;
                return agg;
            }
            catch
            {
                agg.Errors++;
                return agg;
            }

            try
            {
                foreach (FileInfo fi in di.EnumerateFiles())
                {
                    try
                    {
                        int fa = (int)fi.Attributes;
                        if ((fa & FILE_ATTRIBUTE_REPARSE) != 0)
                        {
                            agg.ReparseSkipped++;
                            continue;
                        }
                        long len = fi.Length;
                        bool sparse = (fa & FILE_ATTRIBUTE_SPARSE) != 0;
                        bool compressed = (fa & FILE_ATTRIBUTE_COMPRESSED) != 0;
                        bool cloud = (fa & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)) != 0;
                        long allocated = len;
                        if (len >= OneMb || sparse || compressed || cloud)
                        {
                            long exact = AllocatedSize(fi.FullName);
                            if (exact >= 0) allocated = exact;
                        }
                        agg.Logical += len;
                        agg.Allocated += allocated;
                        agg.Files++;
                        DateTime write = SafeUtc(fi.LastWriteTimeUtc);
                        if (write > agg.MaxWriteUtc) agg.MaxWriteUtc = write;
                        int band = AgeBand(write);
                        agg.AgeBytes[band] += len;
                        agg.AgeFiles[band]++;
                        string ext = ExtensionOf(fi.Name);
                        long prev;
                        ctx.ExtBytes.TryGetValue(ext, out prev);
                        ctx.ExtBytes[ext] = prev + len;
                        if (sparse)
                        {
                            ctx.SparseLogical += len;
                            ctx.SparseAllocated += allocated;
                        }
                        if (cloud)
                        {
                            ctx.CloudLogical += len;
                            ctx.CloudAllocated += allocated;
                        }
                        ctx.FilesSeen++;
                        if (ctx.LargeWritten < MaxLarge && (len >= fileFloor || (ctx.Rich && !collapsed && IsSpecialExt(ext) && len >= 5L * OneMb)))
                        {
                            WriteLarge(ctx, fi, len, allocated, fa, cloud, compressed, sparse, band);
                        }
                        else if (len >= fileFloor && ctx.LargeWritten >= MaxLarge)
                        {
                            ctx.LargeTruncated = true;
                        }
                        if (!collapsed) NoteSensitive(ctx, fi.FullName, fi.Name, ext, len, write);
                        if (!collapsed && ctx.MarkerCount < MaxMarkers && IsMarker(fi.Name))
                        {
                            ctx.Marker.WriteLine(string.Format(
                                CultureInfo.InvariantCulture,
                                "{{\"path\":\"{0}\",\"marker\":\"{1}\",\"logical\":{2}}}",
                                Esc(fi.FullName), Esc(MarkerKind(fi.Name)), len));
                            ctx.MarkerCount++;
                        }
                        if ((ctx.FilesSeen % 20000L) == 0) Beat(ctx, fi.FullName, false);
                    }
                    catch (UnauthorizedAccessException) { agg.AccessDenied++; }
                    catch { agg.Errors++; }
                }
            }
            catch (UnauthorizedAccessException) { agg.AccessDenied++; }
            catch { agg.Errors++; }

            var children = new List<Agg>();
            try
            {
                foreach (DirectoryInfo sub in di.EnumerateDirectories())
                {
                    try
                    {
                        Agg child = ScanDir(sub.FullName, depth + 1, collapsed, kind, ctx);
                        if (child.ReparseSkipped == 1 && child.Dirs == 0 && child.Files == 0)
                        {
                            agg.ReparseSkipped += child.ReparseSkipped;
                            continue;
                        }
                        child.Name = sub.Name;
                        child.Path = Normalize(sub.FullName);
                        children.Add(child);
                        agg.Add(child);
                    }
                    catch (UnauthorizedAccessException) { agg.AccessDenied++; }
                    catch { agg.Errors++; }
                }
            }
            catch (UnauthorizedAccessException) { agg.AccessDenied++; }
            catch { agg.Errors++; }

            bool expandHere = ctx.Expand.Contains(norm);
            bool emitChildren = expandHere || agg.Logical >= ChildListBytes;
            if (emitChildren && children.Count > 0)
            {
                children.Sort(delegate (Agg a, Agg b) { return b.Logical.CompareTo(a.Logical); });
                int limit = expandHere ? 500 : MaxChildLines;
                int emitted = 0;
                foreach (Agg c in children)
                {
                    if (c.Logical <= 0 && c.Files == 0) continue;
                    if (emitted < limit || c.Logical >= NotableBytes)
                    {
                        WriteNotable(ctx, c.Path, c.Name, c, depth + 1, "directory", "child");
                        emitted++;
                    }
                }
            }

            if (startSpecial && agg.Logical >= SpecialNotableBytes)
            {
                WriteNotable(ctx, norm, name, agg, depth, kind, "special");
            }
            else if (!startSpecial && agg.Logical >= NotableBytes && depth > 0)
            {
                WriteNotable(ctx, norm, name, agg, depth, "directory", "threshold");
            }

            if (string.Equals(name, ".git", StringComparison.OrdinalIgnoreCase) && !inSpecial)
            {
                string parent = Path.GetDirectoryName(norm);
                if (!string.IsNullOrEmpty(parent))
                {
                    ctx.Marker.WriteLine(string.Format(
                        CultureInfo.InvariantCulture,
                        "{{\"path\":\"{0}\",\"marker\":\"git-repo\",\"logical\":{1}}}",
                        Esc(parent), agg.Logical));
                    ctx.MarkerCount++;
                }
            }
            if (string.Equals(name, ".svn", StringComparison.OrdinalIgnoreCase) && !inSpecial)
            {
                string parent = Path.GetDirectoryName(norm);
                if (!string.IsNullOrEmpty(parent))
                {
                    ctx.Marker.WriteLine(string.Format(
                        CultureInfo.InvariantCulture,
                        "{{\"path\":\"{0}\",\"marker\":\"svn-repo\",\"logical\":{1}}}",
                        Esc(parent), agg.Logical));
                    ctx.MarkerCount++;
                }
            }

            return agg;
        }

        static string ClassifySpecial(string full, string name)
        {
            if (string.Equals(name, "node_modules", StringComparison.OrdinalIgnoreCase)) return "node_modules";
            if (string.Equals(name, ".git", StringComparison.OrdinalIgnoreCase)) return "git";
            if (string.Equals(name, ".svn", StringComparison.OrdinalIgnoreCase)) return "svn";
            if (string.Equals(name, ".vs", StringComparison.OrdinalIgnoreCase)) return "vs";
            if (string.Equals(name, "bin", StringComparison.OrdinalIgnoreCase)) return "build-output";
            if (string.Equals(name, "obj", StringComparison.OrdinalIgnoreCase)) return "build-output";
            if (string.Equals(name, "TestResults", StringComparison.OrdinalIgnoreCase)) return "test-results";
            if (string.Equals(name, "bower_components", StringComparison.OrdinalIgnoreCase)) return "node_modules";
            if (string.Equals(name, ".pnpm-store", StringComparison.OrdinalIgnoreCase)) return "cache";
            if (name.EndsWith(".nuget", StringComparison.OrdinalIgnoreCase) && full.IndexOf("\\.nuget\\packages", StringComparison.OrdinalIgnoreCase) < 0)
            {
                return null;
            }
            if (string.Equals(name, "packages", StringComparison.OrdinalIgnoreCase) &&
                full.IndexOf("\\.nuget\\packages", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return "nuget";
            }
            if (string.Equals(name, "Temp", StringComparison.OrdinalIgnoreCase) &&
                full.IndexOf("\\AppData\\Local\\Temp", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return "cache";
            }
            if (string.Equals(name, "npm-cache", StringComparison.OrdinalIgnoreCase)) return "cache";
            if (string.Equals(name, ".cache", StringComparison.OrdinalIgnoreCase)) return "cache";
            if (full.IndexOf("\\NuGet\\v3-cache", StringComparison.OrdinalIgnoreCase) >= 0 &&
                string.Equals(name, "v3-cache", StringComparison.OrdinalIgnoreCase)) return "cache";
            if (full.IndexOf("\\pip\\Cache", StringComparison.OrdinalIgnoreCase) >= 0 &&
                string.Equals(name, "Cache", StringComparison.OrdinalIgnoreCase)) return "cache";
            return null;
        }

        static void WriteLarge(Ctx ctx, FileInfo fi, long len, long allocated, int fa, bool cloud, bool compressed, bool sparse, int band)
        {
            ctx.Large.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "{{\"path\":\"{0}\",\"name\":\"{1}\",\"ext\":\"{2}\",\"logical\":{3},\"allocated\":{4},\"createdUtc\":\"{5}\",\"writeUtc\":\"{6}\",\"accessUtc\":\"{7}\",\"attrs\":{8},\"cloud\":{9},\"compressed\":{10},\"sparse\":{11},\"ageBand\":{12}}}",
                Esc(fi.FullName),
                Esc(fi.Name),
                Esc(ExtensionOf(fi.Name)),
                len,
                allocated,
                Esc(FormatTime(SafeUtc(fi.CreationTimeUtc))),
                Esc(FormatTime(SafeUtc(fi.LastWriteTimeUtc))),
                Esc(FormatTime(SafeUtc(fi.LastAccessTimeUtc))),
                fa,
                cloud ? "true" : "false",
                compressed ? "true" : "false",
                sparse ? "true" : "false",
                band));
            ctx.LargeWritten++;
        }

        static void WriteNotable(Ctx ctx, string path, string name, Agg agg, int depth, string kind, string reason)
        {
            if (string.IsNullOrEmpty(path)) return;
            ctx.Notable.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "{{\"path\":\"{0}\",\"name\":\"{1}\",\"logical\":{2},\"allocated\":{3},\"files\":{4},\"dirs\":{5},\"errors\":{6},\"accessDenied\":{7},\"reparseSkipped\":{8},\"maxWriteUtc\":\"{9}\",\"depth\":{10},\"kind\":\"{11}\",\"reason\":\"{12}\"}}",
                Esc(path), Esc(name), agg.Logical, agg.Allocated, agg.Files, agg.Dirs, agg.Errors, agg.AccessDenied, agg.ReparseSkipped,
                Esc(FormatTime(agg.MaxWriteUtc)), depth, Esc(kind), Esc(reason)));
        }

        static void NoteSensitive(Ctx ctx, string path, string fileName, string ext, long len, DateTime write)
        {
            if (ctx.SensitiveCount >= MaxSensitive) return;
            if (!IsSensitiveName(path, fileName, ext)) return;
            ctx.Sensitive.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "{{\"path\":\"{0}\",\"logical\":{1},\"writeUtc\":\"{2}\"}}",
                Esc(path), len, Esc(FormatTime(write))));
            ctx.SensitiveCount++;
        }

        static bool IsSensitiveName(string path, string fileName, string ext)
        {
            string lower = fileName.ToLowerInvariant();
            string e = ext.ToLowerInvariant();
            bool noisyTree = path.IndexOf("\\node_modules\\", StringComparison.OrdinalIgnoreCase) >= 0
                || path.IndexOf("\\.nuget\\", StringComparison.OrdinalIgnoreCase) >= 0
                || path.IndexOf("\\Windows\\", StringComparison.OrdinalIgnoreCase) >= 0
                || path.IndexOf("\\Program Files", StringComparison.OrdinalIgnoreCase) >= 0;
            if (noisyTree && (e == ".pem" || e == ".key" || e == ".cer" || e == ".crt")) return false;
            if (lower == ".env" || lower.StartsWith(".env.")) return true;
            if (lower == "id_rsa" || lower == "id_ed25519" || lower == "id_ecdsa" || lower == "id_dsa") return true;
            if (lower == "credentials.json" || lower == "secrets.json" || lower == ".npmrc" || lower == ".git-credentials") return true;
            if (e == ".pfx" || e == ".p12" || e == ".kdbx" || e == ".ppk") return true;
            if (e == ".pem" || e == ".key") return true;
            return false;
        }

        static bool IsMarker(string fileName)
        {
            string lower = fileName.ToLowerInvariant();
            return lower.EndsWith(".sln") || lower.EndsWith(".csproj") || lower.EndsWith(".fsproj")
                || lower == "package.json" || lower == "pnpm-lock.yaml" || lower == "yarn.lock"
                || lower == "package-lock.json" || lower == "go.mod" || lower == "cargo.toml"
                || lower == "pom.xml" || lower == "composer.json" || lower.EndsWith(".vbproj");
        }

        static string MarkerKind(string fileName)
        {
            string lower = fileName.ToLowerInvariant();
            if (lower.EndsWith(".sln")) return "sln";
            if (lower.EndsWith(".csproj") || lower.EndsWith(".fsproj") || lower.EndsWith(".vbproj")) return "proj";
            if (lower == "package.json") return "package.json";
            if (lower == "package-lock.json" || lower == "pnpm-lock.yaml" || lower == "yarn.lock") return "js-lock";
            return "manifest";
        }

        static bool IsSpecialExt(string ext)
        {
            switch (ext.ToLowerInvariant())
            {
                case ".iso":
                case ".vhdx":
                case ".vhd":
                case ".vmdk":
                case ".wim":
                case ".esd":
                case ".bak":
                case ".zip":
                case ".rar":
                case ".7z":
                case ".msi":
                case ".msix":
                case ".cab":
                case ".mp4":
                case ".mkv":
                case ".mov":
                case ".avi":
                case ".pst":
                case ".ost":
                case ".sql":
                case ".bacpac":
                case ".dmp":
                case ".mdf":
                case ".ldf":
                case ".ndf":
                case ".tib":
                    return true;
                default:
                    return false;
            }
        }

        static long AllocatedSize(string path)
        {
            uint high;
            uint low = GetCompressedFileSizeW(path, out high);
            if (low == 0xFFFFFFFF)
            {
                int err = Marshal.GetLastWin32Error();
                if (err != 0) return -1;
            }
            return ((long)high << 32) | low;
        }

        static int AgeBand(DateTime utc)
        {
            if (utc.Year < 1980) return 0;
            double days = (DateTime.UtcNow - utc).TotalDays;
            if (days < 30) return 0;
            if (days < 90) return 1;
            if (days < 180) return 2;
            if (days < 365) return 3;
            if (days < 730) return 4;
            return 5;
        }

        static DateTime SafeUtc(DateTime value)
        {
            try
            {
                if (value.Kind == DateTimeKind.Unspecified) return DateTime.SpecifyKind(value, DateTimeKind.Utc);
                return value.ToUniversalTime();
            }
            catch
            {
                return DateTime.MinValue;
            }
        }

        static string FormatTime(DateTime utc)
        {
            if (utc.Year < 1980) return "";
            return utc.ToString("o", CultureInfo.InvariantCulture);
        }

        static string ExtensionOf(string name)
        {
            string ext = Path.GetExtension(name);
            if (string.IsNullOrEmpty(ext)) return "";
            return ext.ToLowerInvariant();
        }

        static string Normalize(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            try { return Path.GetFullPath(path); }
            catch { return path.TrimEnd('\\'); }
        }

        static string Esc(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new StringBuilder(s.Length + 8);
            foreach (char c in s)
            {
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 32) sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        static string TopExtensions(Dictionary<string, long> map, int take)
        {
            var list = new List<KeyValuePair<string, long>>(map);
            list.Sort(delegate (KeyValuePair<string, long> a, KeyValuePair<string, long> b) { return b.Value.CompareTo(a.Value); });
            var sb = new StringBuilder();
            sb.Append("[");
            int n = 0;
            foreach (var kv in list)
            {
                if (n >= take) break;
                if (n > 0) sb.Append(",");
                sb.Append("{\"ext\":\"").Append(Esc(kv.Key)).Append("\",\"logical\":").Append(kv.Value.ToString(CultureInfo.InvariantCulture)).Append("}");
                n++;
            }
            sb.Append("]");
            return sb.ToString();
        }

        static void Beat(Ctx ctx, string current, bool force)
        {
            if (!force && (DateTime.UtcNow - ctx.LastBeat).TotalSeconds < 5) return;
            ctx.LastBeat = DateTime.UtcNow;
            try
            {
                File.WriteAllText(ctx.HeartbeatPath, string.Format(
                    CultureInfo.InvariantCulture,
                    "{0}\t{1}\t{2}",
                    DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                    ctx.FilesSeen,
                    current ?? ""), new UTF8Encoding(false));
            }
            catch { }
        }

        sealed class Ctx
        {
            public long MinFileBytes;
            public bool Rich;
            public string ExcludePrefix;
            public string HeartbeatPath;
            public DateTime LastBeat;
            public HashSet<string> Expand;
            public Dictionary<string, long> ExtBytes;
            public StreamWriter Large;
            public StreamWriter Notable;
            public StreamWriter Marker;
            public StreamWriter Sensitive;
            public long FilesSeen;
            public long LargeWritten;
            public bool LargeTruncated;
            public int SensitiveCount;
            public int MarkerCount;
            public long CloudLogical;
            public long CloudAllocated;
            public long SparseLogical;
            public long SparseAllocated;
        }

        sealed class Agg
        {
            public string Path;
            public string Name;
            public long Logical;
            public long Allocated;
            public long Files;
            public long Dirs;
            public long Errors;
            public long AccessDenied;
            public long ReparseSkipped;
            public long DepthLimited;
            public DateTime MaxWriteUtc;
            public long[] AgeBytes = new long[6];
            public long[] AgeFiles = new long[6];

            public void Add(Agg c)
            {
                Logical += c.Logical;
                Allocated += c.Allocated;
                Files += c.Files;
                Dirs += c.Dirs;
                Errors += c.Errors;
                AccessDenied += c.AccessDenied;
                ReparseSkipped += c.ReparseSkipped;
                DepthLimited += c.DepthLimited;
                if (c.MaxWriteUtc > MaxWriteUtc) MaxWriteUtc = c.MaxWriteUtc;
                for (int i = 0; i < 6; i++)
                {
                    AgeBytes[i] += c.AgeBytes[i];
                    AgeFiles[i] += c.AgeFiles[i];
                }
            }
        }
    }
}
