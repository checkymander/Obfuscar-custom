using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Acme.ReflectiveSample.Contracts;

namespace Acme.ReflectiveSample.Host
{
    internal static class Program
    {
        public static Task<int> Main(string[] args)
        {
            // Register a metadata-based resolver before touching any type from Contracts so renamed
            // AssemblyDef names still resolve cleanly when files keep their original names on disk.
            RegisterDirectoryResolver(AssemblyLoadContext.Default, AppContext.BaseDirectory);
            return RunAsync(args);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static async Task<int> RunAsync(string[] args)
        {
            if (args.Length < 1)
            {
                Console.Error.WriteLine("Usage: Host <plugin-dll-path> [--seed <expected-seed>]");
                return 2;
            }

            string pluginPath = Path.GetFullPath(args[0]);
            string? expectedSeed = null;
            for (int i = 1; i < args.Length - 1; i++)
            {
                if (args[i] == "--seed")
                    expectedSeed = args[i + 1];
            }

            // Load plugin via AssemblyLoadContext (sharing Contracts from default context).
            var loadContext = new PluginLoadContext(Path.GetDirectoryName(pluginPath)!);
            Assembly pluginAssembly = loadContext.LoadFromAssemblyPath(pluginPath);

            // R7: Verify seed commitment marker and reverse encrypted assembly identity/version metadata when seeded.
            string pluginIdentity;
            string pluginInfoVersion;
            if (!string.IsNullOrEmpty(expectedSeed))
            {
                if (!TryReadSeededMetadata(typeof(IPlugin).Assembly, expectedSeed, out _))
                {
                    Console.Error.WriteLine("REJECTED: Contracts assembly seed marker mismatch.");
                    return 10;
                }

                if (!TryReadSeededMetadata(pluginAssembly, expectedSeed, out var reversed))
                {
                    Console.Error.WriteLine("REJECTED: Plugin assembly seed marker mismatch or missing.");
                    return 11;
                }

                pluginIdentity = reversed.AssemblyFullName;
                pluginInfoVersion = reversed.InformationalVersion;
            }
            else
            {
                pluginIdentity = pluginAssembly.FullName ?? string.Empty;
                pluginInfoVersion = pluginAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? string.Empty;
            }

            // R7: Discover plugin types purely by structure (interface assignability, attribute presence, constructor shape).
            var context = new PluginContext("tenant-01");
            int discovered = 0;

            foreach (Type type in pluginAssembly.GetExportedTypes())
            {
                if (!type.IsClass || type.IsAbstract)
                    continue;

                if (!typeof(IPlugin).IsAssignableFrom(type))
                    continue;

                var metadata = type.GetCustomAttribute<PluginMetadataAttribute>(inherit: false);
                if (metadata == null)
                    continue;

                ConstructorInfo? ctor = type.GetConstructor(
                    BindingFlags.Public | BindingFlags.Instance,
                    binder: null,
                    types: new[] { typeof(PluginContext) },
                    modifiers: null);
                if (ctor == null)
                    continue;

                var plugin = (IPlugin)ctor.Invoke(new object[] { context });
                string result = await plugin.ExecuteAsync("order-42");
                Console.WriteLine($"assembly={pluginIdentity};infoVersion={pluginInfoVersion};protocol={metadata.ProtocolName};category={metadata.Category};result={result}");
                discovered++;
            }

            if (discovered == 0)
            {
                Console.Error.WriteLine("ERROR: No matching plugins discovered.");
                return 12;
            }

            return 0;
        }

        private static Dictionary<string, string> IndexAssemblyNames(string directory)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (!Directory.Exists(directory))
                return map;

            foreach (string dll in Directory.GetFiles(directory, "*.dll"))
            {
                try
                {
                    string? name = AssemblyName.GetAssemblyName(dll).Name;
                    if (!string.IsNullOrEmpty(name))
                        map[name] = dll;
                }
                catch
                {
                }
            }
            return map;
        }

        private static void RegisterDirectoryResolver(AssemblyLoadContext alc, string directory)
        {
            var index = IndexAssemblyNames(directory);
            alc.Resolving += (context, assemblyName) =>
            {
                if (!string.IsNullOrEmpty(assemblyName.Name) && index.TryGetValue(assemblyName.Name, out string? path))
                    return context.LoadFromAssemblyPath(path);
                return null;
            };
        }

        private sealed record ReversedAssemblyMetadata(
            string AssemblyName,
            string AssemblyFullName,
            string AssemblyVersion,
            string FileVersion,
            string InformationalVersion,
            string Title,
            string Product,
            string Configuration,
            IReadOnlyList<(string RenamedTypeName, string RenamedMemberName, string OriginalName)> RenamedMembers);

        // Standalone zero-dependency seed marker verification & decryption matching Obfuscar.SeedMarker.
        private static bool TryReadSeededMetadata(Assembly assembly, string seed, out ReversedAssemblyMetadata metadata)
        {
            metadata = null!;
            byte[] key = Encoding.UTF8.GetBytes(seed);
            byte[] nameHash = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:name"));
            string resourceName = Convert.ToHexString(nameHash, 0, 12).ToLowerInvariant();
            byte[] expectedToken = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:token"));

            using Stream? stream = assembly.GetManifestResourceStream(resourceName);
            if (stream == null)
                return false;

            using var ms = new MemoryStream();
            stream.CopyTo(ms);
            byte[] envelope = ms.ToArray();
            if (envelope.Length < 32 + 16 + 16 + 32)
                return false;

            if (!CryptographicOperations.FixedTimeEquals(envelope.AsSpan(0, 32), expectedToken))
                return false;

            int macOffset = envelope.Length - 32;
            byte[] macKey = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:mac-key"));
            byte[] expectedMac = HMACSHA256.HashData(macKey, envelope.AsSpan(0, macOffset));
            if (!CryptographicOperations.FixedTimeEquals(envelope.AsSpan(macOffset, 32), expectedMac))
                return false;

            byte[] encKey = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:enc-key"));
            byte[] iv = envelope.AsSpan(32, 16).ToArray();
            byte[] ciphertext = envelope.AsSpan(48, macOffset - 48).ToArray();

            try
            {
                using var aes = Aes.Create();
                aes.Key = encKey;
                byte[] plaintext = aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);

                using var pms = new MemoryStream(plaintext);
                using var br = new BinaryReader(pms, Encoding.UTF8);
                byte version = br.ReadByte();
                if (version != 1 && version != 2)
                    return false;

                string asmName = br.ReadString();
                string asmFullName = br.ReadString();
                string asmVersion = br.ReadString();
                string fileVersion = br.ReadString();
                string infoVersion = br.ReadString();
                string title = br.ReadString();
                string product = br.ReadString();
                string configuration = br.ReadString();

                var renamedMembers = new List<(string, string, string)>();
                if (version >= 2)
                {
                    int count = br.ReadInt32();
                    if (count < 0)
                        return false;
                    for (int i = 0; i < count; i++)
                        renamedMembers.Add((br.ReadString(), br.ReadString(), br.ReadString()));
                }

                if (pms.Position != plaintext.Length)
                    return false;

                metadata = new ReversedAssemblyMetadata(
                    asmName, asmFullName, asmVersion, fileVersion, infoVersion, title, product, configuration, renamedMembers);
                return true;
            }
            catch (Exception ex) when (ex is CryptographicException or IOException or FormatException)
            {
                return false;
            }
        }

        private sealed class PluginLoadContext : AssemblyLoadContext
        {
            private readonly Dictionary<string, string> _index;

            public PluginLoadContext(string pluginDir) : base(isCollectible: false)
            {
                _index = IndexAssemblyNames(pluginDir);
            }

            protected override Assembly? Load(AssemblyName assemblyName)
            {
                // Share already-loaded Contracts assembly from the default ALC so interface identity matches.
                if (string.Equals(assemblyName.Name, typeof(IPlugin).Assembly.GetName().Name, StringComparison.OrdinalIgnoreCase))
                    return typeof(IPlugin).Assembly;

                if (!string.IsNullOrEmpty(assemblyName.Name) && _index.TryGetValue(assemblyName.Name, out string? path))
                    return LoadFromAssemblyPath(path);

                return null;
            }
        }
    }
}
