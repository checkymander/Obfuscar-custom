using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Acme.ReflectiveSample.Contracts;

namespace Acme.ReflectiveSample.Host
{
    internal static class Program
    {
        public static async Task<int> Main(string[] args)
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

            // R7: Verify seed commitment marker on both Contracts and plugin assemblies when a seed is expected.
            if (!string.IsNullOrEmpty(expectedSeed))
            {
                if (!VerifySeedMarker(typeof(IPlugin).Assembly, expectedSeed))
                {
                    Console.Error.WriteLine("REJECTED: Contracts assembly seed marker mismatch.");
                    return 10;
                }

                if (!VerifySeedMarker(pluginAssembly, expectedSeed))
                {
                    Console.Error.WriteLine("REJECTED: Plugin assembly seed marker mismatch or missing.");
                    return 11;
                }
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
                Console.WriteLine($"protocol={metadata.ProtocolName};category={metadata.Category};result={result}");
                discovered++;
            }

            if (discovered == 0)
            {
                Console.Error.WriteLine("ERROR: No matching plugins discovered.");
                return 12;
            }

            return 0;
        }

        // Standalone zero-dependency seed marker verification matching Obfuscar.SeedMarker.
        private static bool VerifySeedMarker(Assembly assembly, string seed)
        {
            byte[] key = Encoding.UTF8.GetBytes(seed);
            byte[] nameHash = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:name"));
            string resourceName = Convert.ToHexString(nameHash, 0, 12).ToLowerInvariant();
            byte[] expectedToken = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:token"));

            using Stream? stream = assembly.GetManifestResourceStream(resourceName);
            if (stream == null || stream.Length != expectedToken.Length)
                return false;

            byte[] actual = new byte[expectedToken.Length];
            stream.ReadExactly(actual);
            return CryptographicOperations.FixedTimeEquals(actual, expectedToken);
        }

        private sealed class PluginLoadContext : AssemblyLoadContext
        {
            private readonly string _pluginDir;

            public PluginLoadContext(string pluginDir) : base(isCollectible: false)
            {
                _pluginDir = pluginDir;
            }

            protected override Assembly? Load(AssemblyName assemblyName)
            {
                // Share already-loaded Contracts assembly from the default ALC so interface identity matches.
                if (string.Equals(assemblyName.Name, typeof(IPlugin).Assembly.GetName().Name, StringComparison.OrdinalIgnoreCase))
                    return typeof(IPlugin).Assembly;

                string candidate = Path.Combine(_pluginDir, assemblyName.Name + ".dll");
                return File.Exists(candidate) ? LoadFromAssemblyPath(candidate) : null;
            }
        }
    }
}
