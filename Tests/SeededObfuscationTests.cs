using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Loader;
using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Mono.Cecil;
using Obfuscar;
using Xunit;

namespace ObfuscarTests
{
    public class SeededObfuscationTests
    {
        private sealed class CollectibleLoadContext : AssemblyLoadContext
        {
            private readonly string _directory;
            private readonly Dictionary<string, string> _byAssemblyName;

            public CollectibleLoadContext(string directory) : base(isCollectible: true)
            {
                _directory = directory;
                _byAssemblyName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (string dll in Directory.GetFiles(directory, "*.dll"))
                {
                    try
                    {
                        string asmName = AssemblyName.GetAssemblyName(dll).Name;
                        if (!string.IsNullOrEmpty(asmName))
                            _byAssemblyName[asmName] = dll;
                    }
                    catch
                    {
                    }
                }
            }

            protected override Assembly Load(AssemblyName assemblyName)
            {
                if (!string.IsNullOrEmpty(assemblyName.Name) &&
                    _byAssemblyName.TryGetValue(assemblyName.Name, out string mappedPath))
                    return LoadFromStream(new MemoryStream(File.ReadAllBytes(mappedPath)));

                string candidate = Path.Combine(_directory, assemblyName.Name + ".dll");
                if (File.Exists(candidate))
                    return LoadFromStream(new MemoryStream(File.ReadAllBytes(candidate)));
                return null;
            }

            public Assembly LoadFileIntoMemory(string path)
            {
                return LoadFromStream(new MemoryStream(File.ReadAllBytes(path)));
            }
        }

        private static void TryDeleteDir(string path)
        {
            if (!Directory.Exists(path))
                return;

            try
            {
                Directory.Delete(path, true);
            }
            catch (IOException)
            {
                // Upstream Obfuscar keeps Cecil input streams open until GC finalization on Windows.
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private static string CreateTempDir(string prefix)
        {
            string dir = Path.Combine(Path.GetTempPath(), "obfuscar-seeded-" + prefix + "-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return dir;
        }

        private static string CompileCSharp(string outputDir, string assemblyName, string source, params string[] referencePaths)
        {
            var tree = CSharpSyntaxTree.ParseText(source, new CSharpParseOptions(LanguageVersion.Latest));
            var refs = new List<MetadataReference>();

            string runtimeDir = Path.GetDirectoryName(typeof(object).Assembly.Location);
            string[] coreAssemblies =
            {
                "System.Private.CoreLib.dll",
                "System.Runtime.dll",
                "System.Console.dll",
                "System.Collections.dll",
                "System.Linq.dll"
            };

            foreach (string asm in coreAssemblies)
            {
                string path = Path.Combine(runtimeDir, asm);
                if (File.Exists(path))
                    refs.Add(MetadataReference.CreateFromFile(path));
            }

            foreach (string r in referencePaths)
                refs.Add(MetadataReference.CreateFromFile(r));

            var compilation = CSharpCompilation.Create(
                assemblyName,
                new[] { tree },
                refs,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable));

            string outFile = Path.Combine(outputDir, assemblyName + ".dll");
            var result = compilation.Emit(outFile);
            if (!result.Success)
            {
                string errors = string.Join(Environment.NewLine,
                    result.Diagnostics.Where(d => d.Severity == DiagnosticSeverity.Error).Select(d => d.ToString()));
                Assert.Fail($"Failed to compile {assemblyName}:{Environment.NewLine}{errors}");
            }

            return outFile;
        }

        private static void RunObfuscar(string xml)
        {
            var obf = Obfuscator.CreateFromXml(xml);
            obf.RunRules();
        }

        private static Dictionary<string, string> ReadAllSymbolNames(string assemblyPath)
        {
            var names = new Dictionary<string, string>();
            using (var asm = AssemblyDefinition.ReadAssembly(assemblyPath))
            {
                var types = asm.MainModule.GetTypes()
                    .Where(t => t.FullName != "<Module>" && !t.IsAbstract && !t.IsSealed || t.IsInterface || t.IsPublic)
                    .ToList();
                int ti = 0;
                foreach (var t in types)
                {
                    names[$"type[{ti}].ns"] = t.Namespace;
                    names[$"type[{ti}].name"] = t.Name;
                    names[$"type[{ti}].full"] = t.FullName;
                    ti++;
                }
            }
            return names;
        }

        private static string ExtractAllStrings(byte[] bytes)
        {
            var sb = new StringBuilder();
            sb.Append(Encoding.UTF8.GetString(bytes));
            sb.Append('\n');
            sb.Append(Encoding.Unicode.GetString(bytes));
            return sb.ToString();
        }

        // ---------------- R1: Seed-driven names ----------------

        [Fact]
        public void R1_SameSeed_DifferentSeed_And_UnrelatedCodeChange()
        {
            string root = CreateTempDir("r1");
            try
            {
                string targetClass = @"
namespace Acme.Payments.Core
{
    public class LedgerService<TAccount>
    {
        public int TransactionCount;
        public string LedgerName { get; set; } = ""default"";
        public event System.EventHandler? Settled;

        public TAccount ProcessOrder<TItem>(TAccount account, TItem item, int retryLimit)
        {
            Settled?.Invoke(this, System.EventArgs.Empty);
            TransactionCount += retryLimit;
            return account;
        }

        public class EntryRecord
        {
            public string Memo = ""memo"";
        }
    }
}";

                string unrelatedExtra = @"
namespace Acme.Unrelated.Alpha
{
    public class AddedBeforeA
    {
        public string NoiseField = ""noise-alpha"";
        public int ComputeNoise(int x) => x + 1;
    }
}
namespace Acme.Zeta.Extra
{
    public class AddedAfterZ
    {
        public string ExtraProp { get; set; } = ""noise-zeta"";
        public void DoExtra(string s) { }
    }
}";

                string inBase = Path.Combine(root, "in-base");
                string inExpanded = Path.Combine(root, "in-expanded");
                Directory.CreateDirectory(inBase);
                Directory.CreateDirectory(inExpanded);

                string dllBase = CompileCSharp(inBase, "SampleR1", targetClass);
                string dllExpanded = CompileCSharp(inExpanded, "SampleR1", unrelatedExtra + "\n" + targetClass);

                string outSeed1A = Path.Combine(root, "out-s1-a");
                string outSeed1B = Path.Combine(root, "out-s1-b");
                string outSeed2 = Path.Combine(root, "out-s2");
                string outSeed1Expanded = Path.Combine(root, "out-s1-expanded");

                string MakeXml(string inPath, string outPath, string seed) => $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inPath}' />
  <Var name='OutPath' value='{outPath}' />
  <Var name='Seed' value='{seed}' />
  <Module file='$(InPath)\SampleR1.dll' />
</Obfuscator>";

                RunObfuscar(MakeXml(inBase, outSeed1A, "build-seed-001"));
                RunObfuscar(MakeXml(inBase, outSeed1B, "build-seed-001"));
                RunObfuscar(MakeXml(inBase, outSeed2, "build-seed-002"));
                RunObfuscar(MakeXml(inExpanded, outSeed1Expanded, "build-seed-001"));

                // Extract target type and all its member/parameter names from each output by structural shape.
                (string Ns, string TypeName, string NestedName, string TypeGenericParam, string FieldName, string PropName, string EventName, string MethodName, string MethodGenericParam, string[] ParamNames)
                    InspectLedger(string dllPath)
                {
                    using var asm = AssemblyDefinition.ReadAssembly(dllPath);
                    var ledger = asm.MainModule.Types.Single(t => t.IsPublic && t.GenericParameters.Count == 1);
                    var nested = ledger.NestedTypes.Single();
                    var field = ledger.Fields.Single(f => f.FieldType.FullName == "System.Int32");
                    var prop = ledger.Properties.Single();
                    var evt = ledger.Events.Single();
                    var method = ledger.Methods.Single(m => m.GenericParameters.Count == 1);
                    return (
                        ledger.Namespace,
                        ledger.Name,
                        nested.Name,
                        ledger.GenericParameters[0].Name,
                        field.Name,
                        prop.Name,
                        evt.Name,
                        method.Name,
                        method.GenericParameters[0].Name,
                        method.Parameters.Select(p => p.Name).ToArray());
                }

                var r1A = InspectLedger(Path.Combine(outSeed1A, "SampleR1.dll"));
                var r1B = InspectLedger(Path.Combine(outSeed1B, "SampleR1.dll"));
                var r2 = InspectLedger(Path.Combine(outSeed2, "SampleR1.dll"));
                var r1Exp = InspectLedger(Path.Combine(outSeed1Expanded, "SampleR1.dll"));

                // Same seed -> identical names everywhere.
                Assert.Equal(r1A.Ns, r1B.Ns);
                Assert.Equal(r1A.TypeName, r1B.TypeName);
                Assert.Equal(r1A.NestedName, r1B.NestedName);
                Assert.Equal(r1A.TypeGenericParam, r1B.TypeGenericParam);
                Assert.Equal(r1A.FieldName, r1B.FieldName);
                Assert.Equal(r1A.PropName, r1B.PropName);
                Assert.Equal(r1A.EventName, r1B.EventName);
                Assert.Equal(r1A.MethodName, r1B.MethodName);
                Assert.Equal(r1A.MethodGenericParam, r1B.MethodGenericParam);
                Assert.Equal(r1A.ParamNames, r1B.ParamNames);

                // Different seed -> different names everywhere.
                Assert.NotEqual(r1A.Ns, r2.Ns);
                Assert.NotEqual(r1A.TypeName, r2.TypeName);
                Assert.NotEqual(r1A.NestedName, r2.NestedName);
                Assert.NotEqual(r1A.TypeGenericParam, r2.TypeGenericParam);
                Assert.NotEqual(r1A.FieldName, r2.FieldName);
                Assert.NotEqual(r1A.PropName, r2.PropName);
                Assert.NotEqual(r1A.EventName, r2.EventName);
                Assert.NotEqual(r1A.MethodName, r2.MethodName);
                Assert.NotEqual(r1A.MethodGenericParam, r2.MethodGenericParam);
                Assert.NotEqual(r1A.ParamNames[0], r2.ParamNames[0]);

                // Adding unrelated classes before/after must NOT change ANY name on LedgerService.
                Assert.Equal(r1A.Ns, r1Exp.Ns);
                Assert.Equal(r1A.TypeName, r1Exp.TypeName);
                Assert.Equal(r1A.NestedName, r1Exp.NestedName);
                Assert.Equal(r1A.TypeGenericParam, r1Exp.TypeGenericParam);
                Assert.Equal(r1A.FieldName, r1Exp.FieldName);
                Assert.Equal(r1A.PropName, r1Exp.PropName);
                Assert.Equal(r1A.EventName, r1Exp.EventName);
                Assert.Equal(r1A.MethodName, r1Exp.MethodName);
                Assert.Equal(r1A.MethodGenericParam, r1Exp.MethodGenericParam);
                Assert.Equal(r1A.ParamNames, r1Exp.ParamNames);

                // None of the original names remain.
                Assert.DoesNotContain("Acme", r1A.Ns);
                Assert.DoesNotContain("LedgerService", r1A.TypeName);
                Assert.EndsWith("`1", r1A.TypeName);
                Assert.NotEqual("EntryRecord", r1A.NestedName);
                Assert.NotEqual("TAccount", r1A.TypeGenericParam);
                Assert.NotEqual("TransactionCount", r1A.FieldName);
                Assert.NotEqual("LedgerName", r1A.PropName);
                Assert.NotEqual("Settled", r1A.EventName);
                Assert.NotEqual("ProcessOrder", r1A.MethodName);
                Assert.NotEqual("TItem", r1A.MethodGenericParam);
                Assert.DoesNotContain("account", r1A.ParamNames);
                Assert.DoesNotContain("retryLimit", r1A.ParamNames);
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        // ---------------- R2: Rename everything & skip rules ----------------

        [Fact]
        public void R2_RenamesPublicApi_And_RespectsSkipRulesAndPInvoke()
        {
            string root = CreateTempDir("r2");
            try
            {
                string src = @"
using System.Reflection;
using System.Runtime.InteropServices;

namespace Vendor.PublicApi
{
    public interface IPublicContract
    {
        string Execute(int value);
    }

    public class PublicService : IPublicContract
    {
        public string Execute(int value) => value.ToString();
        public override string ToString() => ""svc"";
    }

    [Obfuscation(Exclude = true, ApplyToMembers = true)]
    public class PreservedByAttribute
    {
        public void KeepMe() { }
    }

    public class PreservedByConfig
    {
        public void KeepMethod() { }
    }

    internal static class NativeBindings
    {
        [DllImport(""kernel32.dll"")]
        public static extern uint GetCurrentProcessId();

        [DllImport(""kernel32.dll"", EntryPoint = ""GetCurrentProcessId"")]
        public static extern uint ManagedWrapperName();
    }
}";

                string inDir = Path.Combine(root, "in");
                string outDir = Path.Combine(root, "out");
                Directory.CreateDirectory(inDir);
                CompileCSharp(inDir, "SampleR2", src);

                string xml = $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outDir}' />
  <Var name='Seed' value='r2-seed' />
  <Module file='$(InPath)\SampleR2.dll'>
    <SkipType name='Vendor.PublicApi.PreservedByConfig' skipMethods='true' />
  </Module>
</Obfuscator>";

                RunObfuscar(xml);

                using var asm = AssemblyDefinition.ReadAssembly(Path.Combine(outDir, "SampleR2.dll"));

                // Public interface and service are renamed.
                Assert.Null(asm.MainModule.GetType("Vendor.PublicApi.IPublicContract"));
                Assert.Null(asm.MainModule.GetType("Vendor.PublicApi.PublicService"));

                // Attribute and config skip rules are still respected.
                var attrType = asm.MainModule.GetType("Vendor.PublicApi.PreservedByAttribute");
                Assert.NotNull(attrType);
                Assert.Contains(attrType.Methods, m => m.Name == "KeepMe");

                var cfgType = asm.MainModule.GetType("Vendor.PublicApi.PreservedByConfig");
                Assert.NotNull(cfgType);
                Assert.Contains(cfgType.Methods, m => m.Name == "KeepMethod");

                // Runtime-required System.Object.ToString override is preserved.
                var svcType = asm.MainModule.Types.Single(t => t.IsPublic && t.Interfaces.Count == 1);
                Assert.Contains(svcType.Methods, m => m.Name == "ToString");

                // P/Invoke methods keep their native EntryPoint ("GetCurrentProcessId") intact while managed names can be renamed.
                var nativeType = asm.MainModule.Types.Single(t => t.Methods.Any(m => m.IsPInvokeImpl));
                var pinvokes = nativeType.Methods.Where(m => m.IsPInvokeImpl).ToList();
                Assert.Equal(2, pinvokes.Count);
                Assert.All(pinvokes, m => Assert.Equal("GetCurrentProcessId", m.PInvokeInfo.EntryPoint));
                Assert.DoesNotContain(pinvokes, m => m.Name == "ManagedWrapperName");
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        // ---------------- R3: Cross-assembly consistency (combined vs separate runs) ----------------

        [Fact]
        public void R3_CombinedRun_And_SeparateRuns_AreByteIdentical_AndLoadable()
        {
            string root = CreateTempDir("r3");
            try
            {
                string libASrc = @"
using System;

namespace Acme.Contracts
{
    [AttributeUsage(AttributeTargets.Class)]
    public class PluginTagAttribute : Attribute
    {
        public string Name { get; }
        public string? Category { get; set; }
        public Type? RelatedType { get; set; }

        public PluginTagAttribute(string name)
        {
            Name = name;
        }
    }

    public interface IGreeter
    {
        string Greet(string target);
    }

    public interface IRepository<T>
    {
        T Wrap(T value);
    }

    public abstract class BaseEngine
    {
        public string EngineTag = ""engine-v1"";
        public virtual int Compute(int x) => x * 2;
        public abstract string Describe();
    }
}";

                string appBSrc = @"
using System;
using Acme.Contracts;

namespace Acme.Plugin
{
    public class Payload
    {
        public string Text { get; set; } = """";
    }

    [PluginTag(""secret-greeter"", Category = ""comms"", RelatedType = typeof(Payload))]
    public class FancyGreeter : BaseEngine, IGreeter, IRepository<Payload>
    {
        public string Greet(string target) => $""hello:{target}:{EngineTag}"";

        public override int Compute(int x) => base.Compute(x) + 10;

        public override string Describe() => typeof(IGreeter).IsInterface ? ""ok"" : ""bad"";

        public Payload Wrap(Payload value) => new Payload { Text = ""wrapped:"" + value.Text };
    }
}";

                string inDir = Path.Combine(root, "in");
                Directory.CreateDirectory(inDir);
                string libADll = CompileCSharp(inDir, "LibA", libASrc);
                CompileCSharp(inDir, "AppB", appBSrc, libADll);

                // Mode 1: Combined multi-module run
                string outCombined = Path.Combine(root, "out-combined");
                string combinedXml = $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outCombined}' />
  <Var name='Seed' value='cross-asm-seed-42' />
  <Module file='$(InPath)\LibA.dll' />
  <Module file='$(InPath)\AppB.dll' />
</Obfuscator>";
                RunObfuscar(combinedXml);

                // Mode 2: Separate runs (Run 1 = LibA only, Run 2 = AppB only with LibA on AssemblySearchPath)
                string outSeparate = Path.Combine(root, "out-separate");
                string run1Xml = $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outSeparate}' />
  <Var name='Seed' value='cross-asm-seed-42' />
  <Module file='$(InPath)\LibA.dll' />
</Obfuscator>";
                string run2Xml = $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outSeparate}' />
  <Var name='Seed' value='cross-asm-seed-42' />
  <AssemblySearchPath path='{inDir}' />
  <Module file='$(InPath)\AppB.dll' />
</Obfuscator>";
                RunObfuscar(run1Xml);
                RunObfuscar(run2Xml);

                // Combined and separate runs must produce byte-identical output for BOTH assemblies!
                Assert.Equal(
                    File.ReadAllBytes(Path.Combine(outCombined, "LibA.dll")),
                    File.ReadAllBytes(Path.Combine(outSeparate, "LibA.dll")));
                Assert.Equal(
                    File.ReadAllBytes(Path.Combine(outCombined, "AppB.dll")),
                    File.ReadAllBytes(Path.Combine(outSeparate, "AppB.dll")));

                // Load separate-run obfuscated assemblies at runtime and verify full execution & reflection.
                var alc = new CollectibleLoadContext(outSeparate);
                try
                {
                    Assembly libAAsm = alc.LoadFileIntoMemory(Path.Combine(outSeparate, "LibA.dll"));
                    Assembly appBAsm = alc.LoadFileIntoMemory(Path.Combine(outSeparate, "AppB.dll"));

                    Type attrType = libAAsm.GetExportedTypes().Single(t => typeof(Attribute).IsAssignableFrom(t));
                    Type greeterIface = libAAsm.GetExportedTypes().Single(t => t.IsInterface && !t.IsGenericTypeDefinition);
                    Type repoIfaceDef = libAAsm.GetExportedTypes().Single(t => t.IsInterface && t.IsGenericTypeDefinition);
                    Type baseEngineType = libAAsm.GetExportedTypes().Single(t => t.IsAbstract && !t.IsInterface);

                    Type fancyType = appBAsm.GetExportedTypes().Single(t => greeterIface.IsAssignableFrom(t));
                    Type payloadType = appBAsm.GetExportedTypes().Single(t => t != fancyType);

                    // Verify custom attribute strings decoded cleanly AND typeof(Payload) resolved to renamed Payload!
                    object attrObj = fancyType.GetCustomAttributes(attrType, false).Single();
                    string attrName = (string)attrType.GetProperties().Single(p => p.PropertyType == typeof(string) && !p.CanWrite).GetValue(attrObj);
                    string attrCategory = (string)attrType.GetProperties().Single(p => p.PropertyType == typeof(string) && p.CanWrite).GetValue(attrObj);
                    Type attrRelated = (Type)attrType.GetProperties().Single(p => p.PropertyType == typeof(Type)).GetValue(attrObj);

                    Assert.Equal("secret-greeter", attrName);
                    Assert.Equal("comms", attrCategory);
                    Assert.Equal(payloadType, attrRelated);

                    // Verify interface dispatch, virtual override, base call, field read, and generic interface.
                    object instance = Activator.CreateInstance(fancyType);
                    MethodInfo greetMethod = greeterIface.GetMethods().Single();
                    Assert.Equal("hello:world:engine-v1", (string)greetMethod.Invoke(instance, new object[] { "world" }));

                    MethodInfo computeMethod = baseEngineType.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                        .Single(m => m.ReturnType == typeof(int));
                    Assert.Equal(20, (int)computeMethod.Invoke(instance, new object[] { 5 }));

                    MethodInfo describeMethod = baseEngineType.GetMethods().Single(m => m.ReturnType == typeof(string) && m.DeclaringType == baseEngineType);
                    Assert.Equal("ok", (string)describeMethod.Invoke(instance, null));

                    Type closedRepo = repoIfaceDef.MakeGenericType(payloadType);
                    Assert.True(closedRepo.IsAssignableFrom(fancyType));
                    object payload = Activator.CreateInstance(payloadType);
                    PropertyInfo textProp = payloadType.GetProperties().Single();
                    textProp.SetValue(payload, "abc");
                    object wrapped = closedRepo.GetMethods().Single().Invoke(instance, new[] { payload });
                    Assert.Equal("wrapped:abc", (string)textProp.GetValue(wrapped));
                }
                finally
                {
                    alc.Unload();
                }
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        // ---------------- R3: Hierarchies (overrides, diamond interfaces, inherited impls) ----------------

        [Fact]
        public void R3_Hierarchies_DiamondInterfaces_And_InheritedInterfaceImpls_Execute()
        {
            string root = CreateTempDir("r3-hier");
            try
            {
                string src = @"
using System;

namespace Acme.Hierarchies
{
    public interface IAlpha { string Execute(); }
    public interface IBeta { string Execute(); }
    public interface IExplicit { string SecretCall(); }
    public interface ICustomClosable { void Dispose(); }
    public interface IRunner { string Run(int x); }

    public class Diamond : IAlpha, IBeta, IExplicit, IDisposable, ICustomClosable
    {
        public bool Disposed;
        public virtual string Execute() => ""diamond-base"";
        string IExplicit.SecretCall() => ""explicit-ok"";
        public void Dispose() { Disposed = true; }
    }

    public class DiamondChild : Diamond
    {
        public override string Execute() => ""diamond-child"";
    }

    public class BaseRunner
    {
        public virtual string Run(int x) => ""base:"" + x;
    }

    public class InheritedRunner : BaseRunner, IRunner
    {
    }

    public class DerivedInheritedRunner : InheritedRunner
    {
        public override string Run(int x) => ""derived:"" + x;
    }

    public static class Harness
    {
        public static string VerifyAll()
        {
            DiamondChild d = new DiamondChild();
            IAlpha a = d;
            IBeta b = d;
            IExplicit e = d;
            IDisposable disp = d;
            ICustomClosable cc = d;
            disp.Dispose();
            cc.Dispose();

            IRunner r1 = new InheritedRunner();
            IRunner r2 = new DerivedInheritedRunner();

            return string.Join(""|"", a.Execute(), b.Execute(), e.SecretCall(), d.Disposed, r1.Run(1), r2.Run(2));
        }
    }
}";

                string inDir = Path.Combine(root, "in");
                string outDir = Path.Combine(root, "out");
                Directory.CreateDirectory(inDir);
                CompileCSharp(inDir, "HierLib", src);

                string xml = $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outDir}' />
  <Var name='Seed' value='hier-seed-99' />
  <Module file='$(InPath)\HierLib.dll' />
</Obfuscator>";
                RunObfuscar(xml);

                // Verify IAlpha.Execute and IBeta.Execute got DIFFERENT deterministic names (independent of Diamond).
                using (var asm = AssemblyDefinition.ReadAssembly(Path.Combine(outDir, "HierLib.dll")))
                {
                    var execInterfaces = asm.MainModule.Types
                        .Where(t => t.IsInterface && t.Methods.Count == 1 && t.Methods[0].ReturnType.FullName == "System.String" && t.Methods[0].Parameters.Count == 0)
                        .ToList();
                    Assert.Equal(3, execInterfaces.Count); // IAlpha, IBeta, IExplicit
                    Assert.Equal(3, execInterfaces.Select(t => t.Methods[0].Name).Distinct().Count());
                }

                // Load and invoke Harness.VerifyAll() at runtime.
                var alc = new CollectibleLoadContext(outDir);
                try
                {
                    Assembly loaded = alc.LoadFileIntoMemory(Path.Combine(outDir, "HierLib.dll"));
                    Type harness = loaded.GetExportedTypes().Single(t => t.IsAbstract && t.IsSealed);
                    MethodInfo verify = harness.GetMethods(BindingFlags.Public | BindingFlags.Static).Single();
                    string output = (string)verify.Invoke(null, null);
                    Assert.Equal("diamond-child|diamond-child|explicit-ok|True|base:1|derived:2", output);
                }
                finally
                {
                    alc.Unload();
                }
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        // ---------------- R4: No original strings ----------------

        [Fact]
        public void R4_StringsScanFindsNoCallerStrings_AndRuntimeRecoversThem()
        {
            string root = CreateTempDir("r4");
            try
            {
                string src = @"
using System;
using System.Diagnostics;
using System.Reflection;

[assembly: AssemblyTitle(""SecretTitleToken"")]
[assembly: AssemblyProduct(""SecretProductToken"")]
[assembly: AssemblyCompany(""SecretCompanyToken"")]
[assembly: AssemblyConfiguration(""SecretConfigToken"")]
[assembly: AssemblyCopyright(""SecretCopyrightToken"")]
[assembly: AssemblyMetadata(""SecretMetaKey"", ""SecretMetaValue"")]

namespace SecretVendor.ConfidentialDomain
{
    [AttributeUsage(AttributeTargets.Class)]
    public class ProtocolMarkerAttribute : Attribute
    {
        public string WireName { get; }
        public string[] Aliases { get; }
        public object Extra { get; }
        public string? Region { get; set; }

        public ProtocolMarkerAttribute(string wireName, string[] aliases, object extra)
        {
            WireName = wireName;
            Aliases = aliases;
            Extra = extra;
        }
    }

    [DebuggerDisplay(""SecretDebuggerText={SecretProperty}"")]
    [Obsolete(""SecretObsoleteMessage"")]
    [ProtocolMarker(""proto_wire_v7"", new[] { ""alias_alpha"", ""alias_beta"" }, ""boxed_secret_val"", Region = ""eu_secret_west"")]
    public class ConfidentialHandler
    {
        public const string ApiEndpointConst = ""https://internal.secret.local/v1/ingest"";
        public string SecretProperty { get; set; } = ""prop_default_secret"";

        public string BuildPayload(string? secretParamName = ""optional_default_secret"")
        {
            string aqn = ""SecretVendor.ConfidentialDomain.ConfidentialHandler, SecretStringsLib, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"";
            return ApiEndpointConst + ""|"" + SecretProperty + ""|"" + secretParamName + ""|"" + aqn;
        }
    }
}";

                string inDir = Path.Combine(root, "in");
                string outDir = Path.Combine(root, "out");
                Directory.CreateDirectory(inDir);
                CompileCSharp(inDir, "SecretStringsLib", src);

                string xml = $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outDir}' />
  <Var name='Seed' value='super-secret-build-seed-xyz' />
  <Module file='$(InPath)\SecretStringsLib.dll' />
</Obfuscator>";
                RunObfuscar(xml);

                string outDll = Path.Combine(outDir, "SecretStringsLib.dll");
                byte[] rawBytes = File.ReadAllBytes(outDll);
                string allText = ExtractAllStrings(rawBytes);

                string[] forbiddenStrings =
                {
                    "SecretTitleToken",
                    "SecretProductToken",
                    "SecretCompanyToken",
                    "SecretConfigToken",
                    "SecretCopyrightToken",
                    "SecretMetaKey",
                    "SecretMetaValue",
                    "SecretVendor",
                    "ConfidentialDomain",
                    "ProtocolMarkerAttribute",
                    "ConfidentialHandler",
                    "ApiEndpointConst",
                    "SecretProperty",
                    "BuildPayload",
                    "secretParamName",
                    "SecretDebuggerText",
                    "SecretObsoleteMessage",
                    "proto_wire_v7",
                    "alias_alpha",
                    "alias_beta",
                    "boxed_secret_val",
                    "eu_secret_west",
                    "https://internal.secret.local/v1/ingest",
                    "prop_default_secret",
                    "optional_default_secret",
                    "Version=1.0.0.0, Culture=neutral, PublicKeyToken=null",
                    "super-secret-build-seed-xyz",
                    "SeedMarker"
                };

                foreach (string forbidden in forbiddenStrings)
                {
                    Assert.DoesNotContain(forbidden, allText, StringComparison.Ordinal);
                }

                // Verify all runtime string literals, lowered const strings, and custom attribute strings recover verbatim!
                var alc = new CollectibleLoadContext(outDir);
                try
                {
                    Assembly loaded = alc.LoadFileIntoMemory(outDll);
                    Type attrType = loaded.GetExportedTypes().Single(t => typeof(Attribute).IsAssignableFrom(t));
                    Type handlerType = loaded.GetExportedTypes().Single(t => t != attrType);

                    object attrObj = handlerType.GetCustomAttributes(attrType, false).Single();
                    string wireName = (string)attrType.GetProperties().Single(p => p.PropertyType == typeof(string) && !p.CanWrite).GetValue(attrObj);
                    string[] aliases = (string[])attrType.GetProperties().Single(p => p.PropertyType == typeof(string[])).GetValue(attrObj);
                    object extra = attrType.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                        .Single(p => p.PropertyType == typeof(object)).GetValue(attrObj);
                    string region = (string)attrType.GetProperties().Single(p => p.PropertyType == typeof(string) && p.CanWrite).GetValue(attrObj);

                    Assert.Equal("proto_wire_v7", wireName);
                    Assert.Equal(new[] { "alias_alpha", "alias_beta" }, aliases);
                    Assert.Equal("boxed_secret_val", extra);
                    Assert.Equal("eu_secret_west", region);

                    // Lowered const string field is still readable via reflection.
                    FieldInfo constField = handlerType.GetFields(BindingFlags.Public | BindingFlags.Static).Single();
                    Assert.Equal("https://internal.secret.local/v1/ingest", (string)constField.GetValue(null));

                    object handler = Activator.CreateInstance(handlerType);
                    MethodInfo buildPayload = handlerType.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                        .Single(m => !m.IsSpecialName);
                    string payload = (string)buildPayload.Invoke(handler, new object[] { "arg1" });
                    Assert.Equal(
                        "https://internal.secret.local/v1/ingest|prop_default_secret|arg1|SecretVendor.ConfidentialDomain.ConfidentialHandler, SecretStringsLib, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null",
                        payload);
                }
                finally
                {
                    alc.Unload();
                }
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        // ---------------- R5: Reproducibility ----------------

        [Fact]
        public void R5_RepeatRunsWithSameSeed_AreByteIdentical()
        {
            string root = CreateTempDir("r5");
            try
            {
                string src = @"
using System;
namespace Repro.Demo
{
    public class TagAttribute : Attribute
    {
        public string Value { get; }
        public TagAttribute(string value) { Value = value; }
    }

    [Tag(""repro-tag"")]
    public class Worker
    {
        public const string Banner = ""hello-repro"";
        public string Greet(string who) => Banner + "":"" + who;
    }
}";

                string inDir = Path.Combine(root, "in");
                string out1 = Path.Combine(root, "out1");
                string out2 = Path.Combine(root, "out2");
                Directory.CreateDirectory(inDir);
                CompileCSharp(inDir, "ReproLib", src);

                string MakeXml(string outDir) => $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outDir}' />
  <Var name='Seed' value='reproducible-seed-2026' />
  <Var name='UseKoreanNames' value='true' />
  <Module file='$(InPath)\ReproLib.dll' />
</Obfuscator>";

                RunObfuscar(MakeXml(out1));
                System.Threading.Thread.Sleep(1100); // Cross 1-second PE timestamp boundary.
                RunObfuscar(MakeXml(out2));

                byte[] bytes1 = File.ReadAllBytes(Path.Combine(out1, "ReproLib.dll"));
                byte[] bytes2 = File.ReadAllBytes(Path.Combine(out2, "ReproLib.dll"));
                Assert.Equal(bytes1, bytes2);
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        // ---------------- R6 & R7: Safe by default & SeedMarker verification ----------------

        [Fact]
        public void R6_And_R7_SeedMarker_VerifiesSeed_And_UnseededStaysUpstream()
        {
            string root = CreateTempDir("r6-r7");
            try
            {
                string src = @"
namespace Acme.Check
{
    public class PublicWidget
    {
        private int _secretField = 7;
        public int GetValue() => _secretField;
    }
}";

                string inDir = Path.Combine(root, "in");
                string outUnseeded = Path.Combine(root, "out-unseeded");
                string outSeedA = Path.Combine(root, "out-seed-a");
                string outSeedB = Path.Combine(root, "out-seed-b");
                Directory.CreateDirectory(inDir);
                string origDll = CompileCSharp(inDir, "MarkerLib", src);

                RunObfuscar($@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outUnseeded}' />
  <Module file='$(InPath)\MarkerLib.dll' />
</Obfuscator>");

                RunObfuscar($@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outSeedA}' />
  <Var name='Seed' value='seed-alpha' />
  <Module file='$(InPath)\MarkerLib.dll' />
</Obfuscator>");

                RunObfuscar($@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outSeedB}' />
  <Var name='Seed' value='seed-beta' />
  <Module file='$(InPath)\MarkerLib.dll' />
</Obfuscator>");

                string unseededDll = Path.Combine(outUnseeded, "MarkerLib.dll");
                string seedADll = Path.Combine(outSeedA, "MarkerLib.dll");
                string seedBDll = Path.Combine(outSeedB, "MarkerLib.dll");

                // R6: Unseeded run preserves public API by default and embeds no seed marker.
                using (var asm = AssemblyDefinition.ReadAssembly(unseededDll))
                {
                    Assert.NotNull(asm.MainModule.GetType("Acme.Check.PublicWidget"));
                    Assert.Empty(asm.MainModule.Resources);
                }

                // R7: SeedMarker verifies matching seed and rejects wrong seed, unobfuscated, and unseeded.
                Assert.True(SeedMarker.Verify(seedADll, "seed-alpha"));
                Assert.False(SeedMarker.Verify(seedADll, "seed-beta"));
                Assert.False(SeedMarker.Verify(seedBDll, "seed-alpha"));
                Assert.True(SeedMarker.Verify(seedBDll, "seed-beta"));
                Assert.False(SeedMarker.Verify(origDll, "seed-alpha"));
                Assert.False(SeedMarker.Verify(unseededDll, "seed-alpha"));

                // Also verify runtime System.Reflection.Assembly overload.
                var alc = new CollectibleLoadContext(outSeedA);
                try
                {
                    Assembly loaded = alc.LoadFileIntoMemory(seedADll);
                    Assert.True(SeedMarker.Verify(loaded, "seed-alpha"));
                    Assert.False(SeedMarker.Verify(loaded, "seed-beta"));
                }
                finally
                {
                    alc.Unload();
                }

                // Seed itself must never appear in plain text in output.
                string textA = ExtractAllStrings(File.ReadAllBytes(seedADll));
                Assert.DoesNotContain("seed-alpha", textA, StringComparison.Ordinal);
                Assert.DoesNotContain("SeedMarker", textA, StringComparison.Ordinal);
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        // ---------------- R4 & R7: Assembly identity renaming & reversible version/identity metadata ----------------

        [Fact]
        public void R4_And_R7_PluginAssemblyIdentityAndVersionString_HiddenInBinary_AndReversibleOnLoader()
        {
            string root = CreateTempDir("r4-r7-asm-identity");
            try
            {
                string contractsSrc = @"
using System;
using System.Reflection;

[assembly: AssemblyVersion(""1.4.0.0"")]
[assembly: AssemblyFileVersion(""1.4.0.9"")]
[assembly: AssemblyInformationalVersion(""1.4.0+contracts-sha"")]
[assembly: AssemblyTitle(""ContractsTitleSecret"")]

namespace Vendor.Contracts
{
    [AttributeUsage(AttributeTargets.Class)]
    public sealed class TargetRefAttribute : Attribute
    {
        public Type RefType { get; }
        public TargetRefAttribute(Type refType) { RefType = refType; }
    }

    public sealed class EchoRequest { public string Message { get; set; } = """"; }
    public interface IEchoPlugin { string Echo(EchoRequest req); }
}";

                string pluginSrc = @"
using System.Reflection;
using Vendor.Contracts;

[assembly: AssemblyVersion(""2.3.4.0"")]
[assembly: AssemblyFileVersion(""2.3.4.5"")]
[assembly: AssemblyInformationalVersion(""2.3.4+deadbeef"")]
[assembly: AssemblyTitle(""EchoPluginTitle"")]
[assembly: AssemblyProduct(""EchoSuiteProduct"")]
[assembly: AssemblyConfiguration(""Release"")]

namespace Vendor.Plugins
{
    [TargetRef(typeof(EchoRequest))]
    public sealed class EchoPlugin : IEchoPlugin
    {
        public string Echo(EchoRequest req) => ""echo:"" + req.Message;
    }
}";

                string inDir = Path.Combine(root, "in");
                string outDir = Path.Combine(root, "out");
                Directory.CreateDirectory(inDir);

                string contractsDll = CompileCSharp(inDir, "Plugin.Contracts", contractsSrc);
                CompileCSharp(inDir, "Plugin.Echo", pluginSrc, contractsDll);

                const string seed = "echo-reversible-seed-2026";
                // Separate runs: obfuscate Plugin.Contracts first, then Plugin.Echo with search path.
                RunObfuscar($@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outDir}' />
  <Var name='Seed' value='{seed}' />
  <Module file='$(InPath)\Plugin.Contracts.dll' />
</Obfuscator>");

                RunObfuscar($@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outDir}' />
  <Var name='Seed' value='{seed}' />
  <AssemblySearchPath path='{inDir}' />
  <Module file='$(InPath)\Plugin.Echo.dll' />
</Obfuscator>");

                string obfContractsPath = Path.Combine(outDir, "Plugin.Contracts.dll");
                string obfEchoPath = Path.Combine(outDir, "Plugin.Echo.dll");

                // Output filenames on disk remain unchanged.
                Assert.True(File.Exists(obfContractsPath));
                Assert.True(File.Exists(obfEchoPath));

                // Raw binary scan: assembly names, module names, cross-assembly typeof() assembly names, and version attributes are absent.
                string echoText = ExtractAllStrings(File.ReadAllBytes(obfEchoPath));
                string contractsText = ExtractAllStrings(File.ReadAllBytes(obfContractsPath));
                foreach (string forbidden in new[]
                {
                    "Plugin.Echo",
                    "Plugin.Contracts",
                    "2.3.4.5",
                    "2.3.4+deadbeef",
                    "EchoPluginTitle",
                    "EchoSuiteProduct",
                    "ContractsTitleSecret",
                    "1.4.0+contracts-sha",
                    seed
                })
                {
                    Assert.DoesNotContain(forbidden, echoText, StringComparison.Ordinal);
                    Assert.DoesNotContain(forbidden, contractsText, StringComparison.Ordinal);
                }

                // Offline verification & reversal from disk path without loading into CLR.
                Assert.True(SeedMarker.TryReadMetadata(obfEchoPath, seed, out SeededAssemblyMetadata diskMeta));
                Assert.Equal("Plugin.Echo", diskMeta.AssemblyName);
                Assert.Equal("Plugin.Echo, Version=2.3.4.0, Culture=neutral, PublicKeyToken=null", diskMeta.AssemblyFullName);
                Assert.Equal("2.3.4.0", diskMeta.AssemblyVersion);
                Assert.Equal("2.3.4.5", diskMeta.FileVersion);
                Assert.Equal("2.3.4+deadbeef", diskMeta.InformationalVersion);
                Assert.Equal("EchoPluginTitle", diskMeta.Title);
                Assert.Equal("EchoSuiteProduct", diskMeta.Product);
                Assert.Equal("Release", diskMeta.Configuration);

                // Original field/property names are recoverable, keyed by their obfuscated names.
                Assert.True(SeedMarker.TryReadMetadata(obfContractsPath, seed, out SeededAssemblyMetadata contractsMeta));
                SeededNameEntry messageEntry = Assert.Single(contractsMeta.RenamedMembers, e => e.OriginalName == "Message");
                Assert.NotEqual("Message", messageEntry.RenamedMemberName);

                // Wrong seed is rejected.
                Assert.False(SeedMarker.TryReadMetadata(obfEchoPath, "wrong-seed", out _));

                // Reflective loading via AssemblyLoadContext: resolves renamed dependency on disk and reverses identity + cross-assembly typeof().
                var alc = new CollectibleLoadContext(outDir);
                try
                {
                    Assembly loadedContracts = alc.LoadFileIntoMemory(obfContractsPath);
                    Assembly loadedEcho = alc.LoadFileIntoMemory(obfEchoPath);

                    Assert.NotEqual("Plugin.Echo", loadedEcho.GetName().Name);
                    Assert.NotEqual("Plugin.Contracts", loadedContracts.GetName().Name);

                    Assert.True(SeedMarker.TryReadMetadata(loadedEcho, seed, out SeededAssemblyMetadata runtimeMeta));
                    Assert.Equal("Plugin.Echo, Version=2.3.4.0, Culture=neutral, PublicKeyToken=null", runtimeMeta.AssemblyFullName);
                    Assert.Equal("2.3.4+deadbeef", runtimeMeta.InformationalVersion);

                    Type attrType = loadedContracts.GetExportedTypes().Single(t => typeof(Attribute).IsAssignableFrom(t));
                    Type ifaceType = loadedContracts.GetExportedTypes().Single(t => t.IsInterface);
                    Type reqType = loadedContracts.GetExportedTypes().Single(t => !t.IsInterface && !typeof(Attribute).IsAssignableFrom(t));

                    Assert.Equal(messageEntry.RenamedTypeName, reqType.FullName);
                    Assert.NotNull(reqType.GetProperty(messageEntry.RenamedMemberName));
                    Assert.Null(reqType.GetProperty("Message"));

                    Type pluginType = loadedEcho.GetExportedTypes().Single(t => ifaceType.IsAssignableFrom(t));
                    object attrObj = pluginType.GetCustomAttributes(attrType, false).Single();
                    Type resolvedRefType = (Type)attrType.GetProperties().Single(p => p.PropertyType == typeof(Type)).GetValue(attrObj);
                    Assert.Equal(reqType, resolvedRefType);

                    object req = Activator.CreateInstance(reqType);
                    reqType.GetProperties().Single().SetValue(req, "ping");
                    object plugin = Activator.CreateInstance(pluginType);
                    string reply = (string)ifaceType.GetMethods().Single().Invoke(plugin, new[] { req });
                    Assert.Equal("echo:ping", reply);
                }
                finally
                {
                    alc.Unload();
                }
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        [Fact]
        public void R7_RenamedMembers_HandlesNestedGenericEnums_ExcludesPrivate_AndRespectsToggle()
        {
            string root = CreateTempDir("r7-member-map");
            try
            {
                string src = @"
namespace Vendor.Dtos
{
    public enum OrderStatus
    {
        Pending,
        Approved
    }

    public sealed class OuterContainer
    {
        private string _privateSecretField = ""hidden"";
        private int PrivateSecretProp { get; set; }
        public string PublicField = ""pub"";

        public string ReadPrivate() => _privateSecretField + PrivateSecretProp;

        public sealed class NestedPayload
        {
            public string CorrelationId { get; set; } = """";
        }
    }

    public sealed class GenericEnvelope<T>
    {
        public T? Data { get; set; }
    }
}";

                string inDir = Path.Combine(root, "in");
                string outEnabled = Path.Combine(root, "out-enabled");
                string outDisabled = Path.Combine(root, "out-disabled");
                Directory.CreateDirectory(inDir);
                CompileCSharp(inDir, "DtoLib", src);

                const string seed = "dto-map-seed-2026";
                RunObfuscar($@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outEnabled}' />
  <Var name='Seed' value='{seed}' />
  <Module file='$(InPath)\DtoLib.dll' />
</Obfuscator>");

                RunObfuscar($@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inDir}' />
  <Var name='OutPath' value='{outDisabled}' />
  <Var name='Seed' value='{seed}' />
  <Var name='EmbedMemberNames' value='false' />
  <Module file='$(InPath)\DtoLib.dll' />
</Obfuscator>");

                string enabledDll = Path.Combine(outEnabled, "DtoLib.dll");
                string disabledDll = Path.Combine(outDisabled, "DtoLib.dll");

                // EmbedMemberNames=false produces an empty member map (v1 envelope).
                Assert.True(SeedMarker.TryReadMetadata(disabledDll, seed, out SeededAssemblyMetadata disabledMeta));
                Assert.Empty(disabledMeta.RenamedMembers);

                // EmbedMemberNames=true (default) records public fields/properties/enums and excludes private members.
                Assert.True(SeedMarker.TryReadMetadata(enabledDll, seed, out SeededAssemblyMetadata meta));
                Assert.DoesNotContain(meta.RenamedMembers, e => e.OriginalName == "_privateSecretField");
                Assert.DoesNotContain(meta.RenamedMembers, e => e.OriginalName == "PrivateSecretProp");
                Assert.Contains(meta.RenamedMembers, e => e.OriginalName == "PublicField");
                Assert.Contains(meta.RenamedMembers, e => e.OriginalName == "Approved");

                var nestedEntry = Assert.Single(meta.RenamedMembers, e => e.OriginalName == "CorrelationId");
                Assert.Contains("+", nestedEntry.RenamedTypeName);
                Assert.DoesNotContain("/", nestedEntry.RenamedTypeName);

                var genericEntry = Assert.Single(meta.RenamedMembers, e => e.OriginalName == "Data");

                // Verify runtime CLR Type.FullName matches for both nested and generic types.
                var alc = new CollectibleLoadContext(outEnabled);
                try
                {
                    Assembly loaded = alc.LoadFileIntoMemory(enabledDll);
                    Type outerType = loaded.GetExportedTypes().Single(t => t.GetNestedTypes().Length == 1);
                    Type nestedType = outerType.GetNestedTypes().Single();
                    Type genericDef = loaded.GetExportedTypes().Single(t => t.IsGenericTypeDefinition);
                    Type closedGeneric = genericDef.MakeGenericType(nestedType);

                    Assert.Equal(nestedEntry.RenamedTypeName, nestedType.FullName);
                    Assert.NotNull(nestedType.GetProperty(nestedEntry.RenamedMemberName));

                    string normalizedGenericName = (closedGeneric.IsGenericType ? closedGeneric.GetGenericTypeDefinition() : closedGeneric).FullName;
                    Assert.Equal(genericEntry.RenamedTypeName, normalizedGenericName);
                    Assert.NotNull(closedGeneric.GetProperty(genericEntry.RenamedMemberName));
                }
                finally
                {
                    alc.Unload();
                }
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        private static readonly HashSet<string> Reserved = new HashSet<string>(StringComparer.Ordinal)
        {
            "ToString", "Equals", "GetHashCode", "Finalize", "GetType", "MemberwiseClone", "Dispose", "Close",
            "abstract", "as", "base", "bool", "break", "byte", "case", "catch", "char", "checked", "class", "const",
            "continue", "decimal", "default", "delegate", "do", "double", "else", "enum", "event", "explicit",
            "extern", "false", "finally", "fixed", "float", "for", "foreach", "goto", "if", "implicit", "in", "int",
            "interface", "internal", "is", "lock", "long", "namespace", "new", "null", "object", "operator", "out",
            "override", "params", "private", "protected", "public", "readonly", "ref", "return", "sbyte", "sealed",
            "short", "sizeof", "stackalloc", "static", "string", "struct", "switch", "this", "throw", "true", "try",
            "typeof", "uint", "ulong", "unchecked", "unsafe", "ushort", "using", "virtual", "void", "volatile", "while",
        };

        [Fact]
        public void R8_PseudowordNames_AreWordLike_Deterministic_AndNeverReserved()
        {
            string root = CreateTempDir("r8-words");
            try
            {
                string source = @"
namespace Acme.Payments.Core
{
    public class LedgerService<TAccount>
    {
        public int TransactionCount;
        public string LedgerName { get; set; } = ""default"";
        public event System.EventHandler? Settled;

        public TAccount ProcessOrder<TItem>(TAccount account, TItem item, int retryLimit)
        {
            Settled?.Invoke(this, System.EventArgs.Empty);
            TransactionCount += retryLimit;
            return account;
        }

        public class EntryRecord
        {
            public string Memo = ""memo"";
        }
    }
}";
                string inPath = Path.Combine(root, "in");
                Directory.CreateDirectory(inPath);
                CompileCSharp(inPath, "SampleR8", source);

                string MakeXml(string outPath, string seed) => $@"<?xml version='1.0'?>
<Obfuscator>
  <Var name='InPath' value='{inPath}' />
  <Var name='OutPath' value='{outPath}' />
  <Var name='Seed' value='{seed}' />
  <Var name='NameStyle' value='pseudowords' />
  <Module file='$(InPath)\SampleR8.dll' />
</Obfuscator>";

                string outA = Path.Combine(root, "out-a");
                string outA2 = Path.Combine(root, "out-a2");
                string outB = Path.Combine(root, "out-b");
                RunObfuscar(MakeXml(outA, "build-seed-001"));
                RunObfuscar(MakeXml(outA2, "build-seed-001"));
                RunObfuscar(MakeXml(outB, "build-seed-002"));

                List<string> ReadNames(string path)
                {
                    using var asm = AssemblyDefinition.ReadAssembly(Path.Combine(path, "SampleR8.dll"));
                    return asm.MainModule.GetTypes().Where(t => t.Name != "<Module>")
                        .SelectMany(t => new[] { t.Namespace ?? "", t.Name.Split('`')[0] }
                            .Concat(t.GenericParameters.Select(g => g.Name))
                            .Concat(t.Fields.Select(f => f.Name))
                            .Concat(t.Properties.Select(p => p.Name))
                            .Concat(t.Events.Select(e => e.Name))
                            .Concat(t.Methods.SelectMany(m => m.Parameters.Select(p => p.Name ?? ""))))
                        .ToList();
                }

                List<string> names = ReadNames(outA);
                Assert.True(names.Count >= 10);
                Assert.Equal(names, ReadNames(outA2));
                Assert.NotEqual(names, ReadNames(outB));

                // Word-like: only letters, lower-case after the first character, and never a reserved name.
                foreach (string name in names.Distinct().Where(n => n.Length > 0))
                {
                    Assert.Matches(@"^[A-Za-z][a-z]+$", name);
                    Assert.False(Reserved.Contains(name), $"renamed symbol landed on reserved name '{name}'");
                    Assert.False(Reserved.Contains(char.ToUpperInvariant(name[0]) + name.Substring(1)), $"name '{name}'");
                }

                // The casing ordinary C# uses: types, namespaces and methods upper-case, the rest lower-case.
                using (var asm = AssemblyDefinition.ReadAssembly(Path.Combine(outA, "SampleR8.dll")))
                {
                    var ledger = asm.MainModule.Types.Single(t => t.IsPublic && t.GenericParameters.Count == 1);
                    var method = ledger.Methods.Single(m => m.GenericParameters.Count == 1);
                    Assert.Matches(@"^[A-Z][a-z]+(`\d+)?$", ledger.Name);
                    Assert.Matches(@"^[A-Z][a-z]+$", ledger.Namespace);
                    Assert.Matches(@"^[a-z][a-z]+$", ledger.Fields.First(f => f.FieldType.FullName == "System.Int32").Name);
                    Assert.Matches(@"^[a-z][a-z]+$", ledger.Properties.Single().Name);
                    Assert.Matches(@"^[a-z][a-z]+$", method.Parameters[0].Name);
                    Assert.Matches(@"^[A-Z][a-z]+$", method.Name);
                }

                // Output still loads.
                var alc = new AssemblyLoadContext("r8");
                alc.LoadFromAssemblyPath(Path.Combine(outA, "SampleR8.dll")).GetTypes();

                // Unknown styles are rejected instead of silently falling back.
                Directory.CreateDirectory(Path.Combine(root, "out-bad"));
                var ex = Assert.Throws<ObfuscarException>(() => RunObfuscar(MakeXml(Path.Combine(root, "out-bad"), "build-seed-001").Replace("pseudowords", "nonsense")));
                Assert.Contains("NameStyle", ex.Message);
            }
            finally
            {
                TryDeleteDir(root);
            }
        }
    }
}
