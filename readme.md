Obfuscar
========

[![NuGet Version](https://img.shields.io/nuget/v/Obfuscar.svg?style=flat-square)](https://www.nuget.org/packages/Obfuscar/)
[![Build status](https://img.shields.io/github/actions/workflow/status/obfuscar/obfuscar/windows.yml?style=flat-square)](https://github.com/obfuscar/obfuscar/actions/workflows/windows.yml)

The project logo cames from [Legendora Icon](http://raindropmemory.deviantart.com/art/Legendora-Icon-Set-118999011) by 
[Teekatas Suwannakrua](http://raindropmemory.deviantart.com/).

Maintained and supported by [LeXtudio](https://lextudio.com/).

# Project Description
Obfuscar is an open source .NET obfuscator released under MIT license. It provides basic obfuscation features that help secure secrets in a .NET assembly.

[![Obfuscar](obfuscar.png)](https://www.obfuscar.com/)

# Get Started
[Documentation section](http://docs.obfuscar.com/) contains most information you need, and also a detailed history of this project all through the years.

This tool has been heavily in Lex Li's personal project ([#SNMP Pro](https://www.sharpsnmp.com/)). 

# Seeded Deterministic Obfuscation (Fork Extensions)

This fork (based on Obfuscar `2.2.40`) adds optional seed-driven, reproducible obfuscation designed for multi-assembly and `.NET 10` builds. When `Seed` is omitted or empty, behavior and output remain identical to upstream `2.2.40`.

## Configuration Variables

Configure seeded obfuscation via standard `<Var name="..." value="..." />` entries in the project XML:

| Variable | Default (no `Seed`) | Default (with `Seed`) | Description |
| --- | --- | --- | --- |
| `Seed` | `""` (disabled) | *(required to enable)* | Secret seed (e.g., build identifier). Drives HMAC-SHA256 keyed naming for namespaces, types, fields, properties, events, methods, parameters, generic parameters, string helper types/keys, PE timestamps, and the seed marker. |
| `KeepPublicApi` | `true` | `false` | When `Seed` is set, public API, interfaces, and cross-assembly contracts are renamed by default. Set explicitly to `true` to keep public API unrenamed. Existing skip rules (`<SkipType>`, `[Obfuscation(Exclude = true)]`, P/Invoke entry points, runtime-required names) continue to work. |
| `HideAttributeStrings` | `false` | Matches `HideStrings` (`true`) | Encodes string (`string`, `string[]`, `object`, `object[]`) arguments on caller-defined custom attributes in `#Blob` and injects a deterministic runtime decoder into attribute constructors and property setters. |
| `StripAssemblyMetadata` | `false` | `true` | Strips build/diagnostic metadata attributes (`AssemblyTitle`, `AssemblyProduct`, `AssemblyCompany`, `AssemblyConfiguration`, `AssemblyDescription`, `AssemblyCopyright`, `AssemblyTrademark`, `AssemblyInformationalVersion`, `AssemblyFileVersion`, `AssemblyMetadata`, `AssemblyCulture`, `DebuggerDisplay`, `DebuggerTypeProxy`, `GeneratedCode`, `Obsolete`) and removes the PE Win32 version resource (`VS_VERSION_INFO`). Original identity and version strings are preserved in encrypted form inside the seed marker resource. Set to `false` if an executable must retain Win32 icons/manifests. |
| `RenameAssemblies` | `false` | `true` | Renames `AssemblyDef.Name`, `ModuleDef.Name`, seeded `AssemblyRef.Name`s, cross-assembly `typeof(...)` scopes, and seeded `[InternalsVisibleTo]` targets to deterministic seeded hashes while keeping the original filename on disk. Reflective loaders resolve renamed dependencies via `AssemblyLoadContext` (`AssemblyName.GetAssemblyName`) and can recover the original assembly name/version string via `SeedMarker.TryReadMetadata(...)`. |
| `EmbedMemberNames` | `false` | `true` | Includes an encrypted reverse table of renamed **public**, non-compiler-generated fields (including enum members) and properties in the `SeedMarker` envelope (`SeededAssemblyMetadata.RenamedMembers`) so runtime consumers such as reflection-based JSON resolvers can restore original member names. Private/internal fields and compiler-generated members are never included. Set to `false` to emit metadata-only v1 envelopes with no member map. |
| `SkipAssemblies` | `""` | `""` | Semicolon- or comma-separated assembly name patterns (wildcards or `^regex`) that must **not** be treated as seeded external dependencies during separate-run obfuscation (e.g., third-party NuGet libraries on `AssemblySearchPath`). |
| `SeededAssemblies` | `""` | `""` | Optional allowlist of external assembly name patterns to treat as seeded dependencies. When empty, all non-framework assemblies resolved from search paths (excluding `SkipAssemblies` and `Exclude="true"` modules) are treated as seeded dependencies. |
| `NameStyle` | `"hash"` | `"hash"` | Look of seeded names. `hash` (default): high-entropy letters. `pseudowords`: pronounceable, word-like identifiers such as `Rinlucktus` or `kaldithre`, built from the same keyed hash, so names stay deterministic and identical across separate runs. Types, namespaces and methods are PascalCase; fields, properties, events and parameters are camelCase. Reserved words (`return`, `ToString`, keywords) are never produced. |

### Example Configuration

```xml
<?xml version="1.0"?>
<Obfuscator>
  <Var name="InPath" value=".\bin\Release\net10.0" />
  <Var name="OutPath" value=".\bin\Release\net10.0\obfuscated" />
  <Var name="Seed" value="my-secret-build-seed" />
  <AssemblySearchPath path=".\bin\Release\net10.0" />
  <Module file="$(InPath)\MyPlugin.dll" />
</Obfuscator>
```

## Cross-Assembly Consistency

- Symbols receive the exact same name whether assemblies are obfuscated together in a single multi-module run or in separate runs with unobfuscated dependencies available on `<AssemblySearchPath>`.
- Virtual overrides inherit the root base declaration's seeded name; interface methods always derive their name from the interface declaration alone so adding or removing implementers never shifts interface names.
- Diamond multi-interface implementations and inherited base methods satisfying newly added interfaces are reconciled with explicit `MethodImpl` overrides / private forwarding stubs so runtime dispatch remains intact.

## String & Metadata Coverage and Known Limitations

With `Seed` set (and default `HideStrings=true`, `HideAttributeStrings=true`, `StripAssemblyMetadata=true`, `RenameAssemblies=true`):
- Covered: `ldstr` literals (including AQN strings and protocol names), `const string` fields (lowered to `static readonly` initialized in `.cctor` and hidden), optional `string` parameter default values (cleared from metadata), caller-defined custom attribute `string`/`string[]`/`object` constructor and property arguments, all renamed namespaces/types/members/parameters/generic parameters/compiler-generated backing fields and state machines, caller `AssemblyDef.Name` / `ModuleDef.Name` / `AssemblyRef.Name` / cross-assembly `typeof(...)` assembly names / `[InternalsVisibleTo]` targets, generated assembly metadata attributes (reversibly encrypted in the seed marker resource), Win32 `VS_VERSION_INFO` resources, and PE debug PDB paths.
- Cannot be hidden without breaking the runtime (reported explicitly):
  - **External/framework custom attribute string arguments** required at runtime (e.g. `[JsonPropertyName("...")]`, `[DataMember(Name = "...")]`, `[DllImport("...")]`, `[UnmanagedCallersOnly(EntryPoint = "...")]`) because their attribute types live in unmodified external assemblies.
  - **Public string fields** used as named arguments on custom attributes (`[MyAttr(Field = "...")]`) because the CLR writes fields directly during attribute instantiation without invoking an IL setter.
  - **Cross-assembly `typeof(...)` custom attribute format suffix** (`, Version=..., Culture=neutral, PublicKeyToken=null` appended by ECMA-335 after the obfuscated type and obfuscated assembly hash) and **`[InternalsVisibleTo]`** entries targeting non-seeded/external assemblies.
  - **C# `u8` UTF-8 string literals** (`"..."u8`, compiled as raw RVA `ReadOnlySpan<byte>` blobs) and raw `.resx`/`.resources` payload values.
  - **P/Invoke native DLL names and entry points** in the `ImplMap` table (required verbatim by the OS loader).
  - **Framework references** (`System.*`, `Microsoft.*`, `mscorlib`, `netstandard`), which are out of scope.

## Reflective Loading & Seed Marker Verification

Consumers that discover types structurally (interface assignability, constructor shape, custom attribute presence) work identically against unobfuscated and seeded obfuscated builds. See [`Samples/ReflectiveLoading`](Samples/ReflectiveLoading/) for a runnable `.NET 10` example (`Samples\ReflectiveLoading\run-sample.ps1`).

### Structural Discovery Caveats

- Properties and events are **renamed** (not dropped) in seeded mode so `GetProperties()`, `GetEvents()`, and attributes on properties/events keep working.
- Injected string/attribute helper classes are `NotPublic | Abstract | Sealed` (`internal static class`) so they are excluded from `GetExportedTypes()` and never match interface/constructor/attribute checks.
- **Potential breaks to be aware of**:
  - `const string` fields are lowered to `static readonly` (`FieldInfo.IsLiteral` becomes `false`, `IsInitOnly` becomes `true`; `GetValue(null)` still returns the string).
  - Optional `string` parameter defaults are stripped (`ParameterInfo.HasDefaultValue` becomes `false` for `string` parameters; compile-time call sites remain unaffected).
  - Stripped build/diagnostic attributes (`AssemblyMetadataAttribute`, `ObsoleteAttribute`, `DebuggerDisplayAttribute`, etc.) will not be present unless `StripAssemblyMetadata=false`.
  - `NullabilityInfoContext` looks up internal `NullableAttribute` by name and will not report nullability metadata if that compiler-generated type is renamed.
  - Enum member names are renamed (affecting `Enum.Parse`/`ToString`); use `<SkipEnums value="true" />` or `[Obfuscation(Exclude = true)]` when enum names must be preserved.

### Verifying the Seed Marker & Reversing Assembly Identity / Member Names

Each seeded assembly embeds an opaque manifest resource derived via `HMAC-SHA256` from `Seed` containing an Encrypt-then-MAC (`AES-256-CBC` + `HMAC-SHA256`, deterministic SIV-style IV) envelope with the original `AssemblyName`, `AssemblyFullName`, `AssemblyVersion`, `FileVersion`, `InformationalVersion`, `Title`, `Product`, `Configuration`, and (when `EmbedMemberNames=true`, format v2) `RenamedMembers` for public fields/properties — without revealing the seed or any plain text.

- `RenamedTypeName` uses CLR Reflection syntax (`+` for nested types, open generic definition for generic types). When looking up a closed generic DTO at runtime (e.g. `Response<Order>`), normalize via `(type.IsGenericType ? type.GetGenericTypeDefinition() : type).FullName`.
- Note for `System.Text.Json`: `RenamedMembers` covers public fields, properties, and enum members; parameterized constructors / C# `record` positional parameters still bind by parameter name unless skipped or handled separately.

Verify and reverse it via `Obfuscar.SeedMarker.Verify(...)` / `Obfuscar.SeedMarker.TryReadMetadata(...)` (accepting either a loaded `Assembly` or a file path), or without referencing `Obfuscar.dll` at runtime (see [`Samples/ReflectiveLoading/Host/Program.cs`](Samples/ReflectiveLoading/Host/Program.cs)):

```csharp
static bool TryReadSeededMetadata(
    Assembly assembly,
    string seed,
    out (string Name, string FullName, string Version, string FileVersion, string InfoVersion, List<(string Type, string Member, string Original)> Members) meta)
{
    meta = default;
    byte[] key = Encoding.UTF8.GetBytes(seed);
    byte[] nameHash = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:name"));
    string resourceName = Convert.ToHexString(nameHash, 0, 12).ToLowerInvariant();
    byte[] expectedToken = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:token"));

    using Stream? stream = assembly.GetManifestResourceStream(resourceName);
    if (stream == null) return false;
    using var ms = new MemoryStream();
    stream.CopyTo(ms);
    byte[] env = ms.ToArray();
    if (env.Length < 96) return false;
    if (!CryptographicOperations.FixedTimeEquals(env.AsSpan(0, 32), expectedToken)) return false;

    int macOffset = env.Length - 32;
    byte[] macKey = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:mac-key"));
    byte[] expectedMac = HMACSHA256.HashData(macKey, env.AsSpan(0, macOffset));
    if (!CryptographicOperations.FixedTimeEquals(env.AsSpan(macOffset, 32), expectedMac)) return false;

    byte[] encKey = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("obfuscar:seed-marker:enc-key"));
    using var aes = Aes.Create();
    aes.Key = encKey;
    byte[] plain = aes.DecryptCbc(env.AsSpan(48, macOffset - 48), env.AsSpan(32, 16), PaddingMode.PKCS7);

    using var pms = new MemoryStream(plain);
    using var br = new BinaryReader(pms, Encoding.UTF8);
    byte version = br.ReadByte();
    if (version != 1 && version != 2) return false;

    string name = br.ReadString(), fullName = br.ReadString(), ver = br.ReadString();
    string fileVer = br.ReadString(), infoVer = br.ReadString();
    _ = br.ReadString(); _ = br.ReadString(); _ = br.ReadString(); // title, product, config

    var members = new List<(string, string, string)>();
    if (version >= 2)
    {
        int count = br.ReadInt32();
        if (count < 0) return false;
        for (int i = 0; i < count; i++)
            members.Add((br.ReadString(), br.ReadString(), br.ReadString()));
    }
    if (pms.Position != plain.Length) return false;

    meta = (name, fullName, ver, fileVer, infoVer, members);
    return true;
}
```

# Issues
If you have a patch to contribute, a feature to request, or a bug to report, please post to the [Issue Tracker](https://github.com/obfuscar/obfuscar/issues).

# Support Services
Please contact [LeXtudio](http://lextudio.com/Home/Send) for support services.

# Contribution
Pull requests are welcome, but make sure you sign the Contributor License Agreement.

# Donation
If you want to donate to my efforts on this project, please use the following link,

[![Donate via Paypal](https://www.paypal.com/en_US/i/btn/btn_donateCC_LG.gif)](https://www.paypal.com/cgi-bin/webscr?cmd=_s-xclick&hosted_button_id=TZATDDPGZUSPL)
