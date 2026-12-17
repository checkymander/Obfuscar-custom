#region Copyright (c) 2007 Ryan Williams <drcforbin@gmail.com>

/// <copyright>
/// Copyright (c) 2007 Ryan Williams <drcforbin@gmail.com>
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in
/// all copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
/// THE SOFTWARE.
/// </copyright>

#endregion

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Mono.Cecil.Rocks;
using Obfuscar.Helpers;

namespace Obfuscar
{
    /// <summary>
    /// Coordinates seeded, deterministic obfuscation across single-module, multi-module,
    /// and separate-run cross-assembly builds while leaving unseeded upstream behavior untouched.
    /// </summary>
    internal sealed class SeededObfuscator
    {
        private static readonly HashSet<string> FrameworkPublicKeyTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "b77a5c561934e089", // ECMA (mscorlib, System, System.Core)
            "b03f5f7f11d50a3a", // Microsoft BCL (System.Runtime, netstandard)
            "7cec85d7bea7798e", // CoreLib (System.Private.CoreLib)
            "cc7b13ffcd2ddd51", // .NET runtime/System.* packages
            "31bf3856ad364e35", // Microsoft Framework / WPF
            "adb9793829ddae60"  // Microsoft.Extensions.* / AspNetCore
        };

        private static readonly string[] FrameworkAssemblyPrefixes =
        {
            "mscorlib",
            "netstandard",
            "System",
            "Microsoft.CSharp",
            "Microsoft.VisualBasic",
            "Microsoft.Win32.",
            "WindowsBase",
            "PresentationCore",
            "PresentationFramework",
            "UIAutomation",
            "ReachFramework",
            "Accessibility",
            "Windows"
        };

        private static readonly HashSet<string> StrippedMetadataAttributes = new HashSet<string>(StringComparer.Ordinal)
        {
            "System.Reflection.AssemblyTitleAttribute",
            "System.Reflection.AssemblyDescriptionAttribute",
            "System.Reflection.AssemblyConfigurationAttribute",
            "System.Reflection.AssemblyCompanyAttribute",
            "System.Reflection.AssemblyProductAttribute",
            "System.Reflection.AssemblyCopyrightAttribute",
            "System.Reflection.AssemblyTrademarkAttribute",
            "System.Reflection.AssemblyInformationalVersionAttribute",
            "System.Reflection.AssemblyFileVersionAttribute",
            "System.Reflection.AssemblyMetadataAttribute",
            "System.Reflection.AssemblyCultureAttribute",
            "System.Diagnostics.DebuggerDisplayAttribute",
            "System.Diagnostics.DebuggerTypeProxyAttribute",
            "System.CodeDom.Compiler.GeneratedCodeAttribute",
            "System.ObsoleteAttribute"
        };

        private sealed class RefEqualityComparer<T> : IEqualityComparer<T> where T : class
        {
            public static readonly RefEqualityComparer<T> Instance = new RefEqualityComparer<T>();
            public bool Equals(T x, T y) => ReferenceEquals(x, y);
            public int GetHashCode(T obj) => System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(obj);
        }

        private sealed class OriginalTypeSnapshot
        {
            public string Namespace;
            public string Name;
            public string FullName;
        }

        private sealed class PlannedRename
        {
            public bool Skipped;
            public string SkipReason;
            public string NewNamespace;
            public string NewName;
        }

        private sealed class InterfaceImplMatch
        {
            public TypeReference InterfaceTypeRef;
            public MethodDefinition InterfaceMethodDef;
        }

        private readonly Project _project;
        private readonly ObfuscationMap _mapping;
        private readonly SeededNamer _namer;
        private readonly Dictionary<string, AssemblyInfo> _projectAssemblies = new Dictionary<string, AssemblyInfo>(StringComparer.Ordinal);
        private readonly HashSet<string> _copyAssemblyNames = new HashSet<string>(StringComparer.Ordinal);
        private readonly string[] _skipAssemblyPatterns;
        private readonly string[] _seededAssemblyPatterns;
        private readonly Dictionary<string, bool> _seededAssemblyCache = new Dictionary<string, bool>(StringComparer.Ordinal);

        // Snapshots captured before any metadata mutation.
        private readonly Dictionary<TypeDefinition, OriginalTypeSnapshot> _origTypes =
            new Dictionary<TypeDefinition, OriginalTypeSnapshot>(RefEqualityComparer<TypeDefinition>.Instance);
        private readonly Dictionary<TypeDefinition, TypeKey> _origTypeKeys =
            new Dictionary<TypeDefinition, TypeKey>(RefEqualityComparer<TypeDefinition>.Instance);
        private readonly Dictionary<MethodDefinition, MethodKey> _origMethodKeys =
            new Dictionary<MethodDefinition, MethodKey>(RefEqualityComparer<MethodDefinition>.Instance);
        private readonly Dictionary<TypeReference, OriginalTypeSnapshot> _origTypeRefs =
            new Dictionary<TypeReference, OriginalTypeSnapshot>(RefEqualityComparer<TypeReference>.Instance);
        private readonly Dictionary<MethodDefinition, string> _origMethodNames =
            new Dictionary<MethodDefinition, string>(RefEqualityComparer<MethodDefinition>.Instance);
        private readonly Dictionary<MethodDefinition, string> _origCanonicalMethods =
            new Dictionary<MethodDefinition, string>(RefEqualityComparer<MethodDefinition>.Instance);
        private readonly Dictionary<FieldDefinition, (string Name, string CanonicalType)> _origFields =
            new Dictionary<FieldDefinition, (string, string)>(RefEqualityComparer<FieldDefinition>.Instance);
        private readonly Dictionary<PropertyDefinition, (string Name, string CanonicalSig)> _origProps =
            new Dictionary<PropertyDefinition, (string, string)>(RefEqualityComparer<PropertyDefinition>.Instance);
        private readonly Dictionary<EventDefinition, (string Name, string CanonicalType)> _origEvents =
            new Dictionary<EventDefinition, (string, string)>(RefEqualityComparer<EventDefinition>.Instance);

        // Renamed fields/properties kept with their original names so consumers can restore name-based binding at runtime.
        private readonly List<(TypeDefinition Type, string NewName, string OriginalName)> _renamedMembers =
            new List<(TypeDefinition, string, string)>();

        // Planned renames computed from pristine metadata.
        private readonly Dictionary<TypeDefinition, PlannedRename> _typePlans =
            new Dictionary<TypeDefinition, PlannedRename>(RefEqualityComparer<TypeDefinition>.Instance);
        private readonly Dictionary<FieldDefinition, PlannedRename> _fieldPlans =
            new Dictionary<FieldDefinition, PlannedRename>(RefEqualityComparer<FieldDefinition>.Instance);
        private readonly Dictionary<PropertyDefinition, PlannedRename> _propPlans =
            new Dictionary<PropertyDefinition, PlannedRename>(RefEqualityComparer<PropertyDefinition>.Instance);
        private readonly Dictionary<EventDefinition, PlannedRename> _eventPlans =
            new Dictionary<EventDefinition, PlannedRename>(RefEqualityComparer<EventDefinition>.Instance);
        private readonly Dictionary<MethodDefinition, PlannedRename> _methodPlans =
            new Dictionary<MethodDefinition, PlannedRename>(RefEqualityComparer<MethodDefinition>.Instance);
        private readonly HashSet<MethodDefinition> _methodPlanInProgress =
            new HashSet<MethodDefinition>(RefEqualityComparer<MethodDefinition>.Instance);

        // Planned reference rewrites keyed by exact Cecil AST node instance.
        private readonly Dictionary<TypeReference, (string NewNs, string NewName)> _typeRefRenames =
            new Dictionary<TypeReference, (string, string)>(RefEqualityComparer<TypeReference>.Instance);
        private readonly Dictionary<MethodReference, string> _methodRefRenames =
            new Dictionary<MethodReference, string>(RefEqualityComparer<MethodReference>.Instance);
        private readonly Dictionary<FieldReference, string> _fieldRefRenames =
            new Dictionary<FieldReference, string>(RefEqualityComparer<FieldReference>.Instance);
        private readonly Dictionary<PropertyReference, string> _propRefRenames =
            new Dictionary<PropertyReference, string>(RefEqualityComparer<PropertyReference>.Instance);
        private readonly List<(CustomAttribute Attr, TypeDefinition AttrTypeDef)> _customAttributesToRewrite =
            new List<(CustomAttribute, TypeDefinition)>();

        private readonly HashSet<TypeDefinition> _injectedTypes =
            new HashSet<TypeDefinition>(RefEqualityComparer<TypeDefinition>.Instance);
        private readonly Dictionary<AssemblyInfo, SeededAssemblyMetadata> _origAssemblyMetadata =
            new Dictionary<AssemblyInfo, SeededAssemblyMetadata>(RefEqualityComparer<AssemblyInfo>.Instance);
        private readonly Dictionary<AssemblyNameReference, string> _origAssemblyRefNames =
            new Dictionary<AssemblyNameReference, string>(RefEqualityComparer<AssemblyNameReference>.Instance);

        private bool _prepared;
        private bool _constStringsLowered;
        private bool _attributeDecodersInjected;
        private bool _referencesPlanned;

        public SeededObfuscator(Project project, ObfuscationMap mapping)
        {
            _project = project;
            _mapping = mapping;
            _namer = new SeededNamer(project.Settings);

            foreach (AssemblyInfo info in project.AssemblyList)
                _projectAssemblies[info.Name] = info;

            foreach (AssemblyInfo copy in project.CopyAssemblyList)
                _copyAssemblyNames.Add(copy.Name);

            _skipAssemblyPatterns = SplitPatterns(project.Settings.SkipAssemblies);
            _seededAssemblyPatterns = SplitPatterns(project.Settings.SeededAssemblies);
        }

        public uint GetDeterministicTimestamp(AssemblyInfo info)
        {
            return _namer.GetDeterministicTimestamp(info.Name);
        }

        /// <summary>
        /// Snapshots pristine metadata and computes all deterministic rename plans before any mutation occurs.
        /// </summary>
        public void EnsurePrepared()
        {
            if (_prepared)
                return;

            _prepared = true;

            // Snapshot all in-project assemblies first.
            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                _origAssemblyMetadata[info] = CaptureAssemblyMetadata(info.Definition);
                foreach (AssemblyNameReference asmRef in info.Definition.MainModule.AssemblyReferences)
                    RecordAssemblyReferenceIfSeeded(asmRef);

                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                    SnapshotType(type);
            }

            // Precompute plans for every in-project definition while metadata is still unrenamed.
            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type))
                        continue;

                    GetOrPlanType(type);
                    foreach (FieldDefinition field in type.Fields)
                        GetOrPlanField(field);
                    foreach (PropertyDefinition prop in type.Properties)
                        GetOrPlanProperty(prop);
                    foreach (EventDefinition evt in type.Events)
                        GetOrPlanEvent(evt);
                    foreach (MethodDefinition method in type.Methods)
                        GetOrPlanMethod(method);
                }
            }

            // Reconcile diamond interface implementations and inherited-method interface satisfaction.
            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                foreach (TypeDefinition type in info.GetAllTypeDefinitions().ToList())
                {
                    if (IsSpecialCompilerRootType(type) || type.IsInterface)
                        continue;

                    ReconcileInterfaceOverrides(info, type);
                }
            }
        }

        private void EnsureReferencesPlanned()
        {
            EnsurePrepared();
            if (_project.Settings.HideAttributeStrings)
                InjectAttributeDecoders();

            if (_referencesPlanned)
                return;

            _referencesPlanned = true;

            foreach (AssemblyInfo info in _project.AssemblyList)
                PlanReferencesInAssembly(info);
        }

        /// <summary>
        /// Lowers non-skipped const string fields to static readonly fields initialized in .cctor so HideStrings encrypts them.
        /// </summary>
        private void LowerConstStrings()
        {
            EnsurePrepared();
            if (_constStringsLowered || !_project.Settings.HideStrings)
                return;

            _constStringsLowered = true;

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                var module = info.Definition.MainModule;
                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type) || type.IsEnum)
                        continue;

                    var stringConsts = new List<(FieldDefinition Field, string Value)>();
                    foreach (FieldDefinition field in type.Fields)
                    {
                        if (!field.IsLiteral || !field.HasConstant || !(field.Constant is string strVal))
                            continue;

                        var plan = GetOrPlanField(field);
                        if (plan.Skipped)
                            continue;

                        stringConsts.Add((field, strVal));
                    }

                    if (stringConsts.Count == 0)
                        continue;

                    MethodDefinition cctor = GetOrCreateStaticConstructor(type, module);
                    cctor.Body.SimplifyMacros();
                    ILProcessor il = cctor.Body.GetILProcessor();
                    Instruction insertBefore = cctor.Body.Instructions[0];

                    foreach (var (field, value) in stringConsts)
                    {
                        field.Attributes = (field.Attributes & ~(FieldAttributes.Literal | FieldAttributes.HasDefault)) |
                                           FieldAttributes.InitOnly;
                        field.HasConstant = false;
                        field.Constant = null;

                        FieldReference targetField = MakeSelfFieldReference(type, field);
                        il.InsertBefore(insertBefore, il.Create(OpCodes.Ldstr, value));
                        il.InsertBefore(insertBefore, il.Create(OpCodes.Stsfld, targetField));
                    }

                    if (_project.Settings.Optimize)
                        cctor.Body.Optimize();
                }
            }
        }

        public void HideStrings()
        {
            EnsurePrepared();
            LowerConstStrings();

            // Inject custom-attribute string decoders into assemblies that define caller attributes.
            if (_project.Settings.HideAttributeStrings)
                InjectAttributeDecoders();

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                var squeeze = new SeededStringSqueeze(info.Definition, _namer);

                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (_injectedTypes.Contains(type))
                        continue;

                    foreach (MethodDefinition method in type.Methods)
                        squeeze.ProcessStrings(method, info, _project);
                }

                squeeze.Squeeze();
                foreach (TypeDefinition injected in squeeze.InjectedTypes)
                    _injectedTypes.Add(injected);
            }

            // Plan all references now that lowered const strings and decoder hooks are in place, before any renaming mutates names.
            EnsureReferencesPlanned();
        }

        private void InjectAttributeDecoders()
        {
            if (_attributeDecodersInjected)
                return;

            _attributeDecodersInjected = true;

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                var methodsToHook = new List<MethodDefinition>();
                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type) || _injectedTypes.Contains(type))
                        continue;

                    if (!InheritsFromAttribute(type))
                        continue;

                    var typePlan = GetOrPlanType(type);
                    if (typePlan.Skipped)
                        continue;

                    foreach (MethodDefinition method in type.Methods)
                    {
                        if (!method.HasBody)
                            continue;

                        bool isCtor = method.IsConstructor && !method.IsStatic;
                        bool isSetter = method.IsSetter && method.Parameters.Count == 1;
                        if (!isCtor && !isSetter)
                            continue;

                        if (method.Parameters.Any(p => IsDecodableAttributeParamType(p.ParameterType)))
                            methodsToHook.Add(method);
                    }
                }

                if (methodsToHook.Count == 0)
                    continue;

                var decoder = SeededStringSqueeze.EmitAttributeDecoder(info.Definition, _namer);
                _injectedTypes.Add(decoder.DecoderType);

                foreach (MethodDefinition method in methodsToHook)
                    HookAttributeMethod(method, decoder);
            }
        }

        private void HookAttributeMethod(MethodDefinition method, AttributeDecoderInfo decoder)
        {
            method.Body.SimplifyMacros();
            ILProcessor il = method.Body.GetILProcessor();
            Instruction first = method.Body.Instructions[0];

            // Prepend decoding instructions for each string/string[]/object/object[] parameter.
            for (int i = 0; i < method.Parameters.Count; i++)
            {
                ParameterDefinition param = method.Parameters[i];
                MethodDefinition decodeMethod = SelectDecoderMethod(param.ParameterType, decoder);
                if (decodeMethod == null)
                    continue;

                il.InsertBefore(first, il.Create(OpCodes.Ldarg, param));
                il.InsertBefore(first, il.Create(OpCodes.Call, decodeMethod));
                il.InsertBefore(first, il.Create(OpCodes.Starg, param));
            }

            if (_project.Settings.Optimize)
                method.Body.Optimize();
        }

        private static MethodDefinition SelectDecoderMethod(TypeReference paramType, AttributeDecoderInfo decoder)
        {
            string fullName = paramType.FullName;
            if (fullName == "System.String")
                return decoder.DecodeString;
            if (fullName == "System.String[]")
                return decoder.DecodeStringArray;
            if (fullName == "System.Object")
                return decoder.DecodeObject;
            if (fullName == "System.Object[]")
                return decoder.DecodeObjectArray;
            return null;
        }

        private static bool IsDecodableAttributeParamType(TypeReference paramType)
        {
            string fullName = paramType.FullName;
            return fullName == "System.String" ||
                   fullName == "System.String[]" ||
                   fullName == "System.Object" ||
                   fullName == "System.Object[]";
        }

        public void RenameFields()
        {
            EnsureReferencesPlanned();
            if (!_project.Settings.RenameFields)
                return;

            // Rewrite all field references (including references to seeded external assemblies).
            foreach (var kvp in _fieldRefRenames)
                kvp.Key.Name = kvp.Value;

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type) || _injectedTypes.Contains(type))
                        continue;

                    var origTypeKey = CreateOriginalTypeKey(info.Name, type);
                    foreach (FieldDefinition field in type.Fields)
                    {
                        var plan = GetOrPlanField(field);
                        var orig = _origFields[field];
                        var fieldKey = new FieldKey(origTypeKey, orig.CanonicalType, orig.Name, field);

                        if (plan.Skipped)
                        {
                            _mapping.UpdateField(fieldKey, ObfuscationStatus.Skipped, plan.SkipReason);
                            continue;
                        }

                        // Record only public, non-compiler-generated fields (e.g., DTO fields and enum members);
                        // private/internal implementation fields and compiler-generated backing/closure fields stay excluded.
                        if (_project.Settings.EmbedMemberNames &&
                            field.IsPublic &&
                            !IsCompilerGenerated(type) &&
                            !IsCompilerGenerated(field) &&
                            !orig.Name.StartsWith("<", StringComparison.Ordinal))
                        {
                            _renamedMembers.Add((type, plan.NewName, orig.Name));
                        }

                        field.Name = plan.NewName;
                        _mapping.UpdateField(fieldKey, ObfuscationStatus.Renamed, plan.NewName);
                    }
                }
            }
        }

        public void RenameParams()
        {
            EnsureReferencesPlanned();

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type) || _injectedTypes.Contains(type))
                        continue;

                    string origTypeFullName = GetOriginalTypeSnapshot(type).FullName;

                    foreach (MethodDefinition method in type.Methods)
                    {
                        MethodKey methodKey = CreateOriginalMethodKey(info.Name, type, method);
                        if (info.ShouldSkipParams(methodKey, _project.InheritMap, _project.Settings.KeepPublicApi,
                            _project.Settings.HidePrivateApi, _project.Settings.MarkedOnly, out _))
                            continue;

                        string canonicalMethod = GetOriginalCanonicalMethod(method);
                        foreach (ParameterDefinition param in method.Parameters)
                        {
                            // Strip plain-text string default values stored in the metadata Constant table.
                            if (_project.Settings.HideStrings && param.HasConstant && param.Constant is string)
                            {
                                param.Constant = null;
                                param.HasDefault = false;
                                param.IsOptional = false;
                            }

                            if (!string.IsNullOrEmpty(param.Name))
                            {
                                param.Name = _namer.HashParameterName(canonicalMethod, param.Index, param.Name);
                            }
                        }

                        foreach (GenericParameter gp in method.GenericParameters)
                        {
                            gp.Name = _namer.HashMethodGenericParamName(canonicalMethod, gp.Position, gp.Name);
                        }
                    }

                    var typePlan = GetOrPlanType(type);
                    if (typePlan.Skipped)
                        continue;

                    foreach (GenericParameter gp in type.GenericParameters)
                    {
                        gp.Name = _namer.HashTypeGenericParamName(origTypeFullName, gp.Position, gp.Name);
                    }
                }
            }
        }

        public void RenameProperties()
        {
            EnsureReferencesPlanned();
            if (!_project.Settings.RenameProperties)
                return;

            foreach (var kvp in _propRefRenames)
                kvp.Key.Name = kvp.Value;

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type) || _injectedTypes.Contains(type))
                        continue;

                    var origTypeKey = CreateOriginalTypeKey(info.Name, type);
                    foreach (PropertyDefinition prop in type.Properties)
                    {
                        var plan = GetOrPlanProperty(prop);
                        var propKey = new PropertyKey(origTypeKey, prop);

                        if (plan.Skipped)
                        {
                            _mapping.UpdateProperty(propKey, ObfuscationStatus.Skipped, plan.SkipReason);
                            continue;
                        }

                        // Rename instead of dropping so structural reflection and custom attributes stay intact.
                        // Record only public, non-compiler-generated properties for opt-in runtime name binding.
                        if (_project.Settings.EmbedMemberNames &&
                            prop.IsPublic() &&
                            !IsCompilerGenerated(type) &&
                            !IsCompilerGenerated(prop))
                        {
                            _renamedMembers.Add((type, plan.NewName, _origProps[prop].Name));
                        }
                        prop.Name = plan.NewName;
                        _mapping.UpdateProperty(propKey, ObfuscationStatus.Renamed, plan.NewName);
                    }
                }
            }
        }

        public void RenameEvents()
        {
            EnsureReferencesPlanned();
            if (!_project.Settings.RenameEvents)
                return;

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type) || _injectedTypes.Contains(type))
                        continue;

                    var origTypeKey = CreateOriginalTypeKey(info.Name, type);
                    foreach (EventDefinition evt in type.Events)
                    {
                        var plan = GetOrPlanEvent(evt);
                        var evtKey = new EventKey(origTypeKey, evt);

                        if (plan.Skipped)
                        {
                            _mapping.UpdateEvent(evtKey, ObfuscationStatus.Skipped, plan.SkipReason);
                            continue;
                        }

                        // Rename instead of dropping so structural reflection and custom attributes stay intact.
                        evt.Name = plan.NewName;
                        _mapping.UpdateEvent(evtKey, ObfuscationStatus.Renamed, plan.NewName);
                    }
                }
            }
        }

        public void RenameMethods()
        {
            EnsureReferencesPlanned();

            // Rewrite all method references (including references to seeded external assemblies and MethodImpl Overrides).
            foreach (var kvp in _methodRefRenames)
                kvp.Key.Name = kvp.Value;

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type) || _injectedTypes.Contains(type))
                        continue;

                    foreach (MethodDefinition method in type.Methods)
                    {
                        var plan = GetOrPlanMethod(method);
                        var methodKey = CreateOriginalMethodKey(info.Name, type, method);

                        if (plan.Skipped)
                        {
                            _mapping.UpdateMethod(methodKey, ObfuscationStatus.Skipped, plan.SkipReason);
                            continue;
                        }

                        method.Name = plan.NewName;
                        _mapping.UpdateMethod(methodKey, ObfuscationStatus.Renamed, plan.NewName);
                    }
                }
            }
        }

        public void RenameTypes()
        {
            EnsureReferencesPlanned();

            // Rewrite custom attribute named property/field names and encode caller attribute string arguments
            // while attribute definitions are still matched by their planned names.
            RewriteCustomAttributes();

            // Rewrite all TypeReferences (in-project and seeded external, including generic arguments and typeof() in attributes).
            foreach (var kvp in _typeRefRenames)
            {
                kvp.Key.Namespace = kvp.Value.NewNs;
                kvp.Key.Name = kvp.Value.NewName;
            }

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                var library = info.Definition;
                var resources = new List<Resource>(library.MainModule.Resources);

                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (IsSpecialCompilerRootType(type) || _injectedTypes.Contains(type))
                        continue;

                    var orig = GetOriginalTypeSnapshot(type);
                    var origTypeKey = CreateOriginalTypeKey(info.Name, type);
                    var plan = GetOrPlanType(type);

                    if (plan.Skipped)
                    {
                        _mapping.UpdateType(origTypeKey, ObfuscationStatus.Skipped, plan.SkipReason);
                        RemoveSkippedResources(resources, orig.FullName, plan.SkipReason);
                        continue;
                    }

                    string newFullName = ComputePlannedFullName(type);
                    RenameMatchingResources(resources, type, orig.FullName, newFullName);

                    type.Namespace = plan.NewNamespace;
                    type.Name = plan.NewName;
                    _mapping.UpdateType(origTypeKey, ObfuscationStatus.Renamed,
                        string.Format("[{0}]{1}", info.Name, type));
                }

                // Update any ExportedTypes forwarding into seeded assemblies.
                foreach (ExportedType exported in library.MainModule.ExportedTypes)
                {
                    if (exported.Scope is AssemblyNameReference scopeRef &&
                        IsSeededAssemblyName(scopeRef.Name, scopeRef.PublicKeyToken))
                    {
                        var td = _project.Cache.GetTypeDefinition(new TypeReference(exported.Namespace, exported.Name, library.MainModule, scopeRef));
                        if (td != null)
                        {
                            var plan = GetOrPlanType(td);
                            if (!plan.Skipped)
                            {
                                exported.Namespace = plan.NewNamespace;
                                exported.Name = plan.NewName;
                            }
                        }
                    }
                }

                foreach (Resource res in resources)
                    _mapping.AddResource(res.Name, ObfuscationStatus.Skipped, "no clear new name");

                info.InvalidateCache();
            }
        }

        public void PostProcessing()
        {
            EnsurePrepared();

            foreach (AssemblyInfo info in _project.AssemblyList)
            {
                info.Definition.CleanAttributes();

                if (_project.Settings.StripAssemblyMetadata)
                    StripMetadataAttributes(info.Definition);

                foreach (TypeDefinition type in info.GetAllTypeDefinitions())
                {
                    if (type.FullName == "<Module>")
                        continue;

                    type.CleanAttributes();
                    if (_project.Settings.StripAssemblyMetadata)
                        StripMetadataAttributes(type);

                    foreach (var field in type.Fields)
                    {
                        field.CleanAttributes();
                        if (_project.Settings.StripAssemblyMetadata)
                            StripMetadataAttributes(field);
                    }

                    foreach (var property in type.Properties)
                    {
                        property.CleanAttributes();
                        if (_project.Settings.StripAssemblyMetadata)
                            StripMetadataAttributes(property);
                    }

                    foreach (var eventItem in type.Events)
                    {
                        eventItem.CleanAttributes();
                        if (_project.Settings.StripAssemblyMetadata)
                            StripMetadataAttributes(eventItem);
                    }

                    foreach (var method in type.Methods)
                    {
                        method.CleanAttributes();
                        if (_project.Settings.StripAssemblyMetadata)
                            StripMetadataAttributes(method);

                        if (method.HasBody && _project.Settings.Optimize)
                            method.Body.Optimize();
                    }
                }

                // Embed non-reversible seed verification marker + encrypted original assembly identity/version metadata (R7)
                // and (when enabled) original names of renamed public fields/properties.
                List<SeededNameEntry> renamedMembers = null;
                if (_project.Settings.EmbedMemberNames)
                {
                    ModuleDefinition ownerModule = info.Definition.MainModule;
                    renamedMembers = new List<SeededNameEntry>();
                    foreach ((TypeDefinition type, string newName, string originalName) in _renamedMembers)
                    {
                        if (type.Module != ownerModule)
                            continue;

                        // Convert Cecil's '/' nested-type separator to CLR Reflection's '+' so Type.FullName matches at runtime.
                        string clrTypeName = type.FullName.Replace('/', '+');
                        renamedMembers.Add(new SeededNameEntry(clrTypeName, newName, originalName));
                    }

                    renamedMembers.Sort((a, b) =>
                    {
                        int cmp = string.CompareOrdinal(a.RenamedTypeName, b.RenamedTypeName);
                        if (cmp != 0) return cmp;
                        cmp = string.CompareOrdinal(a.RenamedMemberName, b.RenamedMemberName);
                        if (cmp != 0) return cmp;
                        return string.CompareOrdinal(a.OriginalName, b.OriginalName);
                    });
                }

                SeedMarker.Embed(info.Definition, _project.Settings.Seed, _origAssemblyMetadata[info], renamedMembers);

                // Rename AssemblyDef/ModuleDef/AssemblyRef names so caller assembly names do not remain in #Strings or cross-assembly typeof() #Blob entries (R4).
                if (_project.Settings.RenameAssemblies)
                    RenameAssemblyIdentity(info);

                if (!_project.Settings.SuppressIldasm)
                    continue;

                var module = info.Definition.MainModule;
                var attribute = new TypeReference("System.Runtime.CompilerServices", "SuppressIldasmAttribute", module,
                    module.TypeSystem.CoreLibrary).Resolve();
                if (attribute == null || attribute.Module != module.TypeSystem.CoreLibrary)
                    continue;

                CustomAttribute found = module.CustomAttributes.FirstOrDefault(existing =>
                    existing.Constructor.DeclaringType.FullName == attribute.FullName);
                if (found != null)
                    continue;

                var ctorDef = attribute.GetConstructors().FirstOrDefault(item => !item.HasParameters);
                if (ctorDef == null)
                    continue;

                MethodReference constructor = module.ImportReference(ctorDef);
                CustomAttribute attr = new CustomAttribute(constructor);
                module.CustomAttributes.Add(attr);
                module.Assembly.CustomAttributes.Add(attr);
            }
        }

        /// <summary>
        /// Clears the PE Win32 resources directory (VS_VERSION_INFO) on Mono.Cecil's backing Image
        /// so generated version/product/company/git-hash strings do not leak into the output PE.
        /// </summary>
        public void StripWin32ResourcesIfEnabled(ModuleDefinition module)
        {
            if (!_project.Settings.StripAssemblyMetadata || module == null)
                return;

            var imageField = typeof(ModuleDefinition).GetField("Image", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
            object image = imageField?.GetValue(module);
            if (image == null)
                return;

            var win32Field = image.GetType().GetField("Win32Resources", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic);
            if (win32Field == null)
                return;

            win32Field.SetValue(image, Activator.CreateInstance(win32Field.FieldType));
        }

        // ---------------- Planning & Resolution ----------------

        private PlannedRename GetOrPlanType(TypeDefinition type)
        {
            if (_typePlans.TryGetValue(type, out PlannedRename existing))
                return existing;

            var orig = SnapshotType(type);
            var plan = new PlannedRename();
            _typePlans[type] = plan;

            if (IsSpecialCompilerRootType(type) || _injectedTypes.Contains(type))
            {
                plan.Skipped = true;
                plan.SkipReason = "compiler/injected type";
                return plan;
            }

            if (type.IsImport)
            {
                plan.Skipped = true;
                plan.SkipReason = "COM import type";
                return plan;
            }

            string asmName = type.Module.Assembly.Name.Name;
            if (_projectAssemblies.TryGetValue(asmName, out AssemblyInfo info))
            {
                var origTypeKey = CreateOriginalTypeKey(asmName, type);
                if (info.ShouldSkip(origTypeKey, _project.InheritMap, _project.Settings.KeepPublicApi,
                    _project.Settings.HidePrivateApi, _project.Settings.MarkedOnly, out string skip))
                {
                    plan.Skipped = true;
                    plan.SkipReason = skip;
                    return plan;
                }
            }
            else if (!IsSeededTypeDefinition(type) || ShouldSkipExternalType(type, out string extSkip))
            {
                plan.Skipped = true;
                plan.SkipReason = !IsSeededTypeDefinition(type) ? "external assembly" : "external skip";
                return plan;
            }

            plan.NewNamespace = type.DeclaringType != null ? string.Empty : _namer.HashNamespace(orig.Namespace);
            plan.NewName = _namer.HashTypeName(orig.FullName, orig.Name);
            return plan;
        }

        private PlannedRename GetOrPlanField(FieldDefinition field)
        {
            if (_fieldPlans.TryGetValue(field, out PlannedRename existing))
                return existing;

            SnapshotType(field.DeclaringType);
            var orig = SnapshotField(field);
            var plan = new PlannedRename();
            _fieldPlans[field] = plan;

            if (!_project.Settings.RenameFields)
            {
                plan.Skipped = true;
                plan.SkipReason = "RenameFields disabled";
                return plan;
            }

            if ((field.IsRuntimeSpecialName && orig.Name == "value__") || field.DeclaringType.IsImport)
            {
                plan.Skipped = true;
                plan.SkipReason = "runtime special name";
                return plan;
            }

            string asmName = field.Module.Assembly.Name.Name;
            if (_projectAssemblies.TryGetValue(asmName, out AssemblyInfo info))
            {
                var origTypeKey = CreateOriginalTypeKey(asmName, field.DeclaringType);
                var fieldKey = new FieldKey(origTypeKey, orig.CanonicalType, orig.Name, field);
                if (info.ShouldSkip(fieldKey, _project.InheritMap, _project.Settings.KeepPublicApi,
                    _project.Settings.HidePrivateApi, _project.Settings.MarkedOnly, out string skip))
                {
                    plan.Skipped = true;
                    plan.SkipReason = skip;
                    return plan;
                }
            }
            else if (!IsSeededTypeDefinition(field.DeclaringType) || ShouldSkipExternalMember(field))
            {
                plan.Skipped = true;
                plan.SkipReason = "external";
                return plan;
            }

            string declFullName = GetOriginalTypeSnapshot(field.DeclaringType).FullName;
            plan.NewName = _namer.HashFieldName(declFullName, orig.Name, orig.CanonicalType);
            return plan;
        }

        private PlannedRename GetOrPlanProperty(PropertyDefinition prop)
        {
            if (_propPlans.TryGetValue(prop, out PlannedRename existing))
                return existing;

            SnapshotType(prop.DeclaringType);
            var orig = SnapshotProperty(prop);
            var plan = new PlannedRename();
            _propPlans[prop] = plan;

            if (!_project.Settings.RenameProperties)
            {
                plan.Skipped = true;
                plan.SkipReason = "RenameProperties disabled";
                return plan;
            }

            if (prop.IsRuntimeSpecialName || prop.DeclaringType.IsImport)
            {
                plan.Skipped = true;
                plan.SkipReason = "runtime special name";
                return plan;
            }

            string asmName = prop.Module.Assembly.Name.Name;
            if (_projectAssemblies.TryGetValue(asmName, out AssemblyInfo info))
            {
                var origTypeKey = CreateOriginalTypeKey(asmName, prop.DeclaringType);
                var propKey = new PropertyKey(origTypeKey, prop);
                if (info.ShouldSkip(propKey, _project.InheritMap, _project.Settings.KeepPublicApi,
                    _project.Settings.HidePrivateApi, _project.Settings.MarkedOnly, out string skip))
                {
                    plan.Skipped = true;
                    plan.SkipReason = skip;
                    return plan;
                }
            }
            else if (!IsSeededTypeDefinition(prop.DeclaringType) || ShouldSkipExternalMember(prop))
            {
                plan.Skipped = true;
                plan.SkipReason = "external";
                return plan;
            }

            // If a property's accessor implements an external/framework virtual method, keep the property name too.
            if ((prop.GetMethod != null && IsExternalVirtualOverride(prop.GetMethod)) ||
                (prop.SetMethod != null && IsExternalVirtualOverride(prop.SetMethod)))
            {
                plan.Skipped = true;
                plan.SkipReason = "external base class or interface";
                return plan;
            }

            string declFullName = GetOriginalTypeSnapshot(prop.DeclaringType).FullName;
            plan.NewName = _namer.HashPropertyName(declFullName, orig.Name, orig.CanonicalSig);
            return plan;
        }

        private PlannedRename GetOrPlanEvent(EventDefinition evt)
        {
            if (_eventPlans.TryGetValue(evt, out PlannedRename existing))
                return existing;

            SnapshotType(evt.DeclaringType);
            var orig = SnapshotEvent(evt);
            var plan = new PlannedRename();
            _eventPlans[evt] = plan;

            if (!_project.Settings.RenameEvents)
            {
                plan.Skipped = true;
                plan.SkipReason = "RenameEvents disabled";
                return plan;
            }

            if (evt.IsRuntimeSpecialName || evt.DeclaringType.IsImport)
            {
                plan.Skipped = true;
                plan.SkipReason = "runtime special name";
                return plan;
            }

            string asmName = evt.Module.Assembly.Name.Name;
            if (_projectAssemblies.TryGetValue(asmName, out AssemblyInfo info))
            {
                var origTypeKey = CreateOriginalTypeKey(asmName, evt.DeclaringType);
                var evtKey = new EventKey(origTypeKey, evt);
                if (info.ShouldSkip(evtKey, _project.InheritMap, _project.Settings.KeepPublicApi,
                    _project.Settings.HidePrivateApi, _project.Settings.MarkedOnly, out string skip))
                {
                    plan.Skipped = true;
                    plan.SkipReason = skip;
                    return plan;
                }
            }
            else if (!IsSeededTypeDefinition(evt.DeclaringType) || ShouldSkipExternalMember(evt))
            {
                plan.Skipped = true;
                plan.SkipReason = "external";
                return plan;
            }

            if ((evt.AddMethod != null && IsExternalVirtualOverride(evt.AddMethod)) ||
                (evt.RemoveMethod != null && IsExternalVirtualOverride(evt.RemoveMethod)))
            {
                plan.Skipped = true;
                plan.SkipReason = "external base class or interface";
                return plan;
            }

            string declFullName = GetOriginalTypeSnapshot(evt.DeclaringType).FullName;
            plan.NewName = _namer.HashEventName(declFullName, orig.Name, orig.CanonicalType);
            return plan;
        }

        private PlannedRename GetOrPlanMethod(MethodDefinition method)
        {
            if (_methodPlans.TryGetValue(method, out PlannedRename existing))
                return existing;

            SnapshotType(method.DeclaringType);
            string origName = SnapshotMethod(method);
            string canonicalMethod = _origCanonicalMethods[method];

            var plan = new PlannedRename();
            if (!_methodPlanInProgress.Add(method))
            {
                plan.NewName = _namer.HashMethodName(canonicalMethod);
                return plan;
            }

            try
            {
                if (ShouldSkipMethodDirect(method, out string directSkip))
                {
                    plan.Skipped = true;
                    plan.SkipReason = directSkip;
                    _methodPlans[method] = plan;
                    return plan;
                }

                // Non-virtual methods and interface methods are named strictly from their own canonical signature.
                if (!method.IsVirtual || method.DeclaringType.IsInterface)
                {
                    plan.NewName = _namer.HashMethodName(canonicalMethod);
                    _methodPlans[method] = plan;
                    return plan;
                }

                // Explicit interface implementation (private final virtual with MethodImpl Overrides):
                // dispatched via Overrides table, so its own name is hashed independently (removes original interface name).
                if (method.IsPrivate && method.IsFinal && method.HasOverrides)
                {
                    plan.NewName = _namer.HashMethodName(canonicalMethod);
                    _methodPlans[method] = plan;
                    return plan;
                }

                // Walk base class chain for class virtual override root (when not NewSlot).
                MethodDefinition rootBase = !method.IsNewSlot ? FindRootBaseVirtualMethod(method) : null;
                if (rootBase != null)
                {
                    var basePlan = GetOrPlanMethod(rootBase);
                    if (basePlan.Skipped)
                    {
                        plan.Skipped = true;
                        plan.SkipReason = "external base class or interface";
                    }
                    else
                    {
                        plan.NewName = basePlan.NewName;
                    }

                    _methodPlans[method] = plan;
                    return plan;
                }

                // New virtual slot on a class: check implicitly implemented interface methods.
                var implMatches = FindImplicitlyImplementedInterfaceMethods(method);
                if (implMatches.Count == 0)
                {
                    plan.NewName = _namer.HashMethodName(canonicalMethod);
                    _methodPlans[method] = plan;
                    return plan;
                }

                // If any implicitly implemented interface method is external/skipped, keep original name
                // so the external interface contract stays satisfied (other seeded interfaces get MethodImpl Overrides).
                foreach (var match in implMatches)
                {
                    var ifacePlan = GetOrPlanMethod(match.InterfaceMethodDef);
                    if (ifacePlan.Skipped)
                    {
                        plan.Skipped = true;
                        plan.SkipReason = "external base class or interface";
                        _methodPlans[method] = plan;
                        return plan;
                    }
                }

                // Single seeded interface implementation: adopt the interface method's deterministic name directly.
                if (implMatches.Count == 1)
                {
                    var ifacePlan = GetOrPlanMethod(implMatches[0].InterfaceMethodDef);
                    plan.NewName = ifacePlan.NewName;
                    _methodPlans[method] = plan;
                    return plan;
                }

                // Multiple distinct seeded interfaces (diamond case): if all share the same name use it,
                // otherwise hash from the implementing method and add explicit MethodImpl Overrides during reconciliation.
                string firstName = GetOrPlanMethod(implMatches[0].InterfaceMethodDef).NewName;
                bool allSame = implMatches.All(m => GetOrPlanMethod(m.InterfaceMethodDef).NewName == firstName);
                plan.NewName = allSame ? firstName : _namer.HashMethodName(canonicalMethod);
                _methodPlans[method] = plan;
                return plan;
            }
            finally
            {
                _methodPlanInProgress.Remove(method);
            }
        }

        private bool ShouldSkipMethodDirect(MethodDefinition method, out string reason)
        {
            if (method.IsRuntime || method.IsInternalCall)
            {
                reason = "runtime method";
                return true;
            }

            // P/Invoke without an explicit EntryPoint relies on the managed method name at runtime.
            if (method.IsPInvokeImpl && (method.PInvokeInfo == null || string.IsNullOrEmpty(method.PInvokeInfo.EntryPoint)))
            {
                reason = "P/Invoke entry point";
                return true;
            }

            if (method.DeclaringType.IsImport)
            {
                reason = "COM import";
                return true;
            }

            // Check if associated property/event was explicitly skipped.
            if (method.IsSpecialName)
            {
                switch (method.SemanticsAttributes)
                {
                    case MethodSemanticsAttributes.Getter:
                    case MethodSemanticsAttributes.Setter:
                        if (!_project.Settings.RenameProperties)
                        {
                            reason = "skipping properties";
                            return true;
                        }
                        var prop = method.DeclaringType.Properties.FirstOrDefault(p => p.GetMethod == method || p.SetMethod == method);
                        if (prop != null && IsPropertyDirectlySkipped(prop, out string propSkip))
                        {
                            reason = "skip by property: " + propSkip;
                            return true;
                        }
                        break;
                    case MethodSemanticsAttributes.AddOn:
                    case MethodSemanticsAttributes.RemoveOn:
                        if (!_project.Settings.RenameEvents)
                        {
                            reason = "skipping events";
                            return true;
                        }
                        var evt = method.DeclaringType.Events.FirstOrDefault(e => e.AddMethod == method || e.RemoveMethod == method);
                        if (evt != null && IsEventDirectlySkipped(evt, out string evtSkip))
                        {
                            reason = "skip by event: " + evtSkip;
                            return true;
                        }
                        break;
                    default:
                        reason = "special name";
                        return true;
                }
            }

            string asmName = method.Module.Assembly.Name.Name;
            if (_projectAssemblies.TryGetValue(asmName, out AssemblyInfo info))
            {
                var methodKey = CreateOriginalMethodKey(asmName, method.DeclaringType, method);
                if (info.ShouldSkipParams(methodKey, _project.InheritMap, _project.Settings.KeepPublicApi,
                    _project.Settings.HidePrivateApi, _project.Settings.MarkedOnly, out reason))
                {
                    return true;
                }
            }
            else if (!IsSeededTypeDefinition(method.DeclaringType) || ShouldSkipExternalMember(method))
            {
                reason = "external";
                return true;
            }

            reason = null;
            return false;
        }

        private bool IsPropertyDirectlySkipped(PropertyDefinition prop, out string reason)
        {
            string asmName = prop.Module.Assembly.Name.Name;
            if (_projectAssemblies.TryGetValue(asmName, out AssemblyInfo info))
            {
                var origTypeKey = CreateOriginalTypeKey(asmName, prop.DeclaringType);
                return info.ShouldSkip(new PropertyKey(origTypeKey, prop), _project.InheritMap,
                    _project.Settings.KeepPublicApi, _project.Settings.HidePrivateApi, _project.Settings.MarkedOnly, out reason);
            }

            if (!IsSeededTypeDefinition(prop.DeclaringType) || ShouldSkipExternalMember(prop))
            {
                reason = "external";
                return true;
            }

            reason = null;
            return false;
        }

        private bool IsEventDirectlySkipped(EventDefinition evt, out string reason)
        {
            string asmName = evt.Module.Assembly.Name.Name;
            if (_projectAssemblies.TryGetValue(asmName, out AssemblyInfo info))
            {
                var origTypeKey = CreateOriginalTypeKey(asmName, evt.DeclaringType);
                return info.ShouldSkip(new EventKey(origTypeKey, evt), _project.InheritMap,
                    _project.Settings.KeepPublicApi, _project.Settings.HidePrivateApi, _project.Settings.MarkedOnly, out reason);
            }

            if (!IsSeededTypeDefinition(evt.DeclaringType) || ShouldSkipExternalMember(evt))
            {
                reason = "external";
                return true;
            }

            reason = null;
            return false;
        }

        private bool IsExternalVirtualOverride(MethodDefinition method)
        {
            if (!method.IsVirtual)
                return false;

            var plan = GetOrPlanMethod(method);
            return plan.Skipped && plan.SkipReason == "external base class or interface";
        }

        /// <summary>
        /// Walks the base class chain (handling generic base types) to locate the root virtual declaration overridden by method.
        /// </summary>
        private MethodDefinition FindRootBaseVirtualMethod(MethodDefinition method)
        {
            string targetName = SnapshotMethod(method);
            TypeDefinition currentType = method.DeclaringType;
            var currentSubst = new Dictionary<int, TypeReference>();
            MethodDefinition found = null;

            while (currentType?.BaseType != null)
            {
                TypeReference baseRef = SubstituteType(currentType.BaseType, currentSubst);
                TypeDefinition baseDef = ResolveTypeDefinition(baseRef);
                if (baseDef == null)
                    break;

                var baseSubst = BuildTypeSubstitution(baseRef);
                foreach (MethodDefinition candidate in baseDef.Methods)
                {
                    if (!candidate.IsVirtual)
                        continue;

                    if (SnapshotMethod(candidate) != targetName)
                        continue;

                    if (SignaturesMatch(method, currentSubst, candidate, baseSubst))
                    {
                        found = candidate;
                        if (candidate.IsNewSlot)
                            return found;
                        break;
                    }
                }

                currentType = baseDef;
                currentSubst = baseSubst;
            }

            return found;
        }

        /// <summary>
        /// Finds all interface methods on declaringType's interfaces that are implicitly satisfied by method.
        /// </summary>
        private List<InterfaceImplMatch> FindImplicitlyImplementedInterfaceMethods(MethodDefinition method)
        {
            var results = new List<InterfaceImplMatch>();
            if (!method.IsPublic || !method.IsVirtual)
                return results;

            string targetName = SnapshotMethod(method);
            TypeDefinition declaringType = method.DeclaringType;

            // Collect interfaces already explicitly satisfied via MethodImpl Overrides on declaringType.
            var explicitlyOverridden = new HashSet<MethodDefinition>(RefEqualityComparer<MethodDefinition>.Instance);
            foreach (MethodDefinition m in declaringType.Methods)
            {
                foreach (MethodReference ov in m.Overrides)
                {
                    var ovDef = ResolveMethodDefinition(ov);
                    if (ovDef != null)
                        explicitlyOverridden.Add(ovDef);
                }
            }

            var allInterfaces = CollectAllInterfaces(declaringType, new Dictionary<int, TypeReference>());
            var seenInterfaceMethods = new HashSet<MethodDefinition>(RefEqualityComparer<MethodDefinition>.Instance);

            foreach (var ifaceRef in allInterfaces)
            {
                TypeDefinition ifaceDef = ResolveTypeDefinition(ifaceRef);
                if (ifaceDef == null || !ifaceDef.IsInterface)
                    continue;

                var ifaceSubst = BuildTypeSubstitution(ifaceRef);
                foreach (MethodDefinition ifaceMethod in ifaceDef.Methods)
                {
                    if (!ifaceMethod.IsVirtual || ifaceMethod.IsStatic)
                        continue;

                    if (explicitlyOverridden.Contains(ifaceMethod))
                        continue;

                    if (SnapshotMethod(ifaceMethod) != targetName)
                        continue;

                    if (!SignaturesMatch(method, new Dictionary<int, TypeReference>(), ifaceMethod, ifaceSubst))
                        continue;

                    if (seenInterfaceMethods.Add(ifaceMethod))
                    {
                        results.Add(new InterfaceImplMatch
                        {
                            InterfaceTypeRef = ifaceRef,
                            InterfaceMethodDef = ifaceMethod
                        });
                    }
                }
            }

            return results;
        }

        /// <summary>
        /// Ensures interface dispatch stays valid when a class method's seeded name differs from an
        /// implicitly implemented interface method's seeded name (diamond interfaces, base+interface overlap,
        /// or inherited base methods satisfying a newly added interface).
        /// </summary>
        private void ReconcileInterfaceOverrides(AssemblyInfo info, TypeDefinition type)
        {
            var module = info.Definition.MainModule;

            // Case 1: Method declared directly on type implements an interface whose planned name differs.
            foreach (MethodDefinition method in type.Methods.ToList())
            {
                if (!method.IsVirtual || !method.IsPublic || (method.IsPrivate && method.IsFinal && method.HasOverrides))
                    continue;

                var methodPlan = GetOrPlanMethod(method);
                string effectiveMethodName = methodPlan.Skipped ? SnapshotMethod(method) : methodPlan.NewName;

                var matches = FindImplicitlyImplementedInterfaceMethods(method);
                foreach (var match in matches)
                {
                    var ifacePlan = GetOrPlanMethod(match.InterfaceMethodDef);
                    string effectiveIfaceName = ifacePlan.Skipped ? SnapshotMethod(match.InterfaceMethodDef) : ifacePlan.NewName;

                    if (effectiveMethodName == effectiveIfaceName)
                        continue;

                    MethodReference ifaceMethodRef = BuildInterfaceMethodReference(module, match.InterfaceTypeRef, match.InterfaceMethodDef);
                    if (!method.Overrides.Any(ov => ResolveMethodDefinition(ov) == match.InterfaceMethodDef))
                        method.Overrides.Add(ifaceMethodRef);
                }
            }

            // Case 2: Concrete/derived type implements an interface satisfied by an inherited base class method
            // whose seeded name differs from the interface method's seeded name.
            if (type.BaseType == null || type.Interfaces.Count == 0)
                return;

            var explicitTargets = new HashSet<MethodDefinition>(RefEqualityComparer<MethodDefinition>.Instance);
            foreach (MethodDefinition m in type.Methods)
            {
                foreach (MethodReference ov in m.Overrides)
                {
                    var ovDef = ResolveMethodDefinition(ov);
                    if (ovDef != null)
                        explicitTargets.Add(ovDef);
                }
            }

            var directInterfaces = CollectAllInterfaces(type, new Dictionary<int, TypeReference>());
            foreach (TypeReference ifaceRef in directInterfaces)
            {
                TypeDefinition ifaceDef = ResolveTypeDefinition(ifaceRef);
                if (ifaceDef == null || !ifaceDef.IsInterface)
                    continue;

                var ifaceSubst = BuildTypeSubstitution(ifaceRef);
                foreach (MethodDefinition ifaceMethod in ifaceDef.Methods)
                {
                    if (!ifaceMethod.IsVirtual || ifaceMethod.IsStatic || explicitTargets.Contains(ifaceMethod))
                        continue;

                    string origIfaceMethodName = SnapshotMethod(ifaceMethod);

                    // Skip if type itself declares a matching public method (already handled in Case 1).
                    bool declaredOnType = type.Methods.Any(m =>
                        m.IsPublic && m.IsVirtual &&
                        SnapshotMethod(m) == origIfaceMethodName &&
                        SignaturesMatch(m, new Dictionary<int, TypeReference>(), ifaceMethod, ifaceSubst));
                    if (declaredOnType)
                        continue;

                    // Look for an inherited public virtual/non-virtual method on the base class chain.
                    var inherited = FindInheritedImplementingMethod(type, origIfaceMethodName, ifaceMethod, ifaceSubst);
                    if (inherited.MethodDef == null)
                        continue;

                    var basePlan = GetOrPlanMethod(inherited.MethodDef);
                    var ifacePlan = GetOrPlanMethod(ifaceMethod);
                    string baseEffective = basePlan.Skipped ? SnapshotMethod(inherited.MethodDef) : basePlan.NewName;
                    string ifaceEffective = ifacePlan.Skipped ? origIfaceMethodName : ifacePlan.NewName;
                    if (baseEffective == ifaceEffective)
                        continue;

                    // Emit a private final explicit-override forwarding stub calling the inherited method.
                    EmitInterfaceForwarder(module, type, ifaceRef, ifaceMethod, inherited.OwnerTypeRef, inherited.MethodDef);
                    explicitTargets.Add(ifaceMethod);
                }
            }
        }

        private (TypeReference OwnerTypeRef, MethodDefinition MethodDef) FindInheritedImplementingMethod(
            TypeDefinition derivedType,
            string targetName,
            MethodDefinition ifaceMethod,
            Dictionary<int, TypeReference> ifaceSubst)
        {
            TypeDefinition current = derivedType;
            var currentSubst = new Dictionary<int, TypeReference>();

            while (current?.BaseType != null)
            {
                TypeReference baseRef = SubstituteType(current.BaseType, currentSubst);
                TypeDefinition baseDef = ResolveTypeDefinition(baseRef);
                if (baseDef == null)
                    break;

                var baseSubst = BuildTypeSubstitution(baseRef);
                foreach (MethodDefinition candidate in baseDef.Methods)
                {
                    if (!candidate.IsPublic || candidate.IsStatic)
                        continue;

                    if (SnapshotMethod(candidate) != targetName)
                        continue;

                    if (SignaturesMatch(candidate, baseSubst, ifaceMethod, ifaceSubst))
                        return (baseRef, candidate);
                }

                current = baseDef;
                currentSubst = baseSubst;
            }

            return (null, null);
        }

        private void EmitInterfaceForwarder(
            ModuleDefinition module,
            TypeDefinition type,
            TypeReference ifaceRef,
            MethodDefinition ifaceMethod,
            TypeReference baseOwnerRef,
            MethodDefinition baseMethodDef)
        {
            string origTypeFullName = GetOriginalTypeSnapshot(type).FullName;
            string canonicalIfaceMethod = GetOriginalCanonicalMethod(ifaceMethod);
            string fwdName = _namer.HashForwarderMethodName(origTypeFullName, canonicalIfaceMethod);

            var ifaceSubst = BuildTypeSubstitution(ifaceRef);
            TypeReference retType = module.ImportReference(SubstituteType(ifaceMethod.ReturnType, ifaceSubst));

            var fwd = new MethodDefinition(
                fwdName,
                MethodAttributes.Private | MethodAttributes.Final | MethodAttributes.HideBySig |
                MethodAttributes.NewSlot | MethodAttributes.Virtual,
                retType);

            foreach (GenericParameter gp in ifaceMethod.GenericParameters)
            {
                fwd.GenericParameters.Add(new GenericParameter(
                    _namer.HashMethodGenericParamName(canonicalIfaceMethod, gp.Position, gp.Name), fwd));
            }

            for (int i = 0; i < ifaceMethod.Parameters.Count; i++)
            {
                ParameterDefinition p = ifaceMethod.Parameters[i];
                TypeReference pType = module.ImportReference(SubstituteType(p.ParameterType, ifaceSubst, fwd));
                fwd.Parameters.Add(new ParameterDefinition(pType) { Attributes = p.Attributes });
            }

            MethodReference ifaceMethodRef = BuildInterfaceMethodReference(module, ifaceRef, ifaceMethod);
            fwd.Overrides.Add(ifaceMethodRef);

            MethodReference baseMethodRef = BuildInterfaceMethodReference(module, baseOwnerRef, baseMethodDef);
            if (fwd.HasGenericParameters)
            {
                var gim = new GenericInstanceMethod(baseMethodRef);
                foreach (GenericParameter gp in fwd.GenericParameters)
                    gim.GenericArguments.Add(gp);
                baseMethodRef = gim;
            }

            fwd.Body = new MethodBody(fwd);
            ILProcessor il = fwd.Body.GetILProcessor();
            il.Emit(OpCodes.Ldarg_0);
            for (int i = 0; i < fwd.Parameters.Count; i++)
                il.Emit(OpCodes.Ldarg, fwd.Parameters[i]);
            il.Emit(baseMethodDef.IsVirtual ? OpCodes.Callvirt : OpCodes.Call, baseMethodRef);
            il.Emit(OpCodes.Ret);

            type.Methods.Add(fwd);

            // Mark the generated forwarder as already named so RenameMethods preserves its seeded name.
            SnapshotMethod(fwd);
            _methodPlans[fwd] = new PlannedRename { NewName = fwdName };
        }

        private MethodReference BuildInterfaceMethodReference(
            ModuleDefinition module,
            TypeReference declaringTypeRef,
            MethodDefinition methodDef)
        {
            TypeReference importedDeclaring = module.ImportReference(declaringTypeRef);
            MethodReference methodRef = new MethodReference(
                SnapshotMethod(methodDef),
                module.ImportReference(methodDef.ReturnType, methodDef),
                importedDeclaring)
            {
                HasThis = methodDef.HasThis,
                ExplicitThis = methodDef.ExplicitThis,
                CallingConvention = methodDef.CallingConvention
            };

            foreach (GenericParameter gp in methodDef.GenericParameters)
                methodRef.GenericParameters.Add(new GenericParameter(gp.Name, methodRef));

            foreach (ParameterDefinition p in methodDef.Parameters)
                methodRef.Parameters.Add(new ParameterDefinition(module.ImportReference(p.ParameterType, methodRef)));

            return methodRef;
        }

        // ---------------- Reference Walking ----------------

        private void PlanReferencesInAssembly(AssemblyInfo info)
        {
            var module = info.Definition.MainModule;

            foreach (TypeReference tr in module.GetTypeReferences())
                PlanTypeReference(tr);

            PlanCustomAttributes(info.Definition.CustomAttributes);
            PlanCustomAttributes(module.CustomAttributes);

            foreach (TypeDefinition type in info.GetAllTypeDefinitions())
            {
                if (_injectedTypes.Contains(type))
                    continue;

                PlanCustomAttributes(type.CustomAttributes);
                PlanTypeReference(type.BaseType);

                foreach (GenericParameter gp in type.GenericParameters)
                {
                    PlanCustomAttributes(gp.CustomAttributes);
                    foreach (GenericParameterConstraint c in gp.Constraints)
                    {
                        PlanCustomAttributes(c.CustomAttributes);
                        PlanTypeReference(c.ConstraintType);
                    }
                }

                foreach (InterfaceImplementation iface in type.Interfaces)
                {
                    PlanCustomAttributes(iface.CustomAttributes);
                    PlanTypeReference(iface.InterfaceType);
                }

                foreach (FieldDefinition field in type.Fields)
                {
                    PlanCustomAttributes(field.CustomAttributes);
                    PlanTypeReference(field.FieldType);
                }

                foreach (PropertyDefinition prop in type.Properties)
                {
                    PlanCustomAttributes(prop.CustomAttributes);
                    PlanTypeReference(prop.PropertyType);
                    foreach (ParameterDefinition p in prop.Parameters)
                        PlanTypeReference(p.ParameterType);
                }

                foreach (EventDefinition evt in type.Events)
                {
                    PlanCustomAttributes(evt.CustomAttributes);
                    PlanTypeReference(evt.EventType);
                }

                foreach (MethodDefinition method in type.Methods)
                {
                    PlanCustomAttributes(method.CustomAttributes);
                    PlanCustomAttributes(method.MethodReturnType.CustomAttributes);
                    PlanTypeReference(method.ReturnType);

                    foreach (ParameterDefinition p in method.Parameters)
                    {
                        PlanCustomAttributes(p.CustomAttributes);
                        PlanTypeReference(p.ParameterType);
                    }

                    foreach (GenericParameter gp in method.GenericParameters)
                    {
                        PlanCustomAttributes(gp.CustomAttributes);
                        foreach (GenericParameterConstraint c in gp.Constraints)
                        {
                            PlanCustomAttributes(c.CustomAttributes);
                            PlanTypeReference(c.ConstraintType);
                        }
                    }

                    foreach (MethodReference ov in method.Overrides)
                        PlanMethodReference(ov);

                    if (!method.HasBody)
                        continue;

                    foreach (VariableDefinition v in method.Body.Variables)
                        PlanTypeReference(v.VariableType);

                    foreach (ExceptionHandler eh in method.Body.ExceptionHandlers)
                        PlanTypeReference(eh.CatchType);

                    foreach (Instruction inst in method.Body.Instructions)
                    {
                        if (inst.Operand is TypeReference opType)
                            PlanTypeReference(opType);
                        else if (inst.Operand is MethodReference opMethod)
                            PlanMethodReference(opMethod);
                        else if (inst.Operand is FieldReference opField)
                            PlanFieldReference(opField);
                        else if (inst.Operand is PropertyReference opProp)
                            PlanPropertyReference(opProp);
                        else if (inst.Operand is CallSite callSite)
                        {
                            PlanTypeReference(callSite.ReturnType);
                            foreach (ParameterDefinition p in callSite.Parameters)
                                PlanTypeReference(p.ParameterType);
                        }
                    }
                }
            }
        }

        private void PlanCustomAttributes(Mono.Collections.Generic.Collection<CustomAttribute> attributes)
        {
            if (attributes == null || attributes.Count == 0)
                return;

            foreach (CustomAttribute ca in attributes)
            {
                PlanMethodReference(ca.Constructor);
                PlanTypeReference(ca.AttributeType);

                // Force Cecil to resolve the attribute blob so mutated TypeReferences and strings are re-serialized on write.
                foreach (CustomAttributeArgument arg in ca.ConstructorArguments)
                    PlanCustomAttributeArgument(arg);

                foreach (CustomAttributeNamedArgument named in ca.Properties)
                    PlanCustomAttributeArgument(named.Argument);

                foreach (CustomAttributeNamedArgument named in ca.Fields)
                    PlanCustomAttributeArgument(named.Argument);

                TypeDefinition attrTypeDef = ResolveTypeDefinition(ca.AttributeType);
                if (attrTypeDef != null && IsSeededTypeDefinition(attrTypeDef))
                    _customAttributesToRewrite.Add((ca, attrTypeDef));
            }
        }

        private void PlanCustomAttributeArgument(CustomAttributeArgument arg)
        {
            PlanTypeReference(arg.Type);

            if (arg.Value is TypeReference tr)
                PlanTypeReference(tr);
            else if (arg.Value is CustomAttributeArgument nested)
                PlanCustomAttributeArgument(nested);
            else if (arg.Value is CustomAttributeArgument[] array)
            {
                foreach (var elem in array)
                    PlanCustomAttributeArgument(elem);
            }
        }

        private void PlanTypeReference(TypeReference tr)
        {
            if (tr == null || tr is GenericParameter)
                return;

            if (tr is GenericInstanceType git)
            {
                PlanTypeReference(git.ElementType);
                foreach (TypeReference ga in git.GenericArguments)
                    PlanTypeReference(ga);
                return;
            }

            if (tr is RequiredModifierType reqMod)
            {
                PlanTypeReference(reqMod.ModifierType);
                PlanTypeReference(reqMod.ElementType);
                return;
            }

            if (tr is OptionalModifierType optMod)
            {
                PlanTypeReference(optMod.ModifierType);
                PlanTypeReference(optMod.ElementType);
                return;
            }

            if (tr is FunctionPointerType fnPtr)
            {
                PlanTypeReference(fnPtr.ReturnType);
                foreach (ParameterDefinition p in fnPtr.Parameters)
                    PlanTypeReference(p.ParameterType);
                return;
            }

            if (tr is TypeSpecification spec)
            {
                PlanTypeReference(spec.ElementType);
                return;
            }

            if (tr.DeclaringType != null)
                PlanTypeReference(tr.DeclaringType);

            if (tr.Scope is AssemblyNameReference scopeAsmRef)
                RecordAssemblyReferenceIfSeeded(scopeAsmRef);

            if (tr is TypeDefinition)
                return;

            if (_typeRefRenames.ContainsKey(tr))
                return;

            TypeDefinition resolved = ResolveTypeDefinition(tr);
            if (resolved == null || !IsSeededTypeDefinition(resolved))
                return;

            var plan = GetOrPlanType(resolved);
            if (!plan.Skipped)
                _typeRefRenames[tr] = (plan.NewNamespace, plan.NewName);
        }

        private void PlanMethodReference(MethodReference mr)
        {
            if (mr == null)
                return;

            if (mr is GenericInstanceMethod gim)
            {
                foreach (TypeReference ga in gim.GenericArguments)
                    PlanTypeReference(ga);
                PlanMethodReference(gim.ElementMethod);
                return;
            }

            PlanTypeReference(mr.DeclaringType);
            PlanTypeReference(mr.ReturnType);
            foreach (ParameterDefinition p in mr.Parameters)
                PlanTypeReference(p.ParameterType);

            if (mr is MethodDefinition || mr.DeclaringType is ArrayType)
                return;

            if (_methodRefRenames.ContainsKey(mr))
                return;

            MethodDefinition resolved = ResolveMethodDefinition(mr);
            if (resolved == null || !IsSeededTypeDefinition(resolved.DeclaringType))
                return;

            var plan = GetOrPlanMethod(resolved);
            if (!plan.Skipped)
                _methodRefRenames[mr] = plan.NewName;
        }

        private void PlanFieldReference(FieldReference fr)
        {
            if (fr == null)
                return;

            PlanTypeReference(fr.DeclaringType);
            PlanTypeReference(fr.FieldType);

            if (fr is FieldDefinition)
                return;

            if (_fieldRefRenames.ContainsKey(fr))
                return;

            FieldDefinition resolved = ResolveFieldDefinition(fr);
            if (resolved == null || !IsSeededTypeDefinition(resolved.DeclaringType))
                return;

            var plan = GetOrPlanField(resolved);
            if (!plan.Skipped)
                _fieldRefRenames[fr] = plan.NewName;
        }

        private void PlanPropertyReference(PropertyReference pr)
        {
            if (pr == null)
                return;

            PlanTypeReference(pr.DeclaringType);
            PlanTypeReference(pr.PropertyType);

            if (pr is PropertyDefinition)
                return;

            if (_propRefRenames.ContainsKey(pr))
                return;

            TypeDefinition declDef = ResolveTypeDefinition(pr.DeclaringType);
            if (declDef == null || !IsSeededTypeDefinition(declDef))
                return;

            PropertyDefinition pd = declDef.Properties.FirstOrDefault(p => SnapshotProperty(p).Name == pr.Name);
            if (pd == null)
                return;

            var plan = GetOrPlanProperty(pd);
            if (!plan.Skipped)
                _propRefRenames[pr] = plan.NewName;
        }

        private void RewriteCustomAttributes()
        {
            foreach (var (ca, attrTypeDef) in _customAttributesToRewrite)
            {
                var attrTypePlan = GetOrPlanType(attrTypeDef);
                bool encodeStrings = _project.Settings.HideAttributeStrings && _attributeDecodersInjected && !attrTypePlan.Skipped;

                // Encode string constructor arguments on caller-defined custom attributes.
                if (encodeStrings)
                {
                    for (int i = 0; i < ca.ConstructorArguments.Count; i++)
                        ca.ConstructorArguments[i] = EncodeCustomAttributeArg(ca.ConstructorArguments[i]);
                }

                // Rewrite named property argument names (for renamed properties) and encode string values.
                for (int i = 0; i < ca.Properties.Count; i++)
                {
                    CustomAttributeNamedArgument named = ca.Properties[i];
                    string newPropName = named.Name;
                    PropertyDefinition propDef = FindPropertyInHierarchy(attrTypeDef, named.Name);
                    if (propDef != null)
                    {
                        var propPlan = GetOrPlanProperty(propDef);
                        if (!propPlan.Skipped)
                            newPropName = propPlan.NewName;
                    }

                    CustomAttributeArgument newArg = encodeStrings && propDef?.SetMethod != null
                        ? EncodeCustomAttributeArg(named.Argument)
                        : named.Argument;

                    ca.Properties[i] = new CustomAttributeNamedArgument(newPropName, newArg);
                }

                // Rewrite named field argument names (for renamed fields).
                // Note: field values cannot be intercepted via IL setter, so field strings are left untouched and documented.
                for (int i = 0; i < ca.Fields.Count; i++)
                {
                    CustomAttributeNamedArgument named = ca.Fields[i];
                    FieldDefinition fieldDef = FindFieldInHierarchy(attrTypeDef, named.Name);
                    if (fieldDef != null)
                    {
                        var fieldPlan = GetOrPlanField(fieldDef);
                        if (!fieldPlan.Skipped)
                            ca.Fields[i] = new CustomAttributeNamedArgument(fieldPlan.NewName, named.Argument);
                    }
                }
            }
        }

        private CustomAttributeArgument EncodeCustomAttributeArg(CustomAttributeArgument arg)
        {
            if (arg.Value is string s)
                return new CustomAttributeArgument(arg.Type, _namer.EncodeAttributeString(s));

            if (arg.Value is CustomAttributeArgument boxed)
                return new CustomAttributeArgument(arg.Type, EncodeCustomAttributeArg(boxed));

            if (arg.Value is CustomAttributeArgument[] arr)
            {
                var encoded = new CustomAttributeArgument[arr.Length];
                for (int i = 0; i < arr.Length; i++)
                    encoded[i] = EncodeCustomAttributeArg(arr[i]);
                return new CustomAttributeArgument(arg.Type, encoded);
            }

            return arg;
        }

        // ---------------- Metadata Helpers ----------------

        private PropertyDefinition FindPropertyInHierarchy(TypeDefinition type, string originalName)
        {
            TypeDefinition current = type;
            while (current != null)
            {
                foreach (PropertyDefinition prop in current.Properties)
                {
                    if (SnapshotProperty(prop).Name == originalName)
                        return prop;
                }

                current = ResolveTypeDefinition(current.BaseType);
            }

            return null;
        }

        private FieldDefinition FindFieldInHierarchy(TypeDefinition type, string originalName)
        {
            TypeDefinition current = type;
            while (current != null)
            {
                foreach (FieldDefinition field in current.Fields)
                {
                    if (SnapshotField(field).Name == originalName)
                        return field;
                }

                current = ResolveTypeDefinition(current.BaseType);
            }

            return null;
        }

        private TypeDefinition ResolveTypeDefinition(TypeReference tr)
        {
            if (tr == null || tr is GenericParameter)
                return null;

            if (tr is TypeDefinition td)
                return td;

            if (tr is GenericInstanceType git)
                return ResolveTypeDefinition(git.ElementType);

            if (tr is TypeSpecification spec)
                return ResolveTypeDefinition(spec.ElementType);

            // Always resolve in-project assemblies from Project.AssemblyList first to avoid Cecil's duplicate AssemblyCache instances.
            string scopeName = tr.GetScopeName();
            if (_projectAssemblies.TryGetValue(scopeName, out AssemblyInfo info))
            {
                string fullName = GetOriginalTypeFullName(tr);
                TypeDefinition found = FindTypeByOriginalFullName(info, fullName);
                if (found != null)
                    return found;
            }

            try
            {
                return _project.Cache.GetTypeDefinition(tr);
            }
            catch (ObfuscarException)
            {
                return null;
            }
            catch (AssemblyResolutionException)
            {
                return null;
            }
        }

        private TypeDefinition FindTypeByOriginalFullName(AssemblyInfo info, string fullName)
        {
            foreach (TypeDefinition type in info.GetAllTypeDefinitions())
            {
                if (GetOriginalTypeSnapshot(type).FullName == fullName)
                    return type;
            }

            return null;
        }

        private MethodDefinition ResolveMethodDefinition(MethodReference mr)
        {
            if (mr == null)
                return null;

            if (mr is MethodDefinition md)
                return md;

            if (mr is GenericInstanceMethod gim)
                return ResolveMethodDefinition(gim.ElementMethod);

            TypeDefinition declDef = ResolveTypeDefinition(mr.DeclaringType);
            if (declDef == null)
                return null;

            string targetName = mr.Name;
            string expectedSig = SeededNamer.FormatCanonicalMethod(
                GetOriginalTypeSnapshot(declDef).FullName,
                targetName,
                mr.GenericParameters.Count,
                mr.Parameters,
                mr.ReturnType,
                GetOriginalTypeFullName);

            foreach (MethodDefinition candidate in declDef.Methods)
            {
                if (SnapshotMethod(candidate) != targetName)
                    continue;

                if (_origCanonicalMethods[candidate] == expectedSig)
                    return candidate;
            }

            return null;
        }

        private FieldDefinition ResolveFieldDefinition(FieldReference fr)
        {
            if (fr == null)
                return null;

            if (fr is FieldDefinition fd)
                return fd;

            TypeDefinition declDef = ResolveTypeDefinition(fr.DeclaringType);
            if (declDef == null)
                return null;

            string expectedType = SeededNamer.FormatCanonicalType(fr.FieldType, GetOriginalTypeFullName);
            foreach (FieldDefinition candidate in declDef.Fields)
            {
                var orig = SnapshotField(candidate);
                if (orig.Name == fr.Name && orig.CanonicalType == expectedType)
                    return candidate;
            }

            return null;
        }

        private bool IsSeededTypeDefinition(TypeDefinition type)
        {
            if (type == null || type.Module?.Assembly == null)
                return false;

            var asmName = type.Module.Assembly.Name;
            if (!IsSeededAssemblyName(asmName.Name, asmName.PublicKeyToken))
                return false;

            return type.Module.Assembly.MarkedToRename();
        }

        private bool IsSeededAssemblyName(string asmName, byte[] publicKeyToken)
        {
            if (string.IsNullOrEmpty(asmName))
                return false;

            if (_projectAssemblies.ContainsKey(asmName))
                return true;

            if (_copyAssemblyNames.Contains(asmName))
                return false;

            if (_seededAssemblyCache.TryGetValue(asmName, out bool cached))
                return cached;

            bool result = ComputeIsSeededExternalAssembly(asmName, publicKeyToken);
            _seededAssemblyCache[asmName] = result;
            return result;
        }

        private bool ComputeIsSeededExternalAssembly(string asmName, byte[] publicKeyToken)
        {
            if (IsFrameworkAssembly(asmName, publicKeyToken))
                return false;

            foreach (string pattern in _skipAssemblyPatterns)
            {
                if (Helper.CompareOptionalRegex(asmName, pattern))
                    return false;
            }

            if (_seededAssemblyPatterns.Length > 0)
            {
                return _seededAssemblyPatterns.Any(p => Helper.CompareOptionalRegex(asmName, p));
            }

            return true;
        }

        internal static bool IsFrameworkAssembly(string asmName, byte[] publicKeyToken)
        {
            if (publicKeyToken != null && publicKeyToken.Length == 8)
            {
                string hex = BitConverter.ToString(publicKeyToken).Replace("-", string.Empty);
                if (FrameworkPublicKeyTokens.Contains(hex))
                    return true;
            }

            foreach (string prefix in FrameworkAssemblyPrefixes)
            {
                if (asmName.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                    asmName.StartsWith(prefix + ".", StringComparison.OrdinalIgnoreCase))
                    return true;

                if (prefix.EndsWith(".", StringComparison.Ordinal) &&
                    asmName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        private bool ShouldSkipExternalType(TypeDefinition type, out string reason)
        {
            bool? attr = type.MarkedToRename();
            if (attr != null)
            {
                reason = "attribute";
                return !attr.Value;
            }

            if (_project.Settings.MarkedOnly)
            {
                reason = "MarkedOnly";
                return true;
            }

            if (type.IsTypePublic())
            {
                reason = "KeepPublicApi";
                return _project.Settings.KeepPublicApi;
            }

            reason = "HidePrivateApi";
            return !_project.Settings.HidePrivateApi;
        }

        private bool ShouldSkipExternalMember(IMemberDefinition member)
        {
            bool? attr = member.MarkedToRename();
            if (attr != null)
                return !attr.Value;

            bool? parentAttr = member.DeclaringType?.MarkedToRename();
            if (parentAttr != null)
                return !parentAttr.Value;

            if (_project.Settings.MarkedOnly)
                return true;

            bool isPublic = false;
            if (member is MethodDefinition m) isPublic = m.IsPublic();
            else if (member is FieldDefinition f) isPublic = f.IsPublic();
            else if (member is PropertyDefinition p) isPublic = p.IsPublic();
            else if (member is EventDefinition e) isPublic = e.IsPublic();

            if (isPublic && member.DeclaringType != null && member.DeclaringType.IsTypePublic())
                return _project.Settings.KeepPublicApi;

            return !_project.Settings.HidePrivateApi;
        }

        private bool InheritsFromAttribute(TypeDefinition type)
        {
            TypeDefinition current = type;
            while (current?.BaseType != null)
            {
                if (current.BaseType.FullName == "System.Attribute")
                    return true;

                current = ResolveTypeDefinition(current.BaseType);
            }

            return false;
        }

        private static bool IsSpecialCompilerRootType(TypeDefinition type)
        {
            if (type.FullName == "<Module>")
                return true;

            if (type.FullName.IndexOf("<PrivateImplementationDetails>", StringComparison.Ordinal) >= 0)
                return true;

            return false;
        }

        private static bool IsCompilerGenerated(Mono.Cecil.ICustomAttributeProvider provider)
        {
            if (provider == null || !provider.HasCustomAttributes)
                return false;

            foreach (CustomAttribute ca in provider.CustomAttributes)
            {
                if (ca.AttributeType.FullName == "System.Runtime.CompilerServices.CompilerGeneratedAttribute")
                    return true;
            }

            return false;
        }

        // ---------------- Snapshot Helpers ----------------

        private OriginalTypeSnapshot SnapshotType(TypeDefinition type)
        {
            if (_origTypes.TryGetValue(type, out OriginalTypeSnapshot snap))
                return snap;

            string fullName = BuildOriginalFullName(type);
            snap = new OriginalTypeSnapshot
            {
                Namespace = type.Namespace ?? string.Empty,
                Name = type.Name,
                FullName = fullName
            };
            _origTypes[type] = snap;
            _origTypeKeys[type] = new TypeKey(type);
            return snap;
        }

        private OriginalTypeSnapshot GetOriginalTypeSnapshot(TypeDefinition type)
        {
            return SnapshotType(type);
        }

        private string GetOriginalTypeFullName(TypeReference tr)
        {
            if (tr is TypeDefinition td)
                return SnapshotType(td).FullName;

            if (_origTypeRefs.TryGetValue(tr, out OriginalTypeSnapshot snap))
                return snap.FullName;

            string fullName = BuildOriginalFullName(tr);
            _origTypeRefs[tr] = new OriginalTypeSnapshot
            {
                Namespace = tr.Namespace ?? string.Empty,
                Name = tr.Name,
                FullName = fullName
            };
            return fullName;
        }

        private string BuildOriginalFullName(TypeReference tr)
        {
            if (tr.DeclaringType != null)
                return GetOriginalTypeFullName(tr.DeclaringType) + "/" + tr.Name;

            return string.IsNullOrEmpty(tr.Namespace) ? tr.Name : tr.Namespace + "." + tr.Name;
        }

        private string SnapshotMethod(MethodDefinition method)
        {
            if (_origMethodNames.TryGetValue(method, out string name))
                return name;

            SnapshotType(method.DeclaringType);
            name = method.Name;
            _origMethodNames[method] = name;
            _origMethodKeys[method] = new MethodKey(_origTypeKeys[method.DeclaringType], method);
            _origCanonicalMethods[method] = SeededNamer.FormatCanonicalMethod(
                GetOriginalTypeSnapshot(method.DeclaringType).FullName,
                name,
                method.GenericParameters.Count,
                method.Parameters,
                method.ReturnType,
                GetOriginalTypeFullName);
            return name;
        }

        private string GetOriginalCanonicalMethod(MethodDefinition method)
        {
            SnapshotMethod(method);
            return _origCanonicalMethods[method];
        }

        private (string Name, string CanonicalType) SnapshotField(FieldDefinition field)
        {
            if (_origFields.TryGetValue(field, out var snap))
                return snap;

            snap = (field.Name, SeededNamer.FormatCanonicalType(field.FieldType, GetOriginalTypeFullName));
            _origFields[field] = snap;
            return snap;
        }

        private (string Name, string CanonicalSig) SnapshotProperty(PropertyDefinition prop)
        {
            if (_origProps.TryGetValue(prop, out var snap))
                return snap;

            string paramSig = string.Join(",", prop.Parameters.Select(p => SeededNamer.FormatCanonicalType(p.ParameterType, GetOriginalTypeFullName)));
            string propType = SeededNamer.FormatCanonicalType(prop.PropertyType, GetOriginalTypeFullName);
            snap = (prop.Name, "(" + paramSig + "):" + propType);
            _origProps[prop] = snap;
            return snap;
        }

        private (string Name, string CanonicalType) SnapshotEvent(EventDefinition evt)
        {
            if (_origEvents.TryGetValue(evt, out var snap))
                return snap;

            snap = (evt.Name, SeededNamer.FormatCanonicalType(evt.EventType, GetOriginalTypeFullName));
            _origEvents[evt] = snap;
            return snap;
        }

        private TypeKey CreateOriginalTypeKey(string scope, TypeDefinition type)
        {
            SnapshotType(type);
            return _origTypeKeys[type];
        }

        private MethodKey CreateOriginalMethodKey(string scope, TypeDefinition type, MethodDefinition method)
        {
            SnapshotMethod(method);
            return _origMethodKeys[method];
        }

        private string ComputePlannedFullName(TypeDefinition type)
        {
            var plan = GetOrPlanType(type);
            string name = plan.Skipped ? GetOriginalTypeSnapshot(type).Name : plan.NewName;
            if (type.DeclaringType != null)
                return ComputePlannedFullName(type.DeclaringType) + "/" + name;

            string ns = plan.Skipped ? GetOriginalTypeSnapshot(type).Namespace : plan.NewNamespace;
            return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
        }

        // ---------------- Generic Substitution & Interface Matching ----------------

        private List<TypeReference> CollectAllInterfaces(TypeDefinition type, Dictionary<int, TypeReference> subst)
        {
            var results = new List<TypeReference>();
            var visited = new HashSet<string>(StringComparer.Ordinal);
            CollectAllInterfacesRecursive(type, subst, visited, results);
            return results;
        }

        private void CollectAllInterfacesRecursive(
            TypeDefinition type,
            Dictionary<int, TypeReference> subst,
            HashSet<string> visited,
            List<TypeReference> results)
        {
            foreach (InterfaceImplementation impl in type.Interfaces)
            {
                TypeReference ifaceRef = SubstituteType(impl.InterfaceType, subst);
                string key = SeededNamer.FormatCanonicalType(ifaceRef, GetOriginalTypeFullName);
                if (!visited.Add(key))
                    continue;

                results.Add(ifaceRef);
                TypeDefinition ifaceDef = ResolveTypeDefinition(ifaceRef);
                if (ifaceDef != null)
                    CollectAllInterfacesRecursive(ifaceDef, BuildTypeSubstitution(ifaceRef), visited, results);
            }
        }

        private static Dictionary<int, TypeReference> BuildTypeSubstitution(TypeReference typeRef)
        {
            var map = new Dictionary<int, TypeReference>();
            if (typeRef is GenericInstanceType git)
            {
                for (int i = 0; i < git.GenericArguments.Count; i++)
                    map[i] = git.GenericArguments[i];
            }

            return map;
        }

        private static TypeReference SubstituteType(
            TypeReference type,
            Dictionary<int, TypeReference> typeSubst,
            IGenericParameterProvider methodGenericOwner = null)
        {
            if (type == null)
                return null;

            if (type is GenericParameter gp)
            {
                if (gp.Type == GenericParameterType.Type && typeSubst.TryGetValue(gp.Position, out TypeReference mapped))
                    return mapped;

                if (gp.Type == GenericParameterType.Method && methodGenericOwner != null && gp.Position < methodGenericOwner.GenericParameters.Count)
                    return methodGenericOwner.GenericParameters[gp.Position];

                return type;
            }

            if (type is GenericInstanceType git)
            {
                var copy = new GenericInstanceType(git.ElementType);
                foreach (TypeReference ga in git.GenericArguments)
                    copy.GenericArguments.Add(SubstituteType(ga, typeSubst, methodGenericOwner));
                return copy;
            }

            if (type is ArrayType arr)
                return new ArrayType(SubstituteType(arr.ElementType, typeSubst, methodGenericOwner), arr.Rank);

            if (type is ByReferenceType byRef)
                return new ByReferenceType(SubstituteType(byRef.ElementType, typeSubst, methodGenericOwner));

            if (type is PointerType ptr)
                return new PointerType(SubstituteType(ptr.ElementType, typeSubst, methodGenericOwner));

            if (type is RequiredModifierType reqMod)
                return new RequiredModifierType(
                    SubstituteType(reqMod.ModifierType, typeSubst, methodGenericOwner),
                    SubstituteType(reqMod.ElementType, typeSubst, methodGenericOwner));

            if (type is OptionalModifierType optMod)
                return new OptionalModifierType(
                    SubstituteType(optMod.ModifierType, typeSubst, methodGenericOwner),
                    SubstituteType(optMod.ElementType, typeSubst, methodGenericOwner));

            return type;
        }

        private bool SignaturesMatch(
            MethodDefinition left,
            Dictionary<int, TypeReference> leftSubst,
            MethodDefinition right,
            Dictionary<int, TypeReference> rightSubst)
        {
            if (left.GenericParameters.Count != right.GenericParameters.Count)
                return false;

            if (left.Parameters.Count != right.Parameters.Count)
                return false;

            string leftRet = SeededNamer.FormatCanonicalType(SubstituteType(left.ReturnType, leftSubst), GetOriginalTypeFullName);
            string rightRet = SeededNamer.FormatCanonicalType(SubstituteType(right.ReturnType, rightSubst), GetOriginalTypeFullName);
            if (leftRet != rightRet)
                return false;

            for (int i = 0; i < left.Parameters.Count; i++)
            {
                string lp = SeededNamer.FormatCanonicalType(SubstituteType(left.Parameters[i].ParameterType, leftSubst), GetOriginalTypeFullName);
                string rp = SeededNamer.FormatCanonicalType(SubstituteType(right.Parameters[i].ParameterType, rightSubst), GetOriginalTypeFullName);
                if (lp != rp)
                    return false;
            }

            return true;
        }

        // ---------------- Resource & Metadata Stripping Helpers ----------------

        private void RemoveSkippedResources(List<Resource> resources, string origFullName, string skipReason)
        {
            for (int i = 0; i < resources.Count;)
            {
                Resource res = resources[i];
                if (Path.GetFileNameWithoutExtension(res.Name) == origFullName)
                {
                    resources.RemoveAt(i);
                    _mapping.AddResource(res.Name, ObfuscationStatus.Skipped, skipReason);
                }
                else
                {
                    i++;
                }
            }
        }

        private void RenameMatchingResources(List<Resource> resources, TypeDefinition type, string origFullName, string newFullName)
        {
            for (int i = 0; i < resources.Count;)
            {
                Resource res = resources[i];
                string resName = res.Name;
                if (Path.GetFileNameWithoutExtension(resName) == origFullName)
                {
                    if (type.IsResourcesType())
                    {
                        foreach (MethodDefinition method in type.Methods)
                        {
                            if (method.ReturnType.FullName != "System.Resources.ResourceManager" || !method.HasBody)
                                continue;

                            foreach (Instruction inst in method.Body.Instructions)
                            {
                                if (inst.OpCode == OpCodes.Ldstr && (string)inst.Operand == origFullName)
                                    inst.Operand = newFullName;
                            }
                        }
                    }

                    string suffix = resName.Substring(origFullName.Length);
                    string newResName = newFullName + suffix;
                    res.Name = newResName;
                    resources.RemoveAt(i);
                    _mapping.AddResource(resName, ObfuscationStatus.Renamed, newResName);
                }
                else
                {
                    i++;
                }
            }
        }

        private static void StripMetadataAttributes(Mono.Cecil.ICustomAttributeProvider provider)
        {
            if (provider == null || !provider.HasCustomAttributes)
                return;

            var attrs = provider.CustomAttributes;
            for (int i = attrs.Count - 1; i >= 0; i--)
            {
                if (StrippedMetadataAttributes.Contains(attrs[i].AttributeType.FullName))
                    attrs.RemoveAt(i);
            }
        }

        private static SeededAssemblyMetadata CaptureAssemblyMetadata(AssemblyDefinition assembly)
        {
            string GetAssemblyAttrString(string attrFullName)
            {
                var attr = assembly.CustomAttributes.FirstOrDefault(a => a.AttributeType.FullName == attrFullName);
                if (attr == null || attr.ConstructorArguments.Count < 1)
                    return string.Empty;
                return attr.ConstructorArguments[0].Value as string ?? string.Empty;
            }

            return new SeededAssemblyMetadata(
                assemblyName: assembly.Name.Name,
                assemblyFullName: assembly.Name.FullName,
                assemblyVersion: assembly.Name.Version?.ToString() ?? string.Empty,
                fileVersion: GetAssemblyAttrString("System.Reflection.AssemblyFileVersionAttribute"),
                informationalVersion: GetAssemblyAttrString("System.Reflection.AssemblyInformationalVersionAttribute"),
                title: GetAssemblyAttrString("System.Reflection.AssemblyTitleAttribute"),
                product: GetAssemblyAttrString("System.Reflection.AssemblyProductAttribute"),
                configuration: GetAssemblyAttrString("System.Reflection.AssemblyConfigurationAttribute"));
        }

        private void RecordAssemblyReferenceIfSeeded(AssemblyNameReference asmRef)
        {
            if (asmRef == null || _origAssemblyRefNames.ContainsKey(asmRef))
                return;

            if (IsSeededAssemblyName(asmRef.Name, asmRef.PublicKeyToken))
                _origAssemblyRefNames[asmRef] = asmRef.Name;
        }

        private void RenameAssemblyIdentity(AssemblyInfo info)
        {
            var assembly = info.Definition;
            var module = assembly.MainModule;

            // Update InternalsVisibleTo friend assembly names if they reference seeded assemblies.
            foreach (CustomAttribute ca in assembly.CustomAttributes)
            {
                if (ca.AttributeType.FullName != "System.Runtime.CompilerServices.InternalsVisibleToAttribute" ||
                    ca.ConstructorArguments.Count < 1 ||
                    !(ca.ConstructorArguments[0].Value is string friendVal))
                    continue;

                int comma = friendVal.IndexOf(',');
                string friendName = comma >= 0 ? friendVal.Substring(0, comma).Trim() : friendVal.Trim();
                if (IsSeededAssemblyName(friendName, null))
                {
                    string hashedFriend = _namer.HashAssemblyName(friendName);
                    string updated = comma >= 0 ? hashedFriend + friendVal.Substring(comma) : hashedFriend;
                    ca.ConstructorArguments[0] = new CustomAttributeArgument(ca.ConstructorArguments[0].Type, updated);
                }
            }

            // Rename seeded AssemblyNameReferences (both in MainModule.AssemblyReferences and TypeReference.Scope clones).
            foreach (AssemblyNameReference asmRef in module.AssemblyReferences)
                RecordAssemblyReferenceIfSeeded(asmRef);

            foreach (ExportedType exported in module.ExportedTypes)
            {
                if (exported.Scope is AssemblyNameReference expRef)
                    RecordAssemblyReferenceIfSeeded(expRef);
            }

            foreach (var kvp in _origAssemblyRefNames)
                kvp.Key.Name = _namer.HashAssemblyName(kvp.Value);

            // Rename this assembly and its main module identity (output filename on disk remains unchanged).
            string hashedSelf = _namer.HashAssemblyName(info.Name);
            string ext = Path.GetExtension(module.Name);
            assembly.Name.Name = hashedSelf;
            module.Name = hashedSelf + (string.IsNullOrEmpty(ext) ? ".dll" : ext);
        }

        private static MethodDefinition GetOrCreateStaticConstructor(TypeDefinition type, ModuleDefinition module)
        {
            MethodDefinition cctor = type.Methods.FirstOrDefault(m => m.IsConstructor && m.IsStatic);
            if (cctor != null && cctor.HasBody)
                return cctor;

            cctor = new MethodDefinition(
                ".cctor",
                MethodAttributes.Private | MethodAttributes.HideBySig | MethodAttributes.SpecialName |
                MethodAttributes.RTSpecialName | MethodAttributes.Static,
                module.TypeSystem.Void);
            cctor.Body = new MethodBody(cctor);
            cctor.Body.GetILProcessor().Emit(OpCodes.Ret);
            type.Methods.Add(cctor);
            return cctor;
        }

        private static FieldReference MakeSelfFieldReference(TypeDefinition declaringType, FieldDefinition field)
        {
            if (!declaringType.HasGenericParameters)
                return field;

            var git = new GenericInstanceType(declaringType);
            foreach (GenericParameter gp in declaringType.GenericParameters)
                git.GenericArguments.Add(gp);

            return new FieldReference(field.Name, field.FieldType, git);
        }

        private static string[] SplitPatterns(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return new string[0];

            return value.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => s.Length > 0)
                .ToArray();
        }
    }
}
