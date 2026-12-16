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
using System.Linq;
using System.Text;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Mono.Cecil.Rocks;
using Obfuscar.Helpers;

namespace Obfuscar
{
    /// <summary>
    /// Deterministic, seed-driven replacement for StringSqueeze and generator for the custom-attribute string decoder.
    /// Produces reproducible helper types, member names, and encrypted byte arrays without Guid.NewGuid().
    /// </summary>
    internal sealed class SeededStringSqueeze
    {
        private sealed class ChunkData
        {
            public int ChunkIndex { get; set; }
            public TypeDefinition NewType { get; set; }
            public TypeDefinition StructType { get; set; }
            public FieldDefinition DataConstantField { get; set; }
            public FieldDefinition DataField { get; set; }
            public FieldDefinition StringArrayField { get; set; }
            public MethodDefinition StringGetterMethodDefinition { get; set; }
            public int StringIndex { get; set; }
            public HashSet<string> UsedMethodNames { get; } = new HashSet<string>();
            public List<byte> DataBytes { get; } = new List<byte>();
        }

        private readonly AssemblyDefinition _library;
        private readonly SeededNamer _namer;
        private readonly List<ChunkData> _chunks = new List<ChunkData>();
        private readonly Dictionary<string, MethodDefinition> _methodByString = new Dictionary<string, MethodDefinition>();
        private ChunkData _currentChunk;
        private bool _initialized;

        private TypeReference _voidRef;
        private TypeReference _stringRef;
        private TypeReference _byteRef;
        private TypeReference _intRef;
        private TypeReference _objectRef;
        private TypeReference _valueTypeRef;
        private MethodReference _initializeArrayMethod;
        private TypeDefinition _encodingTypeDef;

        public SeededStringSqueeze(AssemblyDefinition library, SeededNamer namer)
        {
            _library = library;
            _namer = namer;
        }

        public List<TypeDefinition> InjectedTypes { get; } = new List<TypeDefinition>();

        private void Initialize()
        {
            if (_initialized)
                return;

            _initialized = true;
            var module = _library.MainModule;

            _voidRef = module.TypeSystem.Void;
            _stringRef = module.TypeSystem.String;
            _byteRef = module.TypeSystem.Byte;
            _intRef = module.TypeSystem.Int32;
            _objectRef = module.TypeSystem.Object;
            _valueTypeRef = new TypeReference("System", "ValueType", module, module.TypeSystem.CoreLibrary);

            _encodingTypeDef = new TypeReference("System.Text", "Encoding", module, module.TypeSystem.CoreLibrary).Resolve();
            if (_encodingTypeDef == null)
            {
                throw new ObfuscarException(
                    $"Failed to resolve System.Text.Encoding for '{_library.Name.Name}'. " +
                    "Ensure the target framework assemblies are reachable or specify ExtraFrameworkFolders.");
            }

            var runtimeHelpers = new TypeReference("System.Runtime.CompilerServices", "RuntimeHelpers",
                module, module.TypeSystem.CoreLibrary).Resolve();
            if (runtimeHelpers == null)
            {
                throw new ObfuscarException(
                    $"Failed to resolve System.Runtime.CompilerServices.RuntimeHelpers for '{_library.Name.Name}'.");
            }

            _initializeArrayMethod = module.ImportReference(
                runtimeHelpers.Methods.First(m => m.Name == "InitializeArray"));
        }

        private ChunkData GetOrCreateChunk()
        {
            if (_currentChunk != null && _currentChunk.StringIndex < 65_000)
                return _currentChunk;

            int chunkIndex = _chunks.Count;
            string asmName = _library.Name.Name;
            var module = _library.MainModule;

            var encodingGetUtf8 = module.ImportReference(
                _encodingTypeDef.Methods.First(m => m.Name == "get_UTF8"));
            var encodingGetString = module.ImportReference(
                _encodingTypeDef.Methods.First(m =>
                    m.FullName == "System.String System.Text.Encoding::GetString(System.Byte[],System.Int32,System.Int32)"));

            // Deterministic static helper class (NotPublic | Abstract | Sealed) so structural reflection ignores it.
            string helperNs = _namer.HashIdentifier("strns", asmName + ":" + chunkIndex);
            string helperName = _namer.HashIdentifier("strtype", asmName + ":" + chunkIndex);
            var newType = new TypeDefinition(
                helperNs,
                helperName,
                TypeAttributes.NotPublic | TypeAttributes.Abstract | TypeAttributes.Sealed |
                TypeAttributes.BeforeFieldInit | TypeAttributes.AutoClass | TypeAttributes.AnsiClass,
                _objectRef);

            // Nested RVA backing struct has empty namespace per ECMA-335.
            string structName = _namer.HashIdentifier("strstruct", asmName + ":" + chunkIndex);
            var structType = new TypeDefinition(
                string.Empty,
                structName,
                TypeAttributes.ExplicitLayout | TypeAttributes.AnsiClass | TypeAttributes.Sealed | TypeAttributes.NestedPrivate,
                _valueTypeRef);
            structType.PackingSize = 1;
            newType.NestedTypes.Add(structType);

            var dataConstantField = new FieldDefinition(
                _namer.HashIdentifier("strfield", chunkIndex + ":c"),
                FieldAttributes.HasFieldRVA | FieldAttributes.Private | FieldAttributes.Static | FieldAttributes.Assembly,
                structType);
            newType.Fields.Add(dataConstantField);

            var dataField = new FieldDefinition(
                _namer.HashIdentifier("strfield", chunkIndex + ":d"),
                FieldAttributes.Private | FieldAttributes.Static | FieldAttributes.Assembly,
                new ArrayType(_byteRef));
            newType.Fields.Add(dataField);

            var stringArrayField = new FieldDefinition(
                _namer.HashIdentifier("strfield", chunkIndex + ":s"),
                FieldAttributes.Private | FieldAttributes.Static | FieldAttributes.Assembly,
                new ArrayType(_stringRef));
            newType.Fields.Add(stringArrayField);

            var getterMethod = new MethodDefinition(
                _namer.HashIdentifier("strfield", chunkIndex + ":g"),
                MethodAttributes.Static | MethodAttributes.Private | MethodAttributes.HideBySig,
                _stringRef);
            getterMethod.Parameters.Add(new ParameterDefinition(_intRef));
            getterMethod.Parameters.Add(new ParameterDefinition(_intRef));
            getterMethod.Parameters.Add(new ParameterDefinition(_intRef));
            getterMethod.Body.InitLocals = true;
            getterMethod.Body.Variables.Add(new VariableDefinition(_stringRef));

            var il = getterMethod.Body.GetILProcessor();
            il.Emit(OpCodes.Call, encodingGetUtf8);
            il.Emit(OpCodes.Ldsfld, dataField);
            il.Emit(OpCodes.Ldarg_1);
            il.Emit(OpCodes.Ldarg_2);
            il.Emit(OpCodes.Callvirt, encodingGetString);
            il.Emit(OpCodes.Stloc_0);
            il.Emit(OpCodes.Ldsfld, stringArrayField);
            il.Emit(OpCodes.Ldarg_0);
            il.Emit(OpCodes.Ldloc_0);
            il.Emit(OpCodes.Stelem_Ref);
            il.Emit(OpCodes.Ldloc_0);
            il.Emit(OpCodes.Ret);
            newType.Methods.Add(getterMethod);

            var chunk = new ChunkData
            {
                ChunkIndex = chunkIndex,
                NewType = newType,
                StructType = structType,
                DataConstantField = dataConstantField,
                DataField = dataField,
                StringArrayField = stringArrayField,
                StringGetterMethodDefinition = getterMethod
            };

            _chunks.Add(chunk);
            _currentChunk = chunk;
            return chunk;
        }

        public void ProcessStrings(MethodDefinition method, AssemblyInfo info, Project project)
        {
            if (method.Body == null)
                return;

            if (method.DeclaringType.FullName != "<Module>" &&
                info.ShouldSkipStringHiding(new MethodKey(method), project.InheritMap, project.Settings.HideStrings))
                return;

            if (method.DeclaringType.FullName == "<Module>" && !project.Settings.HideStrings)
                return;

            bool hasLdstr = false;
            foreach (Instruction inst in method.Body.Instructions)
            {
                if (inst.OpCode == OpCodes.Ldstr)
                {
                    hasLdstr = true;
                    break;
                }
            }

            if (!hasLdstr)
                return;

            Initialize();

            method.Body.SimplifyMacros();
            ILProcessor worker = method.Body.GetILProcessor();
            var replacements = new Dictionary<Instruction, LdStrInstructionReplacement>();

            for (int index = 0; index < method.Body.Instructions.Count; index++)
            {
                Instruction instruction = method.Body.Instructions[index];
                if (instruction.OpCode != OpCodes.Ldstr)
                    continue;

                string str = (string)instruction.Operand;
                if (!_methodByString.TryGetValue(str, out MethodDefinition stringGetter))
                {
                    ChunkData chunk = GetOrCreateChunk();

                    // Seed getter method name from string content so unrelated strings do not alter its name.
                    string methodName = _namer.HashIdentifier("strmethod", chunk.ChunkIndex + ":" + str);
                    int disambig = 0;
                    while (!chunk.UsedMethodNames.Add(methodName))
                        methodName = _namer.HashIdentifier("strmethod", chunk.ChunkIndex + ":" + str + "#" + (++disambig));

                    byte[] stringBytes = Encoding.UTF8.GetBytes(str);
                    int start = chunk.DataBytes.Count;
                    chunk.DataBytes.AddRange(stringBytes);
                    int count = chunk.DataBytes.Count - start;

                    stringGetter = new MethodDefinition(
                        methodName,
                        MethodAttributes.Static | MethodAttributes.Assembly | MethodAttributes.HideBySig,
                        _stringRef);
                    stringGetter.Body = new MethodBody(stringGetter);
                    ILProcessor w = stringGetter.Body.GetILProcessor();

                    w.Emit(OpCodes.Ldsfld, chunk.StringArrayField);
                    w.Emit(OpCodes.Ldc_I4, chunk.StringIndex);
                    w.Emit(OpCodes.Ldelem_Ref);
                    w.Emit(OpCodes.Dup);
                    Instruction retInst = w.Create(OpCodes.Ret);
                    w.Emit(OpCodes.Brtrue_S, retInst);
                    w.Emit(OpCodes.Pop);
                    w.Emit(OpCodes.Ldc_I4, chunk.StringIndex);
                    w.Emit(OpCodes.Ldc_I4, start);
                    w.Emit(OpCodes.Ldc_I4, count);
                    w.Emit(OpCodes.Call, chunk.StringGetterMethodDefinition);
                    w.Append(retInst);

                    chunk.NewType.Methods.Add(stringGetter);
                    _methodByString.Add(str, stringGetter);
                    chunk.StringIndex++;
                }

                Instruction callInst = worker.Create(OpCodes.Call, stringGetter);
                replacements.Add(instruction, new LdStrInstructionReplacement(index, callInst));
            }

            worker.ReplaceAndFixReferences(method.Body, replacements);

            if (project.Settings.Optimize)
                method.Body.Optimize();
        }

        public void Squeeze()
        {
            if (!_initialized)
                return;

            string asmName = _library.Name.Name;
            foreach (ChunkData chunk in _chunks)
            {
                // Avoid zero-size RVA struct if every hidden literal was the empty string.
                int byteCount = chunk.DataBytes.Count;
                chunk.StructType.ClassSize = byteCount > 0 ? byteCount : 1;

                var (k0, k1, k2) = _namer.GetStringChunkXorKey(asmName, chunk.ChunkIndex);
                byte[] encrypted = new byte[byteCount > 0 ? byteCount : 1];
                for (int i = 0; i < byteCount; i++)
                {
                    encrypted[i] = (byte)(chunk.DataBytes[i] ^ (byte)((i * k1) + k2) ^ k0);
                }

                chunk.DataConstantField.InitialValue = encrypted;

                var cctor = new MethodDefinition(
                    ".cctor",
                    MethodAttributes.Static | MethodAttributes.Private | MethodAttributes.HideBySig |
                    MethodAttributes.SpecialName | MethodAttributes.RTSpecialName,
                    _voidRef);
                chunk.NewType.Methods.Add(cctor);
                cctor.Body = new MethodBody(cctor) { InitLocals = true };
                cctor.Body.Variables.Add(new VariableDefinition(_intRef));

                ILProcessor w = cctor.Body.GetILProcessor();
                w.Emit(OpCodes.Ldc_I4, chunk.StringIndex);
                w.Emit(OpCodes.Newarr, _stringRef);
                w.Emit(OpCodes.Stsfld, chunk.StringArrayField);

                w.Emit(OpCodes.Ldc_I4, encrypted.Length);
                w.Emit(OpCodes.Newarr, _byteRef);
                w.Emit(OpCodes.Dup);
                w.Emit(OpCodes.Ldtoken, chunk.DataConstantField);
                w.Emit(OpCodes.Call, _initializeArrayMethod);
                w.Emit(OpCodes.Stsfld, chunk.DataField);

                w.Emit(OpCodes.Ldc_I4_0);
                w.Emit(OpCodes.Stloc_0);

                Instruction checkLabel = w.Create(OpCodes.Ldloc_0);
                Instruction loopLabel = w.Create(OpCodes.Ldsfld, chunk.DataField);
                w.Emit(OpCodes.Br, checkLabel);

                w.Append(loopLabel);
                w.Emit(OpCodes.Ldloc_0);
                w.Emit(OpCodes.Ldsfld, chunk.DataField);
                w.Emit(OpCodes.Ldloc_0);
                w.Emit(OpCodes.Ldelem_U1);
                w.Emit(OpCodes.Ldloc_0);
                w.Emit(OpCodes.Ldc_I4, (int)k1);
                w.Emit(OpCodes.Mul);
                w.Emit(OpCodes.Ldc_I4, (int)k2);
                w.Emit(OpCodes.Add);
                w.Emit(OpCodes.Conv_U1);
                w.Emit(OpCodes.Xor);
                w.Emit(OpCodes.Ldc_I4, (int)k0);
                w.Emit(OpCodes.Xor);
                w.Emit(OpCodes.Conv_U1);
                w.Emit(OpCodes.Stelem_I1);

                w.Emit(OpCodes.Ldloc_0);
                w.Emit(OpCodes.Ldc_I4_1);
                w.Emit(OpCodes.Add);
                w.Emit(OpCodes.Stloc_0);

                w.Append(checkLabel);
                w.Emit(OpCodes.Ldsfld, chunk.DataField);
                w.Emit(OpCodes.Ldlen);
                w.Emit(OpCodes.Conv_I4);
                w.Emit(OpCodes.Blt, loopLabel);
                w.Emit(OpCodes.Ret);
                cctor.Body.OptimizeMacros();

                _library.MainModule.Types.Add(chunk.NewType);
                InjectedTypes.Add(chunk.NewType);
            }
        }

        /// <summary>
        /// Generates a deterministic static helper class inside the assembly that transparently decodes
        /// sentinel-prefixed custom-attribute string arguments at runtime.
        /// </summary>
        public static AttributeDecoderInfo EmitAttributeDecoder(AssemblyDefinition library, SeededNamer namer)
        {
            var module = library.MainModule;
            var voidRef = module.TypeSystem.Void;
            var stringRef = module.TypeSystem.String;
            var byteRef = module.TypeSystem.Byte;
            var intRef = module.TypeSystem.Int32;
            var objectRef = module.TypeSystem.Object;
            var stringArrayRef = new ArrayType(stringRef);
            var objectArrayRef = new ArrayType(objectRef);
            var valueTypeRef = new TypeReference("System", "ValueType", module, module.TypeSystem.CoreLibrary);

            var stringDef = module.TypeSystem.String.Resolve();
            var convertDef = new TypeReference("System", "Convert", module, module.TypeSystem.CoreLibrary).Resolve();
            var encodingDef = new TypeReference("System.Text", "Encoding", module, module.TypeSystem.CoreLibrary).Resolve();
            var runtimeHelpersDef = new TypeReference("System.Runtime.CompilerServices", "RuntimeHelpers",
                module, module.TypeSystem.CoreLibrary).Resolve();

            if (stringDef == null || convertDef == null || encodingDef == null || runtimeHelpersDef == null)
            {
                throw new ObfuscarException(
                    $"Failed to resolve core BCL types needed for custom-attribute string decoding in '{library.Name.Name}'.");
            }

            var getLength = module.ImportReference(stringDef.Methods.First(m => m.Name == "get_Length"));
            var getChars = module.ImportReference(stringDef.Methods.First(m => m.Name == "get_Chars"));
            var substring1 = module.ImportReference(stringDef.Methods.First(m =>
                m.Name == "Substring" && m.Parameters.Count == 1 && m.Parameters[0].ParameterType.FullName == "System.Int32"));
            var fromBase64 = module.ImportReference(convertDef.Methods.First(m =>
                m.Name == "FromBase64String" && m.Parameters.Count == 1));
            var getUtf8 = module.ImportReference(encodingDef.Methods.First(m => m.Name == "get_UTF8"));
            var getStringBytes = module.ImportReference(encodingDef.Methods.First(m =>
                m.Name == "GetString" && m.Parameters.Count == 1 && m.Parameters[0].ParameterType.FullName == "System.Byte[]"));
            var initArray = module.ImportReference(runtimeHelpersDef.Methods.First(m => m.Name == "InitializeArray"));

            string asmName = library.Name.Name;
            var decoderType = new TypeDefinition(
                namer.HashIdentifier("attrdec-ns", asmName),
                namer.HashIdentifier("attrdec-type", asmName),
                TypeAttributes.NotPublic | TypeAttributes.Abstract | TypeAttributes.Sealed |
                TypeAttributes.BeforeFieldInit | TypeAttributes.AutoClass | TypeAttributes.AnsiClass,
                objectRef);

            var keyStruct = new TypeDefinition(
                string.Empty,
                namer.HashIdentifier("attrdec-struct", asmName),
                TypeAttributes.ExplicitLayout | TypeAttributes.AnsiClass | TypeAttributes.Sealed | TypeAttributes.NestedPrivate,
                valueTypeRef);
            keyStruct.PackingSize = 1;
            keyStruct.ClassSize = 32;
            decoderType.NestedTypes.Add(keyStruct);

            var keyRvaField = new FieldDefinition(
                namer.HashIdentifier("attrdec-rva", asmName),
                FieldAttributes.HasFieldRVA | FieldAttributes.Private | FieldAttributes.Static,
                keyStruct);
            keyRvaField.InitialValue = (byte[])namer.AttributeStringKey.Clone();
            decoderType.Fields.Add(keyRvaField);

            var keyField = new FieldDefinition(
                namer.HashIdentifier("attrdec-key", asmName),
                FieldAttributes.Private | FieldAttributes.Static,
                new ArrayType(byteRef));
            decoderType.Fields.Add(keyField);

            // .cctor initializes 32-byte key array from RVA struct.
            var cctor = new MethodDefinition(
                ".cctor",
                MethodAttributes.Static | MethodAttributes.Private | MethodAttributes.HideBySig |
                MethodAttributes.SpecialName | MethodAttributes.RTSpecialName,
                voidRef);
            cctor.Body = new MethodBody(cctor);
            var cw = cctor.Body.GetILProcessor();
            cw.Emit(OpCodes.Ldc_I4, 32);
            cw.Emit(OpCodes.Newarr, byteRef);
            cw.Emit(OpCodes.Dup);
            cw.Emit(OpCodes.Ldtoken, keyRvaField);
            cw.Emit(OpCodes.Call, initArray);
            cw.Emit(OpCodes.Stsfld, keyField);
            cw.Emit(OpCodes.Ret);
            decoderType.Methods.Add(cctor);

            // Decode(string)
            var decodeString = new MethodDefinition(
                namer.HashIdentifier("attrdec-str", asmName),
                MethodAttributes.Static | MethodAttributes.Assembly | MethodAttributes.HideBySig,
                stringRef);
            decodeString.Parameters.Add(new ParameterDefinition(stringRef));
            decodeString.Body = new MethodBody(decodeString) { InitLocals = true };
            decodeString.Body.Variables.Add(new VariableDefinition(new ArrayType(byteRef))); // loc.0: bytes
            decodeString.Body.Variables.Add(new VariableDefinition(intRef));                 // loc.1: i

            var sw = decodeString.Body.GetILProcessor();
            Instruction retOrig = sw.Create(OpCodes.Ldarg_0);

            sw.Emit(OpCodes.Ldarg_0);
            sw.Emit(OpCodes.Brfalse, retOrig);

            sw.Emit(OpCodes.Ldarg_0);
            sw.Emit(OpCodes.Callvirt, getLength);
            sw.Emit(OpCodes.Ldc_I4_2);
            sw.Emit(OpCodes.Blt, retOrig);

            sw.Emit(OpCodes.Ldarg_0);
            sw.Emit(OpCodes.Ldc_I4_0);
            sw.Emit(OpCodes.Callvirt, getChars);
            sw.Emit(OpCodes.Ldc_I4, (int)namer.AttributeSentinel0);
            sw.Emit(OpCodes.Bne_Un, retOrig);

            sw.Emit(OpCodes.Ldarg_0);
            sw.Emit(OpCodes.Ldc_I4_1);
            sw.Emit(OpCodes.Callvirt, getChars);
            sw.Emit(OpCodes.Ldc_I4, (int)namer.AttributeSentinel1);
            sw.Emit(OpCodes.Bne_Un, retOrig);

            sw.Emit(OpCodes.Ldarg_0);
            sw.Emit(OpCodes.Ldc_I4_2);
            sw.Emit(OpCodes.Callvirt, substring1);
            sw.Emit(OpCodes.Call, fromBase64);
            sw.Emit(OpCodes.Stloc_0);

            sw.Emit(OpCodes.Ldc_I4_0);
            sw.Emit(OpCodes.Stloc_1);
            Instruction checkLbl = sw.Create(OpCodes.Ldloc_1);
            Instruction loopLbl = sw.Create(OpCodes.Ldloc_0);
            sw.Emit(OpCodes.Br, checkLbl);

            sw.Append(loopLbl);
            sw.Emit(OpCodes.Ldloc_1);
            sw.Emit(OpCodes.Ldloc_0);
            sw.Emit(OpCodes.Ldloc_1);
            sw.Emit(OpCodes.Ldelem_U1);
            sw.Emit(OpCodes.Ldsfld, keyField);
            sw.Emit(OpCodes.Ldloc_1);
            sw.Emit(OpCodes.Ldc_I4, 31);
            sw.Emit(OpCodes.And);
            sw.Emit(OpCodes.Ldelem_U1);
            sw.Emit(OpCodes.Xor);
            sw.Emit(OpCodes.Ldloc_1);
            sw.Emit(OpCodes.Ldc_I4, 31);
            sw.Emit(OpCodes.Mul);
            sw.Emit(OpCodes.Ldc_I4, 17);
            sw.Emit(OpCodes.Add);
            sw.Emit(OpCodes.Conv_U1);
            sw.Emit(OpCodes.Xor);
            sw.Emit(OpCodes.Conv_U1);
            sw.Emit(OpCodes.Stelem_I1);

            sw.Emit(OpCodes.Ldloc_1);
            sw.Emit(OpCodes.Ldc_I4_1);
            sw.Emit(OpCodes.Add);
            sw.Emit(OpCodes.Stloc_1);

            sw.Append(checkLbl);
            sw.Emit(OpCodes.Ldloc_0);
            sw.Emit(OpCodes.Ldlen);
            sw.Emit(OpCodes.Conv_I4);
            sw.Emit(OpCodes.Blt, loopLbl);

            sw.Emit(OpCodes.Call, getUtf8);
            sw.Emit(OpCodes.Ldloc_0);
            sw.Emit(OpCodes.Callvirt, getStringBytes);
            sw.Emit(OpCodes.Ret);

            sw.Append(retOrig);
            sw.Emit(OpCodes.Ret);
            decodeString.Body.OptimizeMacros();
            decoderType.Methods.Add(decodeString);

            // DecodeArray(string[])
            var decodeStringArray = EmitArrayDecoderMethod(
                namer.HashIdentifier("attrdec-strarr", asmName),
                stringArrayRef,
                intRef,
                decodeString);
            decoderType.Methods.Add(decodeStringArray);

            // DecodeObject(object) and DecodeObjectArray(object[])
            var decodeObject = new MethodDefinition(
                namer.HashIdentifier("attrdec-obj", asmName),
                MethodAttributes.Static | MethodAttributes.Assembly | MethodAttributes.HideBySig,
                objectRef);
            decodeObject.Parameters.Add(new ParameterDefinition(objectRef));
            decoderType.Methods.Add(decodeObject);

            var decodeObjectArray = EmitArrayDecoderMethod(
                namer.HashIdentifier("attrdec-objarr", asmName),
                objectArrayRef,
                intRef,
                decodeObject);
            decoderType.Methods.Add(decodeObjectArray);

            // Populate DecodeObject body now that DecodeObjectArray exists.
            decodeObject.Body = new MethodBody(decodeObject) { InitLocals = true };
            decodeObject.Body.Variables.Add(new VariableDefinition(stringRef));      // loc.0
            decodeObject.Body.Variables.Add(new VariableDefinition(stringArrayRef)); // loc.1
            var ow = decodeObject.Body.GetILProcessor();

            Instruction tryStrArr = ow.Create(OpCodes.Ldarg_0);
            Instruction tryObjArr = ow.Create(OpCodes.Ldarg_0);
            Instruction retOrigObj = ow.Create(OpCodes.Ldarg_0);

            ow.Emit(OpCodes.Ldarg_0);
            ow.Emit(OpCodes.Isinst, stringRef);
            ow.Emit(OpCodes.Stloc_0);
            ow.Emit(OpCodes.Ldloc_0);
            ow.Emit(OpCodes.Brfalse, tryStrArr);
            ow.Emit(OpCodes.Ldloc_0);
            ow.Emit(OpCodes.Call, decodeString);
            ow.Emit(OpCodes.Ret);

            ow.Append(tryStrArr);
            ow.Emit(OpCodes.Isinst, stringArrayRef);
            ow.Emit(OpCodes.Stloc_1);
            ow.Emit(OpCodes.Ldloc_1);
            ow.Emit(OpCodes.Brfalse, tryObjArr);
            ow.Emit(OpCodes.Ldloc_1);
            ow.Emit(OpCodes.Call, decodeStringArray);
            ow.Emit(OpCodes.Ret);

            ow.Append(tryObjArr);
            ow.Emit(OpCodes.Isinst, objectArrayRef);
            ow.Emit(OpCodes.Brfalse, retOrigObj);
            ow.Emit(OpCodes.Ldarg_0);
            ow.Emit(OpCodes.Castclass, objectArrayRef);
            ow.Emit(OpCodes.Call, decodeObjectArray);
            ow.Emit(OpCodes.Ret);

            ow.Append(retOrigObj);
            ow.Emit(OpCodes.Ret);
            decodeObject.Body.OptimizeMacros();

            module.Types.Add(decoderType);
            return new AttributeDecoderInfo(decoderType, decodeString, decodeStringArray, decodeObject, decodeObjectArray);
        }

        private static MethodDefinition EmitArrayDecoderMethod(
            string methodName,
            ArrayType arrayType,
            TypeReference intRef,
            MethodDefinition elementDecoder)
        {
            var method = new MethodDefinition(
                methodName,
                MethodAttributes.Static | MethodAttributes.Assembly | MethodAttributes.HideBySig,
                arrayType);
            method.Parameters.Add(new ParameterDefinition(arrayType));
            method.Body = new MethodBody(method) { InitLocals = true };
            method.Body.Variables.Add(new VariableDefinition(intRef));

            var w = method.Body.GetILProcessor();
            Instruction retInst = w.Create(OpCodes.Ldarg_0);
            Instruction checkLbl = w.Create(OpCodes.Ldloc_0);
            Instruction loopLbl = w.Create(OpCodes.Ldarg_0);

            w.Emit(OpCodes.Ldarg_0);
            w.Emit(OpCodes.Brfalse, retInst);
            w.Emit(OpCodes.Ldc_I4_0);
            w.Emit(OpCodes.Stloc_0);
            w.Emit(OpCodes.Br, checkLbl);

            w.Append(loopLbl);
            w.Emit(OpCodes.Ldloc_0);
            w.Emit(OpCodes.Ldarg_0);
            w.Emit(OpCodes.Ldloc_0);
            w.Emit(OpCodes.Ldelem_Ref);
            w.Emit(OpCodes.Call, elementDecoder);
            w.Emit(OpCodes.Stelem_Ref);
            w.Emit(OpCodes.Ldloc_0);
            w.Emit(OpCodes.Ldc_I4_1);
            w.Emit(OpCodes.Add);
            w.Emit(OpCodes.Stloc_0);

            w.Append(checkLbl);
            w.Emit(OpCodes.Ldarg_0);
            w.Emit(OpCodes.Ldlen);
            w.Emit(OpCodes.Conv_I4);
            w.Emit(OpCodes.Blt, loopLbl);

            w.Append(retInst);
            w.Emit(OpCodes.Ret);
            method.Body.OptimizeMacros();
            return method;
        }
    }

    internal sealed class AttributeDecoderInfo
    {
        public AttributeDecoderInfo(
            TypeDefinition decoderType,
            MethodDefinition decodeString,
            MethodDefinition decodeStringArray,
            MethodDefinition decodeObject,
            MethodDefinition decodeObjectArray)
        {
            DecoderType = decoderType;
            DecodeString = decodeString;
            DecodeStringArray = decodeStringArray;
            DecodeObject = decodeObject;
            DecodeObjectArray = decodeObjectArray;
        }

        public TypeDefinition DecoderType { get; }
        public MethodDefinition DecodeString { get; }
        public MethodDefinition DecodeStringArray { get; }
        public MethodDefinition DecodeObject { get; }
        public MethodDefinition DecodeObjectArray { get; }
    }
}
