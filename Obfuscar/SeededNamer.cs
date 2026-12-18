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
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Mono.Cecil;

namespace Obfuscar
{
    /// <summary>
    /// Generates deterministic, keyed-hash names from a secret seed and original canonical symbol names.
    /// </summary>
    internal sealed class SeededNamer
    {
        private const string DefaultChars = "AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz";
        private const double TargetEntropyBits = 96.0;

        private readonly byte[] _seedBytes;
        private readonly string _alphabet;
        private readonly int _nameLength;
        private readonly bool _usePseudowords;
        private readonly byte[] _attrKey;
        private readonly char _attrSentinel0;
        private readonly char _attrSentinel1;

        public SeededNamer(Settings settings)
        {
            if (settings == null)
                throw new ArgumentNullException(nameof(settings));
            if (string.IsNullOrEmpty(settings.Seed))
                throw new ArgumentException("Seed must be non-empty.", nameof(settings));

            _seedBytes = Encoding.UTF8.GetBytes(settings.Seed);
            _alphabet = DetermineAlphabet(settings);
            if (_alphabet.Length < 2)
                throw new ObfuscarException("Alphabet for seeded naming must contain at least 2 characters.");

            _nameLength = (int)Math.Ceiling(TargetEntropyBits / Math.Log(_alphabet.Length, 2.0));
            _usePseudowords = settings.UsePseudowordNames;
            if (!settings.UsePseudowordNames
                && !string.Equals(settings.NameStyle, "hash", StringComparison.OrdinalIgnoreCase))
            {
                throw new ObfuscarException($"Unknown NameStyle '{settings.NameStyle}': expected 'hash' or 'pseudowords'.");
            }

            // Derive deterministic custom-attribute string encryption key and sentinel prefix.
            _attrKey = ComputeHmac("attrstr-key", "v1");
            byte[] sentinelBytes = ComputeHmac("attrstr-sentinel", "v1");
            _attrSentinel0 = (char)(0xE000 + (((sentinelBytes[0] << 8) | sentinelBytes[1]) & 0x07FF));
            _attrSentinel1 = (char)(0xE800 + (((sentinelBytes[2] << 8) | sentinelBytes[3]) & 0x07FF));
        }

        public byte[] AttributeStringKey => _attrKey;
        public char AttributeSentinel0 => _attrSentinel0;
        public char AttributeSentinel1 => _attrSentinel1;

        private string DetermineAlphabet(Settings settings)
        {
            if (!string.IsNullOrWhiteSpace(settings.CustomChars))
                return settings.CustomChars;

            if (settings.UseUnicodeNames)
                return NameMaker.UniqueChars;

            if (settings.UseKoreanNames)
                return BuildDeterministicKoreanAlphabet();

            return DefaultChars;
        }

        // Deterministically derives a Hangul alphabet from the seed instead of NameMaker's Random().
        private string BuildDeterministicKoreanAlphabet()
        {
            byte[] startHash = ComputeHmac("korean-start", "v1");
            uint raw = BitConverter.ToUInt32(startHash, 0);
            int startPoint = 0xAC00 + (int)(raw % (0xD5D0 - 0xAC00));
            var chars = new char[128];
            for (int i = 0; i < 128; i++)
                chars[i] = (char)(startPoint + i);

            // Deterministic Fisher-Yates shuffle keyed by seed.
            for (int n = chars.Length - 1; n > 0; n--)
            {
                byte[] stepHash = ComputeHmac("korean-shuffle", n.ToString());
                int k = (int)(BitConverter.ToUInt32(stepHash, 0) % (uint)(n + 1));
                (chars[n], chars[k]) = (chars[k], chars[n]);
            }

            return new string(chars);
        }

        public byte[] ComputeHmac(string domain, string canonicalInput)
        {
            using (var hmac = new HMACSHA256(_seedBytes))
            {
                byte[] payload = Encoding.UTF8.GetBytes(domain + "\0" + canonicalInput);
                return hmac.ComputeHash(payload);
            }
        }

        public string HashIdentifier(string domain, string canonicalInput)
        {
            byte[] hash = ComputeHmac(domain, canonicalInput);

            // Convert first 16 bytes (128 bits) as an unsigned BigInteger into the target alphabet.
            byte[] unsignedBytes = new byte[17];
            Buffer.BlockCopy(hash, 0, unsignedBytes, 0, 16);
            BigInteger value = new BigInteger(unsignedBytes);

            return _usePseudowords
                ? ToPseudoword(value, domain)
                : ToAlphabet(value, _alphabet, _nameLength);
        }

        private static string ToAlphabet(BigInteger value, string alphabet, int length)
        {
            int baseLen = alphabet.Length;
            char[] result = new char[length];
            for (int i = 0; i < length; i++)
            {
                value = BigInteger.DivRem(value, baseLen, out BigInteger rem);
                result[i] = alphabet[(int)rem];
            }

            return new string(result);
        }

        // Pronounceable syllables: onset + vowel + optional coda. Every syllable starts with a consonant, so a
        // name can never start with a digit or collide with a framework type name that starts with a vowel.
        // Plain letters and open syllables are weighted up; clusters only follow an open syllable.
        private static readonly string[] SyllableSimpleOnsets =
        {
            "b", "c", "d", "f", "g", "h", "k", "l", "m", "n", "p", "r", "s", "t", "v", "z",
        };

        private static readonly string[] SyllableClusterOnsets =
        {
            "br", "cr", "dr", "fr", "gr", "pr", "tr", "bl", "cl", "fl", "gl", "pl", "sl", "sw", "sh", "ch", "th", "st", "sp",
        };

        private static readonly string[] SyllableVowels =
        {
            "a", "a", "a", "a", "e", "e", "e", "e", "i", "i", "i", "i", "o", "o", "o", "o", "u", "u", "u", "ai", "ea", "ou", "ie", "oo",
        };

        private static readonly string[] SyllableCodas =
        {
            "", "", "", "", "", "", "", "", "", "n", "r", "l", "s", "t", "d", "m", "k", "ng", "ck",
        };

        private const int ClusterOnsetPercent = 35;

        // Syllable counts per kind of symbol. Members need about 40 bits to stay unique inside a type, which is
        // three syllables; namespaces are shared by few names and can be shorter.
        private static readonly Dictionary<string, int[]> SyllableCounts = new Dictionary<string, int[]>
        {
            { "ns", new[] { 2, 3 } },
            { "asm", new[] { 3, 4 } },
            { "type", new[] { 3, 4 } },
            { "method", new[] { 2, 4 } },
            { "fwd", new[] { 3, 4 } },
        };

        // Lower-case first letter for things that are lower-case in ordinary C# code.
        private static readonly HashSet<string> LowerCaseDomains = new HashSet<string>
        {
            "field", "prop", "event", "param", "tparam", "mparam",
        };

        // Object members and C# keywords that a renamed symbol must never be called.
        private static readonly HashSet<string> ReservedNames = new HashSet<string>(StringComparer.Ordinal)
        {
            "ToString", "Equals", "GetHashCode", "Finalize", "GetType", "MemberwiseClone", "Dispose", "Close",
            "GetTypeCode",
            "abstract", "as", "base", "bool", "break", "byte", "case", "catch", "char", "checked", "class", "const",
            "continue", "decimal", "default", "delegate", "do", "double", "else", "enum", "event", "explicit",
            "extern", "false", "finally", "fixed", "float", "for", "foreach", "goto", "if", "implicit", "in", "int",
            "interface", "internal", "is", "lock", "long", "namespace", "new", "null", "object", "operator", "out",
            "override", "params", "private", "protected", "public", "readonly", "ref", "return", "sbyte", "sealed",
            "short", "sizeof", "stackalloc", "static", "string", "struct", "switch", "this", "throw", "true", "try",
            "typeof", "uint", "ulong", "unchecked", "unsafe", "ushort", "using", "virtual", "void", "volatile", "while",
            "add", "alias", "and", "ascending", "async", "await", "by", "descending", "dynamic", "equals", "from", "get",
            "global", "group", "into", "join", "let", "nameof", "not", "notnull", "on", "or", "orderby", "partial",
            "record", "remove", "select", "set", "unmanaged", "value", "var", "when", "where", "with", "yield",
        };

        private static string ToPseudoword(BigInteger value, string domain)
        {
            int[] range;
            if (!SyllableCounts.TryGetValue(domain, out range))
            {
                range = new[] { 3, 4 };
            }

            var builder = new StringBuilder();
            value = BigInteger.DivRem(value, range[1] - range[0] + 1, out BigInteger syllableRem);
            int syllables = range[0] + (int)syllableRem;
            bool closed = false;
            for (int i = 0; i < syllables; i++)
            {
                // A consonant cluster after a closed syllable reads as a run of consonants, so keep those simple.
                bool cluster = !closed;
                if (cluster)
                {
                    value = BigInteger.DivRem(value, 100, out BigInteger clusterRoll);
                    cluster = (int)clusterRoll < ClusterOnsetPercent;
                }

                builder.Append(Pick(ref value, cluster ? SyllableClusterOnsets : SyllableSimpleOnsets));
                builder.Append(Pick(ref value, SyllableVowels));
                string coda = Pick(ref value, SyllableCodas);
                builder.Append(coda);
                closed = coda.Length > 0;
            }

            string word = builder.ToString();
            if (ReservedNames.Contains(word) || ReservedNames.Contains(char.ToUpperInvariant(word[0]) + word.Substring(1)))
            {
                // Keep the name unique and deterministic without ever landing on a reserved word.
                word += "el";
            }

            if (!LowerCaseDomains.Contains(domain))
            {
                word = char.ToUpperInvariant(word[0]) + word.Substring(1);
            }

            return word;
        }

        private static string Pick(ref BigInteger value, string[] choices)
        {
            value = BigInteger.DivRem(value, choices.Length, out BigInteger rem);
            return choices[(int)rem];
        }

        public string HashNamespace(string originalNamespace)
        {
            if (string.IsNullOrEmpty(originalNamespace))
                return string.Empty;

            return HashIdentifier("ns", originalNamespace);
        }

        public string HashAssemblyName(string originalAssemblyName)
        {
            return HashIdentifier("asm", originalAssemblyName);
        }

        public string HashTypeName(string originalFullName, string originalSimpleName)
        {
            string aritySuffix = ExtractGenericAritySuffix(originalSimpleName);
            return HashIdentifier("type", originalFullName) + aritySuffix;
        }

        public string HashFieldName(string originalDeclaringTypeFullName, string originalFieldName, string canonicalFieldType)
        {
            return HashIdentifier("field", originalDeclaringTypeFullName + "::" + originalFieldName + ":" + canonicalFieldType);
        }

        public string HashPropertyName(string originalDeclaringTypeFullName, string originalPropertyName, string canonicalPropertySig)
        {
            return HashIdentifier("prop", originalDeclaringTypeFullName + "::" + originalPropertyName + ":" + canonicalPropertySig);
        }

        public string HashEventName(string originalDeclaringTypeFullName, string originalEventName, string canonicalEventType)
        {
            return HashIdentifier("event", originalDeclaringTypeFullName + "::" + originalEventName + ":" + canonicalEventType);
        }

        public string HashMethodName(string canonicalMethodKey)
        {
            return HashIdentifier("method", canonicalMethodKey);
        }

        public string HashParameterName(string canonicalMethodKey, int paramIndex, string originalParamName)
        {
            return HashIdentifier("param", canonicalMethodKey + "#" + paramIndex + ":" + originalParamName);
        }

        public string HashTypeGenericParamName(string originalTypeFullName, int position, string originalParamName)
        {
            return HashIdentifier("tparam", originalTypeFullName + "!" + position + ":" + originalParamName);
        }

        public string HashMethodGenericParamName(string canonicalMethodKey, int position, string originalParamName)
        {
            return HashIdentifier("mparam", canonicalMethodKey + "!!" + position + ":" + originalParamName);
        }

        public string HashForwarderMethodName(string originalTypeFullName, string canonicalInterfaceMethodKey)
        {
            return HashIdentifier("fwd", originalTypeFullName + "::" + canonicalInterfaceMethodKey);
        }

        public uint GetDeterministicTimestamp(string assemblyName)
        {
            byte[] hash = ComputeHmac("pe-timestamp", assemblyName ?? string.Empty);
            // Keep top bit clear so PE timestamp stays in standard signed 32-bit Unix range.
            return BitConverter.ToUInt32(hash, 0) & 0x7FFFFFFFu;
        }

        public (byte k0, byte k1, byte k2) GetStringChunkXorKey(string assemblyName, int chunkIndex)
        {
            byte[] hash = ComputeHmac("strkey", (assemblyName ?? string.Empty) + ":" + chunkIndex);
            byte k0 = hash[0];
            byte k1 = (byte)(hash[1] | 1); // Odd multiplier ensures full 256-byte period.
            byte k2 = hash[2];
            return (k0, k1, k2);
        }

        // Encodes a custom-attribute string argument with a seeded sentinel + XOR + Base64.
        public string EncodeAttributeString(string plainText)
        {
            if (plainText == null)
                return null;

            byte[] utf8 = Encoding.UTF8.GetBytes(plainText);
            for (int i = 0; i < utf8.Length; i++)
            {
                utf8[i] = (byte)(utf8[i] ^ _attrKey[i & 31] ^ (byte)(i * 31 + 17));
            }

            return new string(new[] { _attrSentinel0, _attrSentinel1 }) + Convert.ToBase64String(utf8);
        }

        public static string ExtractGenericAritySuffix(string typeName)
        {
            if (string.IsNullOrEmpty(typeName))
                return string.Empty;

            int tick = typeName.LastIndexOf('`');
            if (tick < 0 || tick == typeName.Length - 1)
                return string.Empty;

            for (int i = tick + 1; i < typeName.Length; i++)
            {
                if (typeName[i] < '0' || typeName[i] > '9')
                    return string.Empty;
            }

            return typeName.Substring(tick);
        }

        /// <summary>
        /// Formats a TypeReference into an assembly-independent canonical string using positional generic markers (!0 / !!0)
        /// so TypeDefinitions and cross-assembly TypeReferences produce identical signatures.
        /// </summary>
        public static string FormatCanonicalType(TypeReference type, Func<TypeReference, string> getOriginalFullName)
        {
            if (type == null)
                return string.Empty;

            if (type is GenericParameter gp)
                return (gp.Type == GenericParameterType.Method ? "!!" : "!") + gp.Position;

            if (type is ByReferenceType byRef)
                return FormatCanonicalType(byRef.ElementType, getOriginalFullName) + "&";

            if (type is PointerType ptr)
                return FormatCanonicalType(ptr.ElementType, getOriginalFullName) + "*";

            if (type is ArrayType arr)
            {
                string dims = arr.Rank > 1 ? new string(',', arr.Rank - 1) : string.Empty;
                return FormatCanonicalType(arr.ElementType, getOriginalFullName) + "[" + dims + "]";
            }

            if (type is GenericInstanceType git)
            {
                var sb = new StringBuilder();
                sb.Append(FormatCanonicalType(git.ElementType, getOriginalFullName));
                sb.Append('<');
                for (int i = 0; i < git.GenericArguments.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append(FormatCanonicalType(git.GenericArguments[i], getOriginalFullName));
                }
                sb.Append('>');
                return sb.ToString();
            }

            if (type is RequiredModifierType reqMod)
            {
                return FormatCanonicalType(reqMod.ElementType, getOriginalFullName) +
                       " modreq(" + FormatCanonicalType(reqMod.ModifierType, getOriginalFullName) + ")";
            }

            if (type is OptionalModifierType optMod)
            {
                return FormatCanonicalType(optMod.ElementType, getOriginalFullName) +
                       " modopt(" + FormatCanonicalType(optMod.ModifierType, getOriginalFullName) + ")";
            }

            if (type is FunctionPointerType fnPtr)
            {
                var sb = new StringBuilder("fnptr(");
                for (int i = 0; i < fnPtr.Parameters.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append(FormatCanonicalType(fnPtr.Parameters[i].ParameterType, getOriginalFullName));
                }
                sb.Append("):");
                sb.Append(FormatCanonicalType(fnPtr.ReturnType, getOriginalFullName));
                return sb.ToString();
            }

            if (type is TypeSpecification spec)
                return FormatCanonicalType(spec.ElementType, getOriginalFullName);

            return getOriginalFullName(type);
        }

        public static string FormatCanonicalMethod(
            string originalDeclaringTypeFullName,
            string originalMethodName,
            int genericParamCount,
            IList<ParameterDefinition> parameters,
            TypeReference returnType,
            Func<TypeReference, string> getOriginalFullName)
        {
            var sb = new StringBuilder();
            sb.Append(originalDeclaringTypeFullName);
            sb.Append("::");
            sb.Append(originalMethodName);
            if (genericParamCount > 0)
            {
                sb.Append('`');
                sb.Append(genericParamCount);
            }
            sb.Append('(');
            for (int i = 0; i < parameters.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(FormatCanonicalType(parameters[i].ParameterType, getOriginalFullName));
            }
            sb.Append("):");
            sb.Append(FormatCanonicalType(returnType, getOriginalFullName));
            return sb.ToString();
        }
    }
}
