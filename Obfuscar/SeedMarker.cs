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
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Mono.Cecil;

namespace Obfuscar
{
    /// <summary>
    /// Original assembly identity and version metadata recovered by decrypting a seeded assembly's marker resource.
    /// </summary>
    public sealed class SeededAssemblyMetadata
    {
        public SeededAssemblyMetadata(
            string assemblyName,
            string assemblyFullName,
            string assemblyVersion,
            string fileVersion,
            string informationalVersion,
            string title,
            string product,
            string configuration,
            IReadOnlyList<SeededNameEntry> renamedMembers = null)
        {
            AssemblyName = assemblyName ?? string.Empty;
            AssemblyFullName = assemblyFullName ?? string.Empty;
            AssemblyVersion = assemblyVersion ?? string.Empty;
            FileVersion = fileVersion ?? string.Empty;
            InformationalVersion = informationalVersion ?? string.Empty;
            Title = title ?? string.Empty;
            Product = product ?? string.Empty;
            Configuration = configuration ?? string.Empty;
            RenamedMembers = renamedMembers ?? Array.Empty<SeededNameEntry>();
        }

        public string AssemblyName { get; }
        public string AssemblyFullName { get; }
        public string AssemblyVersion { get; }
        public string FileVersion { get; }
        public string InformationalVersion { get; }
        public string Title { get; }
        public string Product { get; }
        public string Configuration { get; }

        /// <summary>
        /// Original names of renamed fields and properties, so consumers that bind by name (for example
        /// reflection based JSON) can restore them at runtime.
        /// </summary>
        public IReadOnlyList<SeededNameEntry> RenamedMembers { get; }
    }

    /// <summary>
    /// One renamed field or property: the obfuscated type and member names, and the original member name.
    /// </summary>
    public sealed class SeededNameEntry
    {
        public SeededNameEntry(string renamedTypeName, string renamedMemberName, string originalName)
        {
            RenamedTypeName = renamedTypeName ?? string.Empty;
            RenamedMemberName = renamedMemberName ?? string.Empty;
            OriginalName = originalName ?? string.Empty;
        }

        public string RenamedTypeName { get; }
        public string RenamedMemberName { get; }
        public string OriginalName { get; }
    }

    /// <summary>
    /// Embeds, verifies, and decrypts a non-reversible seed commitment marker and authenticated
    /// encrypted assembly identity/version metadata envelope in obfuscated assemblies.
    /// </summary>
    public static class SeedMarker
    {
        private const string NameDomain = "obfuscar:seed-marker:name";
        private const string TokenDomain = "obfuscar:seed-marker:token";
        private const string EncKeyDomain = "obfuscar:seed-marker:enc-key";
        private const string MacKeyDomain = "obfuscar:seed-marker:mac-key";
        private const byte PayloadFormatVersion = 2;
        private const byte MetadataOnlyFormatVersion = 1;
        private const int TokenLength = 32;
        private const int IvLength = 16;
        private const int MacLength = 32;
        private const int MinBlockLength = 16;

        /// <summary>
        /// Computes the deterministic opaque manifest resource name for the given seed.
        /// </summary>
        public static string GetResourceName(string seed)
        {
            if (string.IsNullOrEmpty(seed))
                throw new ArgumentException("Seed must be non-empty.", nameof(seed));

            byte[] hash = ComputeHmac(seed, NameDomain);
            var sb = new StringBuilder(24);
            for (int i = 0; i < 12; i++)
                sb.Append(hash[i].ToString("x2"));
            return sb.ToString();
        }

        /// <summary>
        /// Computes the 32-byte deterministic seed commitment token for the given seed.
        /// </summary>
        public static byte[] GetToken(string seed)
        {
            if (string.IsNullOrEmpty(seed))
                throw new ArgumentException("Seed must be non-empty.", nameof(seed));

            return ComputeHmac(seed, TokenDomain);
        }

        /// <summary>
        /// Verifies that a loaded runtime assembly carries an authentic marker for the specified seed.
        /// </summary>
        public static bool Verify(Assembly assembly, string seed)
        {
            return TryReadMetadata(assembly, seed, out _);
        }

        /// <summary>
        /// Verifies that an assembly file on disk carries an authentic marker for the specified seed
        /// without loading it into the runtime.
        /// </summary>
        public static bool Verify(string assemblyPath, string seed)
        {
            return TryReadMetadata(assemblyPath, seed, out _);
        }

        /// <summary>
        /// Verifies the seed marker on a loaded runtime assembly and decrypts its original assembly identity and version metadata.
        /// </summary>
        public static bool TryReadMetadata(Assembly assembly, string seed, out SeededAssemblyMetadata metadata)
        {
            metadata = null;
            if (assembly == null || string.IsNullOrEmpty(seed))
                return false;

            string resourceName = GetResourceName(seed);
            using (Stream stream = assembly.GetManifestResourceStream(resourceName))
            {
                if (stream == null)
                    return false;

                using (var ms = new MemoryStream())
                {
                    stream.CopyTo(ms);
                    return TryDecodeEnvelope(ms.ToArray(), seed, out metadata);
                }
            }
        }

        /// <summary>
        /// Verifies the seed marker on an assembly file on disk (without loading it) and decrypts its original metadata.
        /// </summary>
        public static bool TryReadMetadata(string assemblyPath, string seed, out SeededAssemblyMetadata metadata)
        {
            metadata = null;
            if (string.IsNullOrEmpty(assemblyPath) || string.IsNullOrEmpty(seed) || !File.Exists(assemblyPath))
                return false;

            using (var asm = AssemblyDefinition.ReadAssembly(assemblyPath))
            {
                return TryReadMetadata(asm, seed, out metadata);
            }
        }

        internal static bool TryReadMetadata(AssemblyDefinition assembly, string seed, out SeededAssemblyMetadata metadata)
        {
            metadata = null;
            if (assembly == null || string.IsNullOrEmpty(seed))
                return false;

            string resourceName = GetResourceName(seed);
            foreach (Resource res in assembly.MainModule.Resources)
            {
                if (res is EmbeddedResource embedded && embedded.Name == resourceName)
                    return TryDecodeEnvelope(embedded.GetResourceData(), seed, out metadata);
            }

            return false;
        }

        internal static void Embed(
            AssemblyDefinition assembly,
            string seed,
            SeededAssemblyMetadata metadata,
            IReadOnlyList<SeededNameEntry> renamedMembers = null)
        {
            string resourceName = GetResourceName(seed);
            byte[] envelope = EncodeEnvelope(seed, metadata, renamedMembers);

            var resources = assembly.MainModule.Resources;
            for (int i = resources.Count - 1; i >= 0; i--)
            {
                if (resources[i].Name == resourceName)
                    resources.RemoveAt(i);
            }

            resources.Add(new EmbeddedResource(resourceName, Mono.Cecil.ManifestResourceAttributes.Public, envelope));
        }

        // Encrypt-then-MAC deterministic envelope: [32B seedToken][16B deterministic IV][AES-256-CBC ciphertext][32B HMAC-SHA256].
        private static byte[] EncodeEnvelope(
            string seed,
            SeededAssemblyMetadata metadata,
            IReadOnlyList<SeededNameEntry> renamedMembers = null)
        {
            byte[] token = GetToken(seed);
            byte[] encKey = ComputeHmac(seed, EncKeyDomain);
            byte[] macKey = ComputeHmac(seed, MacKeyDomain);
            byte[] plaintext = SerializeMetadata(metadata, renamedMembers);

            // SIV-style deterministic IV derived from (encKey, plaintext) keeps output reproducible across runs (R5).
            byte[] ivHash = ComputeHmacRaw(encKey, plaintext);
            byte[] iv = new byte[IvLength];
            Buffer.BlockCopy(ivHash, 0, iv, 0, IvLength);

            byte[] ciphertext = EncryptAesCbc(encKey, iv, plaintext);

            int macInputLen = TokenLength + IvLength + ciphertext.Length;
            byte[] envelope = new byte[macInputLen + MacLength];
            Buffer.BlockCopy(token, 0, envelope, 0, TokenLength);
            Buffer.BlockCopy(iv, 0, envelope, TokenLength, IvLength);
            Buffer.BlockCopy(ciphertext, 0, envelope, TokenLength + IvLength, ciphertext.Length);

            byte[] mac = ComputeHmacRaw(macKey, envelope, 0, macInputLen);
            Buffer.BlockCopy(mac, 0, envelope, macInputLen, MacLength);
            return envelope;
        }

        private static bool TryDecodeEnvelope(byte[] envelope, string seed, out SeededAssemblyMetadata metadata)
        {
            metadata = null;
            if (envelope == null || envelope.Length < TokenLength + IvLength + MinBlockLength + MacLength)
                return false;

            byte[] expectedToken = GetToken(seed);
            byte[] actualToken = new byte[TokenLength];
            Buffer.BlockCopy(envelope, 0, actualToken, 0, TokenLength);
            if (!FixedTimeEquals(actualToken, expectedToken))
                return false;

            int macOffset = envelope.Length - MacLength;
            byte[] macKey = ComputeHmac(seed, MacKeyDomain);
            byte[] expectedMac = ComputeHmacRaw(macKey, envelope, 0, macOffset);
            byte[] actualMac = new byte[MacLength];
            Buffer.BlockCopy(envelope, macOffset, actualMac, 0, MacLength);
            if (!FixedTimeEquals(actualMac, expectedMac))
                return false;

            byte[] iv = new byte[IvLength];
            Buffer.BlockCopy(envelope, TokenLength, iv, 0, IvLength);
            int cipherLen = macOffset - (TokenLength + IvLength);
            byte[] ciphertext = new byte[cipherLen];
            Buffer.BlockCopy(envelope, TokenLength + IvLength, ciphertext, 0, cipherLen);

            byte[] encKey = ComputeHmac(seed, EncKeyDomain);
            try
            {
                byte[] plaintext = DecryptAesCbc(encKey, iv, ciphertext);
                return TryDeserializeMetadata(plaintext, out metadata);
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        private static byte[] SerializeMetadata(
            SeededAssemblyMetadata metadata,
            IReadOnlyList<SeededNameEntry> renamedMembers = null)
        {
            bool includeMembers = renamedMembers != null && renamedMembers.Count > 0;
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true))
            {
                bw.Write(includeMembers ? PayloadFormatVersion : MetadataOnlyFormatVersion);
                bw.Write(metadata?.AssemblyName ?? string.Empty);
                bw.Write(metadata?.AssemblyFullName ?? string.Empty);
                bw.Write(metadata?.AssemblyVersion ?? string.Empty);
                bw.Write(metadata?.FileVersion ?? string.Empty);
                bw.Write(metadata?.InformationalVersion ?? string.Empty);
                bw.Write(metadata?.Title ?? string.Empty);
                bw.Write(metadata?.Product ?? string.Empty);
                bw.Write(metadata?.Configuration ?? string.Empty);
                if (includeMembers)
                {
                    bw.Write(renamedMembers.Count);
                    foreach (SeededNameEntry entry in renamedMembers)
                    {
                        bw.Write(entry.RenamedTypeName);
                        bw.Write(entry.RenamedMemberName);
                        bw.Write(entry.OriginalName);
                    }
                }

                bw.Flush();
                return ms.ToArray();
            }
        }

        private static bool TryDeserializeMetadata(byte[] data, out SeededAssemblyMetadata metadata)
        {
            metadata = null;
            if (data == null || data.Length < 1)
                return false;

            try
            {
                using (var ms = new MemoryStream(data))
                using (var br = new BinaryReader(ms, Encoding.UTF8))
                {
                    byte version = br.ReadByte();
                    if (version != PayloadFormatVersion && version != MetadataOnlyFormatVersion)
                        return false;

                    string asmName = br.ReadString();
                    string asmFullName = br.ReadString();
                    string asmVersion = br.ReadString();
                    string fileVersion = br.ReadString();
                    string infoVersion = br.ReadString();
                    string title = br.ReadString();
                    string product = br.ReadString();
                    string configuration = br.ReadString();

                    var renamedMembers = new List<SeededNameEntry>();
                    if (version >= PayloadFormatVersion)
                    {
                        int count = br.ReadInt32();
                        if (count < 0)
                            return false;

                        for (int i = 0; i < count; i++)
                        {
                            renamedMembers.Add(new SeededNameEntry(
                                br.ReadString(), br.ReadString(), br.ReadString()));
                        }
                    }

                    if (ms.Position != data.Length)
                        return false;

                    metadata = new SeededAssemblyMetadata(
                        asmName, asmFullName, asmVersion, fileVersion, infoVersion, title, product, configuration,
                        renamedMembers);
                    return true;
                }
            }
            catch (IOException)
            {
                return false;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        private static byte[] EncryptAesCbc(byte[] key, byte[] iv, byte[] plaintext)
        {
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = key;
                aes.IV = iv;

                using (var ms = new MemoryStream())
                using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(plaintext, 0, plaintext.Length);
                    cs.FlushFinalBlock();
                    return ms.ToArray();
                }
            }
        }

        private static byte[] DecryptAesCbc(byte[] key, byte[] iv, byte[] ciphertext)
        {
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = key;
                aes.IV = iv;

                using (var ms = new MemoryStream())
                using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(ciphertext, 0, ciphertext.Length);
                    cs.FlushFinalBlock();
                    return ms.ToArray();
                }
            }
        }

        private static byte[] ComputeHmac(string seed, string domain)
        {
            return ComputeHmacRaw(Encoding.UTF8.GetBytes(seed), Encoding.UTF8.GetBytes(domain));
        }

        private static byte[] ComputeHmacRaw(byte[] key, byte[] data)
        {
            return ComputeHmacRaw(key, data, 0, data.Length);
        }

        private static byte[] ComputeHmacRaw(byte[] key, byte[] data, int offset, int count)
        {
            using (var hmac = new HMACSHA256(key))
            {
                return hmac.ComputeHash(data, offset, count);
            }
        }

        private static bool FixedTimeEquals(byte[] left, byte[] right)
        {
            if (left == null || right == null || left.Length != right.Length)
                return false;

            int diff = 0;
            for (int i = 0; i < left.Length; i++)
                diff |= left[i] ^ right[i];

            return diff == 0;
        }
    }
}
