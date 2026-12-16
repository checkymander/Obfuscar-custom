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
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Mono.Cecil;

namespace Obfuscar
{
    /// <summary>
    /// Embeds and verifies a non-reversible, plain-text-free seed commitment marker in obfuscated assemblies.
    /// Consumers can verify whether an assembly was built with a specific seed without exposing the seed itself.
    /// </summary>
    public static class SeedMarker
    {
        private const string NameDomain = "obfuscar:seed-marker:name";
        private const string TokenDomain = "obfuscar:seed-marker:token";
        private const int TokenLength = 32;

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
        /// Verifies that a loaded runtime assembly carries the commitment marker for the specified seed.
        /// </summary>
        public static bool Verify(Assembly assembly, string seed)
        {
            if (assembly == null || string.IsNullOrEmpty(seed))
                return false;

            string resourceName = GetResourceName(seed);
            using (Stream stream = assembly.GetManifestResourceStream(resourceName))
            {
                if (stream == null || stream.Length != TokenLength)
                    return false;

                byte[] actual = new byte[TokenLength];
                int offset = 0;
                while (offset < TokenLength)
                {
                    int read = stream.Read(actual, offset, TokenLength - offset);
                    if (read <= 0)
                        return false;
                    offset += read;
                }

                return FixedTimeEquals(actual, GetToken(seed));
            }
        }

        /// <summary>
        /// Verifies that an assembly file on disk carries the commitment marker for the specified seed
        /// without loading it into the runtime.
        /// </summary>
        public static bool Verify(string assemblyPath, string seed)
        {
            if (string.IsNullOrEmpty(assemblyPath) || string.IsNullOrEmpty(seed) || !File.Exists(assemblyPath))
                return false;

            using (var asm = AssemblyDefinition.ReadAssembly(assemblyPath))
            {
                return Verify(asm, seed);
            }
        }

        internal static bool Verify(AssemblyDefinition assembly, string seed)
        {
            if (assembly == null || string.IsNullOrEmpty(seed))
                return false;

            string resourceName = GetResourceName(seed);
            foreach (Resource res in assembly.MainModule.Resources)
            {
                if (res is EmbeddedResource embedded && embedded.Name == resourceName)
                {
                    byte[] data = embedded.GetResourceData();
                    return data != null && data.Length == TokenLength && FixedTimeEquals(data, GetToken(seed));
                }
            }

            return false;
        }

        internal static void Embed(AssemblyDefinition assembly, string seed)
        {
            string resourceName = GetResourceName(seed);
            byte[] token = GetToken(seed);

            var resources = assembly.MainModule.Resources;
            for (int i = resources.Count - 1; i >= 0; i--)
            {
                if (resources[i].Name == resourceName)
                    resources.RemoveAt(i);
            }

            resources.Add(new EmbeddedResource(resourceName, Mono.Cecil.ManifestResourceAttributes.Public, token));
        }

        private static byte[] ComputeHmac(string seed, string domain)
        {
            using (var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(seed)))
            {
                return hmac.ComputeHash(Encoding.UTF8.GetBytes(domain));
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
