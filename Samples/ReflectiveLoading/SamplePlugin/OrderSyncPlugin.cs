using System;
using System.Linq;
using System.Threading.Tasks;
using Acme.ReflectiveSample.Contracts;

namespace Acme.ReflectiveSample.Plugin
{
    [PluginMetadata("order-sync-v2", Category = "commerce")]
    public sealed class OrderSyncPlugin : IPlugin
    {
        public const string WireHeader = "x-acme-order-token";
        private readonly PluginContext _context;

        public OrderSyncPlugin(PluginContext context)
        {
            _context = context ?? throw new ArgumentNullException(nameof(context));
        }

        public async Task<string> ExecuteAsync(string payload)
        {
            await Task.Yield();
            var parts = new[] { WireHeader, _context.TenantId, payload }
                .Select(p => p.Trim())
                .ToArray();
            return string.Join("|", parts);
        }
    }
}
