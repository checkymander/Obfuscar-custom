using System;
using System.Threading.Tasks;

namespace Acme.ReflectiveSample.Contracts
{
    [AttributeUsage(AttributeTargets.Class, Inherited = false)]
    public sealed class PluginMetadataAttribute : Attribute
    {
        public string ProtocolName { get; }
        public string Category { get; set; } = string.Empty;

        public PluginMetadataAttribute(string protocolName)
        {
            ProtocolName = protocolName;
        }
    }

    public sealed class PluginContext
    {
        public string TenantId { get; }

        public PluginContext(string tenantId)
        {
            TenantId = tenantId;
        }
    }

    public interface IPlugin
    {
        Task<string> ExecuteAsync(string payload);
    }
}
