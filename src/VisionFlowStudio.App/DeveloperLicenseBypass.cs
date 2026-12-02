#if DEBUG
using System;

namespace VisionFlowStudio.App
{
    /// <summary>
    /// 开发调试用的激活短路开关。
    /// 仅在 Debug 构建中编译（Release 构建不包含此类）：Debug 默认跳过激活，
    /// 需要验证激活流程时显式设置环境变量 VFS_DEV_UNLOCK=0（或 false）恢复真实校验。
    /// </summary>
    internal static class DeveloperLicenseBypass
    {
        private const string UnlockVariable = "VFS_DEV_UNLOCK";
        private static bool _logged;

        public static bool IsEnabled
        {
            get
            {
                var value = Environment.GetEnvironmentVariable(UnlockVariable);
                if (string.IsNullOrWhiteSpace(value)) return true;
                value = value.Trim();
                return !(value == "0" || string.Equals(value, "false", StringComparison.OrdinalIgnoreCase));
            }
        }

        public static void LogOnce()
        {
            if (_logged) return;
            _logged = true;
            RuntimeLogStore.Append("WARN",
                "已跳过软件激活：当前为 Debug 构建（默认跳过）。设置环境变量 " + UnlockVariable +
                "=0 可恢复真实授权校验；Release 构建不包含该开关，始终强制校验许可证。");
        }
    }
}
#endif
