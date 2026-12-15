using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace LoyVpnJp
{
    public sealed class VpnNode
    {
        public string HostName { get; set; }
        public string Ip { get; set; }
        public int PingMs { get; set; }
        public double SpeedMbps { get; set; }
        public long Score { get; set; }
        public bool Verified { get; set; }

        public override string ToString()
        {
            if (SpeedMbps > 0 && PingMs > 0)
            {
                return string.Format("{0} ({1}ms · {2:0}M)", HostName, PingMs, SpeedMbps);
            }
            return string.Format("{0} (備用)", HostName);
        }
    }

    public sealed class IpInfo
    {
        public string Ip { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string City { get; set; }
    }

    public sealed class CommandResult
    {
        public int ExitCode { get; set; }
        public string Output { get; set; }
    }

    public static class VpnEngine
    {
        public const string ProfileName = "RoiVPN-JP";
        public const string VpnGateApiUrl = "https://www.vpngate.net/api/iphone/";

        // Strictly allow only official University of Tsukuba SoftEther VPNGate relays (*.opengw.net)
        private static readonly Regex SafeHostRegex = new Regex(
            @"^public-vpn-\d{1,5}\.opengw\.net$",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

        private static readonly string[] FallbackHosts = new string[]
        {
            "public-vpn-152.opengw.net",
            "public-vpn-150.opengw.net",
            "public-vpn-75.opengw.net",
            "public-vpn-151.opengw.net",
            "public-vpn-261.opengw.net",
            "public-vpn-236.opengw.net"
        };

        private static readonly HttpClient Http = CreateHttpClient();

        private static HttpClient CreateHttpClient()
        {
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; // TLS 1.2
            var client = new HttpClient();
            client.Timeout = TimeSpan.FromSeconds(12);
            client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "LoyVPN-JP/1.0 (+https://github.com/RoiPalahonpo/LoyVPN-JP)");
            return client;
        }

        public static bool IsSafeTsukubaHost(string host)
        {
            return !string.IsNullOrEmpty(host) && SafeHostRegex.IsMatch(host);
        }

        public static List<VpnNode> ParseVpnGateCsv(string csv)
        {
            var result = new List<VpnNode>();
            if (string.IsNullOrEmpty(csv)) return result;

            var lines = csv.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            int headerIdx = -1;
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("#HostName,") || lines[i].StartsWith("HostName,"))
                {
                    headerIdx = i;
                    break;
                }
            }
            if (headerIdx < 0) return result;

            var headers = lines[headerIdx].TrimStart('#').Split(',');
            int colHost = Array.IndexOf(headers, "HostName");
            int colIp = Array.IndexOf(headers, "IP");
            int colScore = Array.IndexOf(headers, "Score");
            int colPing = Array.IndexOf(headers, "Ping");
            int colSpeed = Array.IndexOf(headers, "Speed");
            int colCountry = Array.IndexOf(headers, "CountryShort");
            if (colHost < 0 || colCountry < 0) return result;

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = headerIdx + 1; i < lines.Length; i++)
            {
                var line = lines[i];
                if (line.StartsWith("*")) continue;
                var cols = line.Split(',');
                if (cols.Length <= Math.Max(colCountry, Math.Max(colHost, colSpeed))) continue;

                var country = cols[colCountry].Trim();
                if (!string.Equals(country, "JP", StringComparison.OrdinalIgnoreCase)) continue;

                var rawHost = cols[colHost].Trim();
                var fqdn = rawHost.EndsWith(".opengw.net", StringComparison.OrdinalIgnoreCase)
                    ? rawHost
                    : rawHost + ".opengw.net";

                if (!IsSafeTsukubaHost(fqdn)) continue;
                if (!seen.Add(fqdn)) continue;

                long score = 0;
                int ping = 0;
                long speedBps = 0;
                if (colScore >= 0 && colScore < cols.Length) long.TryParse(cols[colScore].Trim(), out score);
                if (colPing >= 0 && colPing < cols.Length) int.TryParse(cols[colPing].Trim(), out ping);
                if (colSpeed >= 0 && colSpeed < cols.Length) long.TryParse(cols[colSpeed].Trim(), out speedBps);

                result.Add(new VpnNode
                {
                    HostName = fqdn,
                    Ip = (colIp >= 0 && colIp < cols.Length) ? cols[colIp].Trim() : "",
                    Score = score,
                    PingMs = ping,
                    SpeedMbps = speedBps / 1000000.0
                });
            }

            result.Sort((a, b) => b.Score.CompareTo(a.Score));
            return result;
        }

        public static async Task<bool> ProbeSstpTlsAsync(string host, int timeoutMs)
        {
            if (!IsSafeTsukubaHost(host)) return false;
            try
            {
                using (var tcp = new TcpClient())
                {
                    var connectTask = tcp.ConnectAsync(host, 443);
                    var completed = await Task.WhenAny(connectTask, Task.Delay(timeoutMs)).ConfigureAwait(false);
                    if (completed != connectTask || !tcp.Connected) return false;

                    using (var ssl = new SslStream(tcp.GetStream(), false))
                    {
                        var authTask = ssl.AuthenticateAsClientAsync(host);
                        var authDone = await Task.WhenAny(authTask, Task.Delay(timeoutMs)).ConfigureAwait(false);
                        if (authDone != authTask) return false;
                        await authTask.ConfigureAwait(false);
                        return ssl.IsAuthenticated;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        public static async Task<List<VpnNode>> FetchLiveJpNodesAsync()
        {
            var candidates = new List<VpnNode>();
            try
            {
                var csv = await Http.GetStringAsync(VpnGateApiUrl).ConfigureAwait(false);
                candidates = ParseVpnGateCsv(csv);
            }
            catch
            {
                // Fallback below
            }

            if (candidates.Count == 0)
            {
                foreach (var h in FallbackHosts)
                {
                    candidates.Add(new VpnNode { HostName = h, PingMs = 0, SpeedMbps = 0, Score = 0 });
                }
            }

            var top = candidates.Take(10).ToList();
            var tasks = top.Select(async node =>
            {
                node.Verified = await ProbeSstpTlsAsync(node.HostName, 2500).ConfigureAwait(false);
                return node;
            }).ToArray();

            var probed = await Task.WhenAll(tasks).ConfigureAwait(false);
            var live = probed.Where(n => n.Verified).ToList();
            return live.Count > 0 ? live : top;
        }

        public static async Task<IpInfo> FetchExitIpAsync()
        {
            var endpoints = new string[] { "https://ipwho.is/", "https://ipinfo.io/json" };
            foreach (var url in endpoints)
            {
                try
                {
                    using (var client = new HttpClient())
                    {
                        client.Timeout = TimeSpan.FromSeconds(6);
                        client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "LoyVPN-JP/1.0");
                        var json = await client.GetStringAsync(url).ConfigureAwait(false);
                        var ip = ExtractJsonString(json, "ip");
                        var cc = ExtractJsonString(json, "country_code");
                        if (string.IsNullOrEmpty(cc)) cc = ExtractJsonString(json, "country");
                        var country = ExtractJsonString(json, "country");
                        var city = ExtractJsonString(json, "city");
                        if (!string.IsNullOrEmpty(ip))
                        {
                            return new IpInfo
                            {
                                Ip = ip,
                                CountryCode = string.IsNullOrEmpty(cc) ? "??" : cc.ToUpperInvariant(),
                                CountryName = string.IsNullOrEmpty(country) ? cc : country,
                                City = city ?? ""
                            };
                        }
                    }
                }
                catch
                {
                    // try next endpoint
                }
            }
            return null;
        }

        public static string MaskHomeIp(string ip, string countryCode)
        {
            if (string.IsNullOrEmpty(ip)) return "未知";
            if (string.Equals(countryCode, "JP", StringComparison.OrdinalIgnoreCase)) return ip;
            var parts = ip.Split('.');
            if (parts.Length == 4) return string.Format("{0}.{1}.*.*", parts[0], parts[1]);
            return "(已隱碼)";
        }

        public static string FormatCountryLabel(IpInfo info)
        {
            if (info == null) return "偵測中";
            var cc = (info.CountryCode ?? "").ToUpperInvariant();
            if (cc == "JP")
            {
                return string.IsNullOrEmpty(info.City) ? "日本 JP" : string.Format("日本 JP · {0}", info.City);
            }
            if (cc == "TW") return "台灣 TW";
            if (cc == "HK") return "香港 HK";
            if (cc == "MO") return "澳門 MO";
            if (cc == "SG") return "新加坡 SG";
            if (cc == "US") return "美國 US";
            return string.IsNullOrEmpty(info.CountryName) ? cc : string.Format("{0} ({1})", info.CountryName, cc);
        }

        private static string ExtractJsonString(string json, string key)
        {
            var m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\"([^\"]*)\"");
            return m.Success ? m.Groups[1].Value : null;
        }

        private static Task<CommandResult> RunProcessAsync(string fileName, string arguments, int timeoutMs)
        {
            return Task.Run(() =>
            {
                var psi = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var proc = Process.Start(psi))
                {
                    var stdout = proc.StandardOutput.ReadToEnd();
                    var stderr = proc.StandardError.ReadToEnd();
                    if (!proc.WaitForExit(timeoutMs))
                    {
                        try { proc.Kill(); } catch { }
                        return new CommandResult { ExitCode = -1, Output = "操作逾時" };
                    }
                    var combined = (stdout + "\n" + stderr).Trim();
                    return new CommandResult { ExitCode = proc.ExitCode, Output = combined };
                }
            });
        }

        private static Task<CommandResult> RunPowerShellAsync(string script, int timeoutMs)
        {
            var full = "$ProgressPreference='SilentlyContinue'; " + script;
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(full));
            return RunProcessAsync(
                "powershell.exe",
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded,
                timeoutMs);
        }

        public static async Task<Tuple<bool, string>> GetConnectionStateAsync()
        {
            var ps = string.Format(
                "$v = Get-VpnConnection -Name '{0}' -ErrorAction SilentlyContinue; " +
                "if ($null -eq $v) {{ 'MISSING' }} else {{ $v.ConnectionStatus + '|' + $v.ServerAddress }}",
                ProfileName);
            var res = await RunPowerShellAsync(ps, 10000).ConfigureAwait(false);
            var firstLine = (res.Output ?? "").Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            var line = firstLine.Trim();
            if (line.StartsWith("Connected|", StringComparison.OrdinalIgnoreCase))
            {
                return Tuple.Create(true, line.Substring("Connected|".Length).Trim());
            }
            return Tuple.Create(false, "");
        }

        public static async Task<CommandResult> UpsertProfileAsync(string host)
        {
            if (!IsSafeTsukubaHost(host))
            {
                return new CommandResult { ExitCode = 1, Output = "節點網址未通過白名單驗證：" + host };
            }
            var ps = string.Format(
                "$ErrorActionPreference='Stop'; " +
                "$existing = Get-VpnConnection -Name '{0}' -ErrorAction SilentlyContinue; " +
                "if ($null -ne $existing) {{ Remove-VpnConnection -Name '{0}' -Force -Confirm:$false; }} " +
                "Add-VpnConnection -Name '{0}' -ServerAddress '{1}' -TunnelType Sstp -EncryptionLevel Optional " +
                "-AuthenticationMethod MSChapv2 -RememberCredential -Force;",
                ProfileName,
                host);
            return await RunPowerShellAsync(ps, 15000).ConfigureAwait(false);
        }

        public static async Task<CommandResult> ConnectAsync(string host)
        {
            var setup = await UpsertProfileAsync(host).ConfigureAwait(false);
            if (setup.ExitCode != 0) return setup;

            var dial = await RunProcessAsync("rasdial.exe", string.Format("\"{0}\" vpn vpn", ProfileName), 25000).ConfigureAwait(false);
            if (dial.ExitCode == 0) return dial;

            var state = await GetConnectionStateAsync().ConfigureAwait(false);
            if (state.Item1) return new CommandResult { ExitCode = 0, Output = "已連線至 " + host };
            return dial;
        }

        public static async Task<CommandResult> DisconnectAsync()
        {
            return await RunProcessAsync("rasdial.exe", string.Format("\"{0}\" /DISCONNECT", ProfileName), 15000).ConfigureAwait(false);
        }

        public static async Task<CommandResult> RemoveProfileAsync()
        {
            await DisconnectAsync().ConfigureAwait(false);
            var ps = string.Format(
                "$v = Get-VpnConnection -Name '{0}' -ErrorAction SilentlyContinue; " +
                "if ($null -ne $v) {{ Remove-VpnConnection -Name '{0}' -Force -Confirm:$false; 'REMOVED' }} else {{ 'NONE' }}",
                ProfileName);
            return await RunPowerShellAsync(ps, 15000).ConfigureAwait(false);
        }
    }

    public sealed class BoutiqueController
    {
        private const string WindowXaml = @"
<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
        xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
        Title='洛伊日本節點一鍵開關 · 啪啦本舖'
        Width='504'
        SizeToContent='Height'
        WindowStyle='None'
        AllowsTransparency='True'
        Background='Transparent'
        ResizeMode='NoResize'
        WindowStartupLocation='CenterScreen'
        UseLayoutRounding='True'
        SnapsToDevicePixels='True'
        TextOptions.TextFormattingMode='Ideal'
        TextOptions.TextRenderingMode='ClearType'
        FontFamily='Microsoft JhengHei UI, Segoe UI'>
  <Window.Resources>
    <SolidColorBrush x:Key='PaperBg' Color='#F7F0E6'/>
    <SolidColorBrush x:Key='CardBg' Color='#FFFDF9'/>
    <SolidColorBrush x:Key='MutedBg' Color='#EFE6D9'/>
    <SolidColorBrush x:Key='Hairline' Color='#E2D6C5'/>
    <SolidColorBrush x:Key='InkPrimary' Color='#241D18'/>
    <SolidColorBrush x:Key='InkSecondary' Color='#6B5D52'/>
    <SolidColorBrush x:Key='InkMuted' Color='#8F8073'/>
    <SolidColorBrush x:Key='Terracotta' Color='#9E3D2C'/>
    <SolidColorBrush x:Key='TerracottaHover' Color='#853022'/>
    <SolidColorBrush x:Key='TerracottaSoft' Color='#F4E4DE'/>
    <SolidColorBrush x:Key='Emerald' Color='#1E6B4F'/>
    <SolidColorBrush x:Key='EmeraldSoft' Color='#E3F2EB'/>

    <!-- Ghost Window Chrome Button -->
    <Style x:Key='ChromeBtn' TargetType='Button'>
      <Setter Property='Width' Value='30'/>
      <Setter Property='Height' Value='30'/>
      <Setter Property='Background' Value='Transparent'/>
      <Setter Property='Foreground' Value='#6B5D52'/>
      <Setter Property='BorderThickness' Value='0'/>
      <Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='Button'>
            <Border x:Name='Bd' Background='{TemplateBinding Background}' CornerRadius='8'>
              <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property='IsMouseOver' Value='True'>
                <Setter TargetName='Bd' Property='Background' Value='#EAE0D1'/>
                <Setter Property='Foreground' Value='#241D18'/>
              </Trigger>
              <Trigger Property='IsPressed' Value='True'>
                <Setter TargetName='Bd' Property='Background' Value='#DFD3C1'/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Secondary Icon Square Button -->
    <Style x:Key='IconSquareBtn' TargetType='Button'>
      <Setter Property='Width' Value='42'/>
      <Setter Property='Height' Value='42'/>
      <Setter Property='Background' Value='#FFFDF9'/>
      <Setter Property='Foreground' Value='#4A3E36'/>
      <Setter Property='BorderBrush' Value='#DFD3C1'/>
      <Setter Property='BorderThickness' Value='1'/>
      <Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='Button'>
            <Border x:Name='Bd' Background='{TemplateBinding Background}'
                    BorderBrush='{TemplateBinding BorderBrush}'
                    BorderThickness='{TemplateBinding BorderThickness}'
                    CornerRadius='11'>
              <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property='IsMouseOver' Value='True'>
                <Setter TargetName='Bd' Property='Background' Value='#F3EAE0'/>
                <Setter TargetName='Bd' Property='BorderBrush' Value='#CBBBA4'/>
                <Setter Property='Foreground' Value='#9E3D2C'/>
              </Trigger>
              <Trigger Property='IsPressed' Value='True'>
                <Setter TargetName='Bd' Property='Background' Value='#E9DDCE'/>
              </Trigger>
              <Trigger Property='IsEnabled' Value='False'>
                <Setter Property='Opacity' Value='0.45'/>
                <Setter Property='Cursor' Value='Arrow'/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Primary Hero Action Button -->
    <Style x:Key='PrimaryHeroBtn' TargetType='Button'>
      <Setter Property='Height' Value='52'/>
      <Setter Property='Background' Value='#9E3D2C'/>
      <Setter Property='Foreground' Value='#FFFFFF'/>
      <Setter Property='BorderThickness' Value='0'/>
      <Setter Property='FontSize' Value='15'/>
      <Setter Property='FontWeight' Value='Bold'/>
      <Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='Button'>
            <Border x:Name='Bd' Background='{TemplateBinding Background}' CornerRadius='13' Padding='16,0'>
              <Border.Effect>
                <DropShadowEffect Color='#632418' Opacity='0.18' BlurRadius='14' ShadowDepth='4' Direction='270'/>
              </Border.Effect>
              <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property='IsMouseOver' Value='True'>
                <Setter TargetName='Bd' Property='Opacity' Value='0.91'/>
              </Trigger>
              <Trigger Property='IsPressed' Value='True'>
                <Setter TargetName='Bd' Property='Opacity' Value='0.82'/>
              </Trigger>
              <Trigger Property='IsEnabled' Value='False'>
                <Setter TargetName='Bd' Property='Background' Value='#C9BDB0'/>
                <Setter Property='Cursor' Value='Arrow'/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Subtle Text Utility Button -->
    <Style x:Key='QuietLinkBtn' TargetType='Button'>
      <Setter Property='Background' Value='Transparent'/>
      <Setter Property='Foreground' Value='#78695E'/>
      <Setter Property='BorderThickness' Value='0'/>
      <Setter Property='Padding' Value='6,4'/>
      <Setter Property='FontSize' Value='12'/>
      <Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='Button'>
            <Border x:Name='Bd' Background='{TemplateBinding Background}' CornerRadius='7' Padding='{TemplateBinding Padding}'>
              <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property='IsMouseOver' Value='True'>
                <Setter TargetName='Bd' Property='Background' Value='#ECE2D4'/>
                <Setter Property='Foreground' Value='#9E3D2C'/>
              </Trigger>
              <Trigger Property='IsEnabled' Value='False'>
                <Setter Property='Opacity' Value='0.45'/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Boutique Warm Paper ComboBox -->
    <Style x:Key='BoutiqueCombo' TargetType='ComboBox'>
      <Setter Property='Height' Value='42'/>
      <Setter Property='Background' Value='#FFFDF9'/>
      <Setter Property='Foreground' Value='#241D18'/>
      <Setter Property='BorderBrush' Value='#DFD3C1'/>
      <Setter Property='BorderThickness' Value='1'/>
      <Setter Property='FontFamily' Value='Consolas, Microsoft JhengHei UI'/>
      <Setter Property='FontSize' Value='12'/>
      <Setter Property='Cursor' Value='Hand'/>
      <Setter Property='ItemContainerStyle'>
        <Setter.Value>
          <Style TargetType='ComboBoxItem'>
            <Setter Property='Padding' Value='12,8'/>
            <Setter Property='Foreground' Value='#241D18'/>
            <Setter Property='Background' Value='Transparent'/>
            <Setter Property='Cursor' Value='Hand'/>
            <Setter Property='Template'>
              <Setter.Value>
                <ControlTemplate TargetType='ComboBoxItem'>
                  <Border x:Name='ItemBd' Background='{TemplateBinding Background}' CornerRadius='7' Margin='4,2' Padding='{TemplateBinding Padding}'>
                    <ContentPresenter VerticalAlignment='Center'/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property='IsHighlighted' Value='True'>
                      <Setter TargetName='ItemBd' Property='Background' Value='#F4E4DE'/>
                      <Setter Property='Foreground' Value='#9E3D2C'/>
                    </Trigger>
                    <Trigger Property='IsSelected' Value='True'>
                      <Setter TargetName='ItemBd' Property='Background' Value='#EFE6D9'/>
                      <Setter Property='FontWeight' Value='SemiBold'/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>
        </Setter.Value>
      </Setter>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='ComboBox'>
            <Grid>
              <ToggleButton x:Name='ToggleButton' Focusable='False' ClickMode='Press'
                            IsChecked='{Binding Path=IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}'>
                <ToggleButton.Template>
                  <ControlTemplate TargetType='ToggleButton'>
                    <Border x:Name='CbBd' Background='#FFFDF9' BorderBrush='#DFD3C1' BorderThickness='1' CornerRadius='11'>
                      <Grid>
                        <Grid.ColumnDefinitions>
                          <ColumnDefinition Width='*'/>
                          <ColumnDefinition Width='32'/>
                        </Grid.ColumnDefinitions>
                        <Path Grid.Column='1' Data='M 0 0 L 4.5 4.5 L 9 0' Stroke='#78695E' StrokeThickness='1.6'
                              StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round'
                              HorizontalAlignment='Center' VerticalAlignment='Center'/>
                      </Grid>
                    </Border>
                    <ControlTemplate.Triggers>
                      <Trigger Property='IsMouseOver' Value='True'>
                        <Setter TargetName='CbBd' Property='BorderBrush' Value='#CBBBA4'/>
                      </Trigger>
                      <Trigger Property='IsChecked' Value='True'>
                        <Setter TargetName='CbBd' Property='BorderBrush' Value='#9E3D2C'/>
                      </Trigger>
                    </ControlTemplate.Triggers>
                  </ControlTemplate>
                </ToggleButton.Template>
              </ToggleButton>
              <ContentPresenter x:Name='ContentSite' IsHitTestVisible='False'
                                Content='{TemplateBinding SelectionBoxItem}'
                                ContentTemplate='{TemplateBinding SelectionBoxItemTemplate}'
                                Margin='13,0,34,0' VerticalAlignment='Center' HorizontalAlignment='Left'/>
              <Popup x:Name='Popup' Placement='Bottom' IsOpen='{TemplateBinding IsDropDownOpen}'
                     AllowsTransparency='True' Focusable='False' PopupAnimation='Fade'>
                <Border Background='#FFFDF9' BorderBrush='#DFD3C1' BorderThickness='1' CornerRadius='11'
                        Margin='0,5,0,10' MinWidth='{TemplateBinding ActualWidth}' MaxHeight='230'>
                  <Border.Effect>
                    <DropShadowEffect Color='#2B1D12' Opacity='0.14' BlurRadius='16' ShadowDepth='4'/>
                  </Border.Effect>
                  <ScrollViewer Margin='0,4' VerticalScrollBarVisibility='Auto'>
                    <StackPanel IsItemsHost='True' KeyboardNavigation.DirectionalNavigation='Contained'/>
                  </ScrollViewer>
                </Border>
              </Popup>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property='IsEnabled' Value='False'>
                <Setter Property='Opacity' Value='0.55'/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>

  <!-- Outer Rounded Boutique Frame -->
  <Border Margin='14' Background='{StaticResource PaperBg}' CornerRadius='20' BorderBrush='#DDD0BD' BorderThickness='1'>
    <Border.Effect>
      <DropShadowEffect Color='#26190F' Opacity='0.18' BlurRadius='22' ShadowDepth='6' Direction='270'/>
    </Border.Effect>

    <StackPanel Margin='22,18,22,18'>

      <!-- Header Bar (Draggable) -->
      <Grid x:Name='HeaderBar' Background='Transparent' Margin='0,0,0,16'>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width='Auto'/>
          <ColumnDefinition Width='*'/>
          <ColumnDefinition Width='Auto'/>
        </Grid.ColumnDefinitions>

        <!-- Circular Bespoke Roi Portrait -->
        <Border Width='48' Height='48' CornerRadius='24' Background='#FFFDF9' BorderBrush='#9E3D2C' BorderThickness='2' Padding='2' Margin='0,0,13,0'>
          <Ellipse x:Name='AvatarCircle'>
            <Ellipse.Fill>
              <SolidColorBrush Color='#F4E4DE'/>
            </Ellipse.Fill>
          </Ellipse>
        </Border>

        <!-- Brand Title & Subtitle -->
        <StackPanel Grid.Column='1' VerticalAlignment='Center'>
          <TextBlock Text='洛伊日本節點' FontSize='18' FontWeight='Bold' Foreground='{StaticResource InkPrimary}'/>
          <StackPanel Orientation='Horizontal' Margin='0,4,0,0' VerticalAlignment='Center'>
            <Border Background='{StaticResource TerracottaSoft}' CornerRadius='5' Padding='6,1.5' Margin='0,0,7,0'>
              <TextBlock Text='PALA HONPO' FontSize='9.5' FontWeight='Bold' Foreground='{StaticResource Terracotta}'/>
            </Border>
            <TextBlock Text='Windows 內建 SSTP' FontSize='11.5' Foreground='{StaticResource InkSecondary}' VerticalAlignment='Center'/>
          </StackPanel>
        </StackPanel>

        <!-- Minimize & Close Vector Buttons -->
        <StackPanel Grid.Column='2' Orientation='Horizontal' VerticalAlignment='Top'>
          <Button x:Name='BtnMin' Style='{StaticResource ChromeBtn}' ToolTip='最小化' AutomationProperties.Name='最小化' Margin='0,0,4,0'>
            <Path Data='M 0 0 L 10 0' Stroke='{Binding Foreground, RelativeSource={RelativeSource AncestorType=Button}}' StrokeThickness='1.6' StrokeStartLineCap='Round' StrokeEndLineCap='Round'/>
          </Button>
          <Button x:Name='BtnClose' Style='{StaticResource ChromeBtn}' ToolTip='關閉視窗' AutomationProperties.Name='關閉視窗'>
            <Path Data='M 0 0 L 9 9 M 9 0 L 0 9' Stroke='{Binding Foreground, RelativeSource={RelativeSource AncestorType=Button}}' StrokeThickness='1.6' StrokeStartLineCap='Round' StrokeEndLineCap='Round'/>
          </Button>
        </StackPanel>
      </Grid>

      <!-- Hero Status Card -->
      <Border Background='{StaticResource CardBg}' BorderBrush='{StaticResource Hairline}' BorderThickness='1' CornerRadius='15' Padding='18,16'>
        <Border.Effect>
          <DropShadowEffect Color='#2B1D12' Opacity='0.05' BlurRadius='12' ShadowDepth='2' Direction='270'/>
        </Border.Effect>
        <StackPanel>
          <!-- Status Pill Row -->
          <Grid>
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width='*'/>
              <ColumnDefinition Width='Auto'/>
            </Grid.ColumnDefinitions>
            <Border x:Name='StatusPill' HorizontalAlignment='Left' Background='#EFE6D9' CornerRadius='12' Padding='10,4'>
              <StackPanel Orientation='Horizontal' VerticalAlignment='Center'>
                <Ellipse x:Name='StatusDot' Width='8' Height='8' Fill='#8F8073' Margin='0,0,7,0' VerticalAlignment='Center'/>
                <TextBlock x:Name='TxtStatus' Text='正在檢查連線狀態...' FontSize='12' FontWeight='SemiBold' Foreground='#594C43' VerticalAlignment='Center'/>
              </StackPanel>
            </Border>
            <TextBlock Grid.Column='1' Text='RoiVPN-JP' FontFamily='Consolas' FontSize='11' Foreground='{StaticResource InkMuted}' VerticalAlignment='Center'/>
          </Grid>

          <!-- Two-Column Exit Info -->
          <Grid Margin='0,15,0,0'>
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width='*'/>
              <ColumnDefinition Width='Auto'/>
            </Grid.ColumnDefinitions>
            <StackPanel Grid.Column='0'>
              <TextBlock Text='目前網路出口' FontSize='11' Foreground='{StaticResource InkMuted}'/>
              <TextBlock x:Name='TxtCountry' Text='偵測中...' FontSize='16.5' FontWeight='Bold' Foreground='{StaticResource InkPrimary}' Margin='0,3,0,0'/>
            </StackPanel>
            <StackPanel Grid.Column='1' HorizontalAlignment='Right'>
              <TextBlock Text='出口 IP（非日自動隱碼）' FontSize='11' Foreground='{StaticResource InkMuted}' HorizontalAlignment='Right'/>
              <TextBlock x:Name='TxtIp' Text='---.---.*.*' FontFamily='Consolas' FontSize='14.5' FontWeight='SemiBold' Foreground='#4A3E36' HorizontalAlignment='Right' Margin='0,5,0,0'/>
            </StackPanel>
          </Grid>

          <!-- Active Node Subline (only shown when connected) -->
          <TextBlock x:Name='TxtActiveNode' Visibility='Collapsed' FontFamily='Consolas' FontSize='11' Foreground='{StaticResource Emerald}' Margin='0,8,0,0'/>

          <!-- Calm Editorial Safety Note -->
          <Border Background='#FBF3E4' BorderBrush='#EAD6AD' BorderThickness='1' CornerRadius='9' Padding='10,7' Margin='0,14,0,0'>
            <Grid>
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width='Auto'/>
                <ColumnDefinition Width='*'/>
              </Grid.ColumnDefinitions>
              <Path Data='M 7 1 L 13 3.5 L 13 7.5 C 13 11 10.4 13.8 7 15 C 3.6 13.8 1 11 1 7.5 L 1 3.5 Z'
                    Stroke='#9A5B13' StrokeThickness='1.4' Fill='Transparent' Width='14' Height='16'
                    Margin='0,0,8,0' VerticalAlignment='Center'/>
              <TextBlock Grid.Column='1' Text='僅供開啟商城載入日幣結帳，課完請立刻按斷線' FontSize='11.5' FontWeight='SemiBold' Foreground='#7A4A10' TextWrapping='Wrap' VerticalAlignment='Center'/>
            </Grid>
          </Border>
        </StackPanel>
      </Border>

      <!-- Node Selection Section -->
      <StackPanel Margin='0,16,0,0'>
        <Grid Margin='2,0,2,7'>
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width='*'/>
            <ColumnDefinition Width='Auto'/>
          </Grid.ColumnDefinitions>
          <TextBlock Text='日本筑波大學公開節點（已測 443 通暢）' FontSize='12' FontWeight='SemiBold' Foreground='{StaticResource InkSecondary}'/>
          <TextBlock x:Name='TxtNodeCount' Grid.Column='1' Text='搜尋中...' FontSize='11.5' FontWeight='SemiBold' Foreground='{StaticResource Terracotta}'/>
        </Grid>

        <Grid>
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width='*'/>
            <ColumnDefinition Width='Auto'/>
            <ColumnDefinition Width='Auto'/>
          </Grid.ColumnDefinitions>

          <ComboBox x:Name='CmbNodes' Grid.Column='0' Style='{StaticResource BoutiqueCombo}'/>

          <!-- Next Node Vector Button -->
          <Button x:Name='BtnNext' Grid.Column='1' Style='{StaticResource IconSquareBtn}' Margin='8,0,0,0'
                  ToolTip='切換下一個日本節點' AutomationProperties.Name='切換下一個日本節點'>
            <Path Data='M 1 4 L 11 4 M 8 1 L 11 4 L 8 7 M 1 11 L 11 11 M 8 8 L 11 11 L 8 14'
                  Stroke='{Binding Foreground, RelativeSource={RelativeSource AncestorType=Button}}'
                  StrokeThickness='1.6' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round'
                  Width='13' Height='15'/>
          </Button>

          <!-- Refresh Nodes Vector Button -->
          <Button x:Name='BtnRefresh' Grid.Column='2' Style='{StaticResource IconSquareBtn}' Margin='6,0,0,0'
                  ToolTip='重新整理可用日本節點' AutomationProperties.Name='重新整理可用日本節點'>
            <Path Data='M 13 7 A 6 6 0 1 1 11.2 2.8 M 13 1 L 13 4.5 L 9.5 4.5'
                  Stroke='{Binding Foreground, RelativeSource={RelativeSource AncestorType=Button}}'
                  StrokeThickness='1.6' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round'
                  Width='14' Height='14'/>
          </Button>
        </Grid>
      </StackPanel>

      <!-- Hero Primary CTA Button -->
      <Button x:Name='BtnToggle' Style='{StaticResource PrimaryHeroBtn}' Margin='0,16,0,0'>
        <StackPanel Orientation='Horizontal' VerticalAlignment='Center'>
          <Path x:Name='PowerIcon' Data='M 7 1 L 7 7 M 3.2 2.8 A 6 6 0 1 0 10.8 2.8'
                Stroke='#FFFFFF' StrokeThickness='1.9' StrokeStartLineCap='Round'
                Width='14' Height='15' Margin='0,0,9,0' VerticalAlignment='Center'/>
          <TextBlock x:Name='TxtToggleLabel' Text='一鍵連上日本節點' VerticalAlignment='Center'/>
        </StackPanel>
      </Button>

      <!-- Quiet Utility Bar (Collapsible Log + Clean Profile) -->
      <Grid Margin='0,13,0,0'>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width='Auto'/>
          <ColumnDefinition Width='*'/>
          <ColumnDefinition Width='Auto'/>
        </Grid.ColumnDefinitions>

        <Button x:Name='BtnLogToggle' Grid.Column='0' Style='{StaticResource QuietLinkBtn}'>
          <StackPanel Orientation='Horizontal' VerticalAlignment='Center'>
            <TextBlock x:Name='TxtLogChevron' Text='▸' FontSize='11' Margin='0,0,5,0' VerticalAlignment='Center'/>
            <TextBlock Text='展開操作紀錄' x:Name='TxtLogToggleLabel' VerticalAlignment='Center'/>
          </StackPanel>
        </Button>

        <Button x:Name='BtnClean' Grid.Column='2' Style='{StaticResource QuietLinkBtn}'>
          <StackPanel Orientation='Horizontal' VerticalAlignment='Center'>
            <Path Data='M 2 3.5 L 12 3.5 M 5 3.5 L 5 2 C 5 1.4 5.4 1 6 1 L 8 1 C 8.6 1 9 1.4 9 2 L 9 3.5 M 3.5 3.5 L 4.2 12.5 C 4.2 13 4.7 13.5 5.2 13.5 L 8.8 13.5 C 9.3 13.5 9.8 13 9.8 12.5 L 10.5 3.5'
                  Stroke='{Binding Foreground, RelativeSource={RelativeSource AncestorType=Button}}'
                  StrokeThickness='1.3' StrokeStartLineCap='Round' StrokeEndLineCap='Round'
                  Width='14' Height='15' Margin='0,0,5,0' VerticalAlignment='Center'/>
            <TextBlock Text='清除 VPN 設定' VerticalAlignment='Center'/>
          </StackPanel>
        </Button>
      </Grid>

      <!-- Collapsible Activity Log Drawer -->
      <Border x:Name='LogDrawer' Visibility='Collapsed' Background='#EFE7DB' BorderBrush='#DFD3C1' BorderThickness='1' CornerRadius='11' Padding='10,8' Margin='0,8,0,0'>
        <TextBox x:Name='TxtLog' Height='96' IsReadOnly='True' TextWrapping='Wrap'
                 VerticalScrollBarVisibility='Auto' Background='Transparent' BorderThickness='0'
                 Foreground='#4A3E36' FontFamily='Consolas' FontSize='11'/>
      </Border>

      <!-- Subtle Editorial Footer -->
      <TextBlock Text='啪啦本舖洛伊免費開源（MIT）· 免管理員權限 · 不動原有 VPN'
                 FontSize='10.5' Foreground='{StaticResource InkMuted}'
                 HorizontalAlignment='Center' Margin='0,12,0,0'/>
    </StackPanel>
  </Border>
</Window>";

        public Window Window { get; private set; }

        private readonly Ellipse _avatarCircle;
        private readonly Border _statusPill;
        private readonly Ellipse _statusDot;
        private readonly TextBlock _txtStatus;
        private readonly TextBlock _txtCountry;
        private readonly TextBlock _txtIp;
        private readonly TextBlock _txtActiveNode;
        private readonly TextBlock _txtNodeCount;
        private readonly ComboBox _cmbNodes;
        private readonly Button _btnToggle;
        private readonly TextBlock _txtToggleLabel;
        private readonly Button _btnNext;
        private readonly Button _btnRefresh;
        private readonly Button _btnClean;
        private readonly Button _btnLogToggle;
        private readonly TextBlock _txtLogChevron;
        private readonly TextBlock _txtLogToggleLabel;
        private readonly Border _logDrawer;
        private readonly TextBox _txtLog;

        private readonly DispatcherTimer _elapsedTimer;
        private DateTime _connectedAt;
        private bool _isConnected;
        private bool _isBusy;
        private string _activeHost = "";
        private List<VpnNode> _nodes = new List<VpnNode>();

        public BoutiqueController()
        {
            Window = (Window)XamlReader.Parse(WindowXaml);
            LoadEmbeddedBranding();

            var header = (Grid)Window.FindName("HeaderBar");
            header.MouseLeftButtonDown += (s, e) =>
            {
                if (e.ButtonState == MouseButtonState.Pressed) Window.DragMove();
            };

            var btnMin = (Button)Window.FindName("BtnMin");
            btnMin.Click += (s, e) => Window.WindowState = WindowState.Minimized;

            var btnClose = (Button)Window.FindName("BtnClose");
            btnClose.Click += (s, e) => Window.Close();

            _avatarCircle = (Ellipse)Window.FindName("AvatarCircle");
            _statusPill = (Border)Window.FindName("StatusPill");
            _statusDot = (Ellipse)Window.FindName("StatusDot");
            _txtStatus = (TextBlock)Window.FindName("TxtStatus");
            _txtCountry = (TextBlock)Window.FindName("TxtCountry");
            _txtIp = (TextBlock)Window.FindName("TxtIp");
            _txtActiveNode = (TextBlock)Window.FindName("TxtActiveNode");
            _txtNodeCount = (TextBlock)Window.FindName("TxtNodeCount");
            _cmbNodes = (ComboBox)Window.FindName("CmbNodes");
            _btnToggle = (Button)Window.FindName("BtnToggle");
            _txtToggleLabel = (TextBlock)Window.FindName("TxtToggleLabel");
            _btnNext = (Button)Window.FindName("BtnNext");
            _btnRefresh = (Button)Window.FindName("BtnRefresh");
            _btnClean = (Button)Window.FindName("BtnClean");
            _btnLogToggle = (Button)Window.FindName("BtnLogToggle");
            _txtLogChevron = (TextBlock)Window.FindName("TxtLogChevron");
            _txtLogToggleLabel = (TextBlock)Window.FindName("TxtLogToggleLabel");
            _logDrawer = (Border)Window.FindName("LogDrawer");
            _txtLog = (TextBox)Window.FindName("TxtLog");

            ApplyEmbeddedAvatar();

            _btnToggle.Click += async (s, e) => await OnToggleClickAsync();
            _btnNext.Click += async (s, e) => await OnSwitchNextNodeAsync();
            _btnRefresh.Click += async (s, e) => await RefreshNodesAsync();
            _btnClean.Click += async (s, e) => await OnCleanProfileAsync();
            _btnLogToggle.Click += (s, e) => ToggleLogDrawer();

            _elapsedTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _elapsedTimer.Tick += OnElapsedTick;

            Window.Loaded += async (s, e) => await InitializeAsync();
        }

        private void LoadEmbeddedBranding()
        {
            try
            {
                using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("LoyVpnJp.avatar.png"))
                {
                    if (stream == null) return;
                    var bmp = new BitmapImage();
                    bmp.BeginInit();
                    bmp.CacheOption = BitmapCacheOption.OnLoad;
                    bmp.StreamSource = stream;
                    bmp.EndInit();
                    bmp.Freeze();
                    Window.Icon = bmp;
                }
            }
            catch
            {
                // Non-fatal; exe still carries win32 icon
            }
        }

        private void ApplyEmbeddedAvatar()
        {
            try
            {
                using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("LoyVpnJp.avatar.png"))
                {
                    if (stream == null) return;
                    var bmp = new BitmapImage();
                    bmp.BeginInit();
                    bmp.CacheOption = BitmapCacheOption.OnLoad;
                    bmp.StreamSource = stream;
                    bmp.EndInit();
                    bmp.Freeze();
                    var brush = new ImageBrush(bmp) { Stretch = Stretch.UniformToFill };
                    RenderOptions.SetBitmapScalingMode(brush, BitmapScalingMode.HighQuality);
                    _avatarCircle.Fill = brush;
                }
            }
            catch
            {
                // Keep soft terracotta circle fallback
            }
        }

        private void ToggleLogDrawer()
        {
            bool open = _logDrawer.Visibility != Visibility.Visible;
            _logDrawer.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
            _txtLogChevron.Text = open ? "▾" : "▸";
            _txtLogToggleLabel.Text = open ? "收合操作紀錄" : "展開操作紀錄";
        }

        private void AppendLog(string msg)
        {
            if (!Window.Dispatcher.CheckAccess())
            {
                Window.Dispatcher.BeginInvoke(new Action(() => AppendLog(msg)));
                return;
            }
            var line = string.Format("[{0}] {1}", DateTime.Now.ToString("HH:mm:ss"), msg);
            if (_txtLog.Text.Length > 0) _txtLog.AppendText(Environment.NewLine);
            _txtLog.AppendText(line);
            _txtLog.ScrollToEnd();
        }

        private void SetBusy(bool busy)
        {
            _isBusy = busy;
            _btnToggle.IsEnabled = !busy;
            _btnNext.IsEnabled = !busy && _nodes.Count > 1;
            _btnRefresh.IsEnabled = !busy;
            _btnClean.IsEnabled = !busy;
            _cmbNodes.IsEnabled = !busy && !_isConnected;
        }

        private static SolidColorBrush BrushOf(string hex)
        {
            return (SolidColorBrush)(new BrushConverter().ConvertFromString(hex));
        }

        private void UpdateConnectionUi()
        {
            if (_isConnected)
            {
                _statusPill.Background = BrushOf("#E3F2EB");
                _statusDot.Fill = BrushOf("#1E6B4F");
                _txtStatus.Foreground = BrushOf("#16573F");
                _txtStatus.Text = "已連線 · 日本節點";
                _txtActiveNode.Text = string.Format("目前節點：{0}（SSTP 加密）", _activeHost);
                _txtActiveNode.Visibility = Visibility.Visible;
                _btnToggle.Background = BrushOf("#241D18");
                _txtToggleLabel.Text = "一鍵斷線 · 切回原始網路";
                _cmbNodes.IsEnabled = false;
                if (!_elapsedTimer.IsEnabled)
                {
                    _connectedAt = DateTime.Now;
                    _elapsedTimer.Start();
                }
            }
            else
            {
                _elapsedTimer.Stop();
                _statusPill.Background = BrushOf("#EFE6D9");
                _statusDot.Fill = BrushOf("#8F8073");
                _txtStatus.Foreground = BrushOf("#594C43");
                _txtStatus.Text = "未連線 · 原始網路";
                _txtActiveNode.Visibility = Visibility.Collapsed;
                _btnToggle.Background = BrushOf("#9E3D2C");
                _txtToggleLabel.Text = "一鍵連上日本節點";
                _cmbNodes.IsEnabled = !_isBusy;
            }
        }

        private void OnElapsedTick(object sender, EventArgs e)
        {
            if (!_isConnected) return;
            var span = DateTime.Now - _connectedAt;
            _txtStatus.Text = string.Format("已連線 · 日本節點 {0:00}:{1:00}", (int)span.TotalMinutes, span.Seconds);
        }

        private async Task InitializeAsync()
        {
            SetBusy(true);
            try
            {
                AppendLog("檢查 Windows 內建 VPN (RoiVPN-JP) 狀態...");
                var state = await VpnEngine.GetConnectionStateAsync();
                _isConnected = state.Item1;
                _activeHost = state.Item2;
                UpdateConnectionUi();
                await Task.WhenAll(RefreshExitIpAsync(), RefreshNodesCoreAsync());
            }
            finally
            {
                SetBusy(false);
                UpdateConnectionUi();
            }
        }

        private async Task RefreshExitIpAsync()
        {
            _txtCountry.Text = "偵測中...";
            _txtIp.Text = "---.---.*.*";
            var info = await VpnEngine.FetchExitIpAsync();
            if (info == null)
            {
                _txtCountry.Text = "暫時無法取得";
                _txtCountry.Foreground = BrushOf("#8F8073");
                _txtIp.Text = "(不影響撥號)";
                return;
            }
            bool isJp = string.Equals(info.CountryCode, "JP", StringComparison.OrdinalIgnoreCase);
            var masked = VpnEngine.MaskHomeIp(info.Ip, info.CountryCode);
            _txtCountry.Text = VpnEngine.FormatCountryLabel(info);
            _txtCountry.Foreground = BrushOf(isJp ? "#1E6B4F" : "#241D18");
            _txtIp.Text = masked;
            AppendLog(string.Format("出口確認：{0} ({1})", info.CountryCode, masked));
        }

        private async Task RefreshNodesAsync()
        {
            SetBusy(true);
            try { await RefreshNodesCoreAsync(); }
            finally { SetBusy(false); UpdateConnectionUi(); }
        }

        private async Task RefreshNodesCoreAsync()
        {
            _txtNodeCount.Text = "探測中...";
            AppendLog("從日本筑波大學 VPNGate 抓最新清單並驗證 443 通暢...");
            _nodes = await VpnEngine.FetchLiveJpNodesAsync();
            _cmbNodes.Items.Clear();
            foreach (var n in _nodes) _cmbNodes.Items.Add(n);
            if (_cmbNodes.Items.Count > 0) _cmbNodes.SelectedIndex = 0;
            _txtNodeCount.Text = string.Format("{0} 個可用", _nodes.Count);
            AppendLog(string.Format("更新完成：找到 {0} 個可用日本 SSTP 節點。", _nodes.Count));
        }

        private async Task OnToggleClickAsync()
        {
            if (_isBusy) return;
            SetBusy(true);
            try
            {
                if (_isConnected)
                {
                    _txtStatus.Text = "正在斷線...";
                    AppendLog("中斷日本節點連線...");
                    await VpnEngine.DisconnectAsync();
                    _isConnected = false;
                    _activeHost = "";
                    UpdateConnectionUi();
                    AppendLog("已斷線並切回原始網路！");
                    await RefreshExitIpAsync();
                    return;
                }
                await ConnectWithFailoverAsync(_cmbNodes.SelectedIndex);
            }
            finally
            {
                SetBusy(false);
                UpdateConnectionUi();
            }
        }

        private async Task OnSwitchNextNodeAsync()
        {
            if (_isBusy || _nodes.Count <= 1) return;
            SetBusy(true);
            try
            {
                if (_isConnected)
                {
                    AppendLog("先中斷目前節點，準備切換下一個...");
                    await VpnEngine.DisconnectAsync();
                    _isConnected = false;
                    _activeHost = "";
                }
                int nextIdx = (_cmbNodes.SelectedIndex + 1) % _nodes.Count;
                _cmbNodes.SelectedIndex = nextIdx;
                await ConnectWithFailoverAsync(nextIdx);
            }
            finally
            {
                SetBusy(false);
                UpdateConnectionUi();
            }
        }

        private async Task ConnectWithFailoverAsync(int startIndex)
        {
            if (_nodes.Count == 0) await RefreshNodesCoreAsync();
            if (_nodes.Count == 0)
            {
                AppendLog("找不到任何可用節點，請確認網路連線。");
                return;
            }

            int maxAttempts = Math.Min(3, _nodes.Count);
            for (int attempt = 0; attempt < maxAttempts; attempt++)
            {
                int idx = (Math.Max(0, startIndex) + attempt) % _nodes.Count;
                var node = _nodes[idx];
                _cmbNodes.SelectedIndex = idx;

                _statusPill.Background = BrushOf("#FBF1DC");
                _statusDot.Fill = BrushOf("#B86D14");
                _txtStatus.Foreground = BrushOf("#8C510B");
                _txtStatus.Text = string.Format("正在連線 ({0}/{1})...", attempt + 1, maxAttempts);
                AppendLog(string.Format("撥號至 {0}（Windows 內建 SSTP）...", node.HostName));

                var res = await VpnEngine.ConnectAsync(node.HostName);
                if (res.ExitCode == 0)
                {
                    _isConnected = true;
                    _activeHost = node.HostName;
                    UpdateConnectionUi();
                    AppendLog("連線成功！請開啟商城確認切為日幣後再結帳。");
                    await RefreshExitIpAsync();
                    return;
                }
                AppendLog(string.Format("節點 {0} 滿載或失敗，自動嘗試下一個...", node.HostName));
            }

            _isConnected = false;
            _activeHost = "";
            UpdateConnectionUi();
            AppendLog("連續 3 個節點皆未成功，請點右上重新整理按鈕後再試。");
            if (_logDrawer.Visibility != Visibility.Visible) ToggleLogDrawer();
        }

        private async Task OnCleanProfileAsync()
        {
            if (_isBusy) return;
            var confirm = MessageBox.Show(
                Window,
                "確定要斷線並從 Windows 網路設定移除「RoiVPN-JP」嗎？\n（不會影響你原本其他的 VPN 設定）",
                "清除本機 VPN 設定",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes) return;

            SetBusy(true);
            try
            {
                AppendLog("斷線並移除 Windows 的 RoiVPN-JP 設定檔...");
                var res = await VpnEngine.RemoveProfileAsync();
                _isConnected = false;
                _activeHost = "";
                UpdateConnectionUi();
                AppendLog(res.ExitCode == 0 ? "已徹底清除 RoiVPN-JP 設定檔。" : "清除失敗：" + res.Output);
                await RefreshExitIpAsync();
            }
            finally
            {
                SetBusy(false);
                UpdateConnectionUi();
            }
        }
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            if (args != null && args.Length > 0 && string.Equals(args[0], "--probe", StringComparison.OrdinalIgnoreCase))
            {
                var nodes = VpnEngine.FetchLiveJpNodesAsync().GetAwaiter().GetResult();
                var ip = VpnEngine.FetchExitIpAsync().GetAwaiter().GetResult();
                Console.WriteLine("LIVE_JP_NODES=" + nodes.Count);
                foreach (var n in nodes.Take(5)) Console.WriteLine("  " + n.ToString());
                if (ip != null) Console.WriteLine("EXIT_IP=" + ip.CountryCode + " " + VpnEngine.MaskHomeIp(ip.Ip, ip.CountryCode));
                return nodes.Count > 0 ? 0 : 2;
            }

            var app = new Application();
            var controller = new BoutiqueController();
            app.Run(controller.Window);
            return 0;
        }
    }
}
