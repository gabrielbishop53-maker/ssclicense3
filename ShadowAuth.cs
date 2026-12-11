// SHADOWSEC LICENSE - C# client (.NET Framework 4.7.2+ / .NET 6+)
using System;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32;

public static class ShadowAuth
{
    // ISI DENGAN URL & API KEY DARI DASHBOARD
    const string ApiUrl = "https://domain-kamu.vercel.app/api/v1/auth";
    const string ApiKey = "SHADOW-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";

    static readonly HttpClient Http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };

    public static string GetHwid()
    {
        string guid = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography", "MachineGuid", "")?.ToString() ?? "";
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(guid + Environment.MachineName))).Replace("-", "");
    }

    static string Esc(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"");

    public static async Task<(bool ok, string message)> LoginAsync(string user, string pass)
    {
        try
        {
            string json = $"{{\"apikey\":\"{Esc(ApiKey)}\",\"username\":\"{Esc(user)}\",\"password\":\"{Esc(pass)}\",\"hwid\":\"{GetHwid()}\"}}";
            var res = await Http.PostAsync(ApiUrl, new StringContent(json, Encoding.UTF8, "application/json"));
            string body = await res.Content.ReadAsStringAsync();
            bool ok = Regex.IsMatch(body, "\"success\"\\s*:\\s*true");
            var m = Regex.Match(body, "\"message\"\\s*:\\s*\"(.*?)\"");
            return (ok, m.Success ? m.Groups[1].Value : "Response tidak valid");
        }
        catch (Exception ex) { return (false, "Koneksi gagal: " + ex.Message); }
    }
}

// Contoh pemakaian (Console):
// class Program {
//   static async Task Main() {
//     Console.Write("User: "); var u = Console.ReadLine();
//     Console.Write("Pass: "); var p = Console.ReadLine();
//     var (ok, msg) = await ShadowAuth.LoginAsync(u, p);
//     Console.WriteLine(msg);
//     if (!ok) Environment.Exit(0);
//     // ... lanjut program
//   }
// }
