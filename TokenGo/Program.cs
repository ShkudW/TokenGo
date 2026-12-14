using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

public static class PrtExtractor
{
    // --- COM: MicrosoftAccountTokenProvider (Windows Token Broker) ---
    [ComImport, Guid("A9927F85-A304-4390-8B23-A75F1C668600")]
    private class WindowsTokenProvider { }

    [ComImport, Guid("CDAECE56-4EDF-43DF-B113-88E4556FA1BB"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IProofOfPossessionCookieInfoManager
    {
        [PreserveSig]
        int GetCookieInfoForUri(
            [MarshalAs(UnmanagedType.LPWStr)] string uri,
            out uint cookieInfoCount,
            out IntPtr output);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PoPCookieInfo
    {
        public IntPtr Name;
        public IntPtr Data;
        public uint Flags;
        public IntPtr P3PHeader;
    }

    public static async Task<string> GetPrtTokenAsync()
    {
        try
        {
            return await GetPrtTokenFromTokenProviderAsync().ConfigureAwait(false);
        }
        catch
        {
            return await GetPrtTokenFromBrowserCoreAsync().ConfigureAwait(false);
        }
    }

    private static async Task<string> GetPrtTokenFromTokenProviderAsync()
    {
        string nonce = await GetNonceAsync().ConfigureAwait(false);
        string uri = "https://login.microsoftonline.com/common/oauth2/authorize?sso_nonce="
                   + Uri.EscapeDataString(nonce);

        var provider = (IProofOfPossessionCookieInfoManager)new WindowsTokenProvider();
        int hr = provider.GetCookieInfoForUri(uri, out uint count, out IntPtr ptr);
        if (hr != 0) throw new COMException("GetCookieInfoForUri failed", hr);
        if (ptr == IntPtr.Zero) throw new InvalidOperationException("No cookie info returned.");

        try
        {
            IntPtr cur = ptr;
            int size = Marshal.SizeOf<PoPCookieInfo>();

            for (int i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<PoPCookieInfo>(cur);
                string name = Marshal.PtrToStringUni(info.Name);
                string data = Marshal.PtrToStringUni(info.Data);

                Marshal.FreeCoTaskMem(info.Name);
                Marshal.FreeCoTaskMem(info.Data);
                Marshal.FreeCoTaskMem(info.P3PHeader);

                if (name != null &&
                    name.IndexOf("x-ms-RefreshTokenCredential",
                                 StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return SplitCookieData(data);
                }

                cur = IntPtr.Add(cur, size);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(ptr);
        }

        throw new InvalidOperationException(
            "PRT cookie not found. Is the device Entra-joined/Hybrid-joined and the user signed in?");
    }

    private static async Task<string> GetPrtTokenFromBrowserCoreAsync()
    {
        string nonce = await GetNonceAsync().ConfigureAwait(false);

        string[] candidates =
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                         @"Windows Security\BrowserCore\browsercore.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                         @"BrowserCore\browsercore.exe")
        };

        string exe = candidates.FirstOrDefault(File.Exists)
            ?? throw new FileNotFoundException("browsercore.exe not found.");

        string request =
            "{\"method\":\"GetCookies\"," +
            "\"uri\":\"https://login.microsoftonline.com/common/oauth2/authorize?sso_nonce=" +
            nonce + "\"," +
            "\"sender\":\"https://login.microsoftonline.com\"}";

        byte[] requestBytes = Encoding.UTF8.GetBytes(request);

        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true
        };

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException("Could not start BrowserCore.");

        using (Stream stdin = process.StandardInput.BaseStream)
        {
            // 4-byte length prefix (little-endian)
            stdin.Write(BitConverter.GetBytes(requestBytes.Length), 0, 4);
            stdin.Write(requestBytes, 0, requestBytes.Length);
            stdin.Flush();
        }

        string output = await process.StandardOutput.ReadToEndAsync().ConfigureAwait(false);
        process.WaitForExit();

        int jsonStart = output.IndexOf('{');
        if (jsonStart < 0)
            throw new InvalidOperationException("Unexpected BrowserCore output: " + output);

        using var doc = JsonDocument.Parse(output.Substring(jsonStart));
        JsonElement root = doc.RootElement;

        if (root.TryGetProperty("status", out JsonElement status) &&
            status.ValueKind == JsonValueKind.String &&
            status.GetString() == "Fail")
        {
            string code = root.TryGetProperty("code", out var c) ? c.GetString() : "";
            string desc = root.TryGetProperty("description", out var d) ? d.GetString() : "";
            throw new InvalidOperationException($"BrowserCore failed: {code} {desc}");
        }

        if (!root.TryGetProperty("response", out JsonElement response) ||
            response.ValueKind != JsonValueKind.Array)
            throw new InvalidOperationException("No response array from BrowserCore.");

        foreach (JsonElement cookie in response.EnumerateArray())
        {
            string name = cookie.TryGetProperty("name", out var n) ? n.GetString() : null;
            if (name != null &&
                name.IndexOf("x-ms-RefreshTokenCredential",
                             StringComparison.OrdinalIgnoreCase) >= 0)
            {
                string data = cookie.GetProperty("data").GetString();
                return SplitCookieData(data);
            }
        }

        throw new InvalidOperationException("PRT cookie not found in BrowserCore response.");
    }

    private static string SplitCookieData(string data)
    {
        if (data == null) throw new InvalidOperationException("Empty PRT cookie data.");
        int semicolon = data.IndexOf(';');
        return semicolon >= 0 ? data.Substring(0, semicolon) : data;
    }

    /// <summary>מקבל nonce מ-Entra ID (grant_type=srv_challenge).</summary>
    private static async Task<string> GetNonceAsync()
    {
        using var http = new HttpClient();
        using var content = new StringContent(
            "grant_type=srv_challenge", Encoding.UTF8, "application/x-www-form-urlencoded");
        using var response = await http.PostAsync(
            "https://login.microsoftonline.com/common/oauth2/token", content)
            .ConfigureAwait(false);

        string body = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException(
                $"Nonce request failed: {(int)response.StatusCode} {body}");

        using var doc = JsonDocument.Parse(body);
        if (doc.RootElement.TryGetProperty("Nonce", out var nonce) ||
            doc.RootElement.TryGetProperty("nonce", out nonce))
            return nonce.GetString();

        throw new InvalidOperationException("Nonce missing from response: " + body);
    }

    public static async Task<(string AccessToken, string RefreshToken)> ExchangePrtAsync(
        string prtCookie,
        string clientId,
        string resource,
        string redirectUri,
        string tenant = "common")
    {
        string nonce = GetJwtPayloadValue(prtCookie, "request_nonce");

        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var http = new HttpClient(handler);

        string authorizeUrl =
            $"https://login.microsoftonline.com/{tenant}/oauth2/authorize" +
            $"?resource={Uri.EscapeDataString(resource)}" +
            $"&client_id={Uri.EscapeDataString(clientId)}" +
            "&response_type=code" +
            $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
            $"&client-request-id={Guid.NewGuid()}" +
            $"&mscrid={Guid.NewGuid()}";

        if (!string.IsNullOrEmpty(nonce))
            authorizeUrl += "&sso_nonce=" + Uri.EscapeDataString(nonce);

        string location;
        using (var request = new HttpRequestMessage(HttpMethod.Get, authorizeUrl))
        {
            request.Headers.TryAddWithoutValidation(
                "x-ms-RefreshTokenCredential", prtCookie);

            using var response = await http.SendAsync(request).ConfigureAwait(false);

            if (response.StatusCode != HttpStatusCode.Found &&
                response.StatusCode != HttpStatusCode.Redirect &&
                response.StatusCode != HttpStatusCode.SeeOther &&
                response.StatusCode != HttpStatusCode.MovedPermanently)
            {
                string error = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                throw new InvalidOperationException(
                    $"PRT exchange failed ({(int)response.StatusCode}): {error}");
            }

            location = response.Headers.Location?.ToString();
        }

        if (location == null)
            throw new InvalidOperationException("No redirect location from authorize endpoint.");

        int q = location.IndexOf('?');
        string code = q >= 0 ? GetQueryValue(location.Substring(q), "code") : null;
        if (string.IsNullOrEmpty(code))
            throw new InvalidOperationException("Authorization code not found in redirect.");

        using var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = clientId,
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri
        });

        using var tokenResponse = await http.PostAsync(
            $"https://login.microsoftonline.com/{tenant}/oauth2/token", tokenContent)
            .ConfigureAwait(false);

        string tokenBody = await tokenResponse.Content.ReadAsStringAsync().ConfigureAwait(false);
        if (!tokenResponse.IsSuccessStatusCode)
            throw new InvalidOperationException(
                $"Token request failed ({(int)tokenResponse.StatusCode}): {tokenBody}");

        using var doc = JsonDocument.Parse(tokenBody);
        string accessToken = doc.RootElement.GetProperty("access_token").GetString();
        string refreshToken = doc.RootElement.TryGetProperty("refresh_token", out var rt)
            ? rt.GetString()
            : null;

        return (accessToken, refreshToken);
    }

    private static string GetQueryValue(string query, string key)
    {
        foreach (string pair in query.TrimStart('?').Split('&'))
        {
            string[] kv = pair.Split(new[] { '=' }, 2);
            if (kv.Length == 2 &&
                Uri.UnescapeDataString(kv[0]).Equals(key, StringComparison.OrdinalIgnoreCase))
            {
                return Uri.UnescapeDataString(kv[1].Replace('+', ' '));
            }
        }
        return null;
    }

    private static string GetJwtPayloadValue(string jwt, string name)
    {
        if (string.IsNullOrEmpty(jwt)) return null;
        string[] parts = jwt.Split('.');
        if (parts.Length < 2) return null;

        string payload = parts[1].Replace('-', '+').Replace('_', '/');
        switch (payload.Length % 4)
        {
            case 2: payload += "=="; break;
            case 3: payload += "="; break;
        }

        try
        {
            byte[] bytes = Convert.FromBase64String(payload);
            using var doc = JsonDocument.Parse(bytes);
            return doc.RootElement.TryGetProperty(name, out var v) &&
                   v.ValueKind == JsonValueKind.String
                ? v.GetString()
                : null;
        }
        catch
        {
            return null;
        }
    }
}

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        // מומלץ ב-.NET Framework
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;

        try
        {
            string prt = await PrtExtractor.GetPrtTokenAsync();

            Console.WriteLine();
            Console.WriteLine($"PRT (length {prt.Length})");
            Console.WriteLine(prt);

            var (access, refresh) = await PrtExtractor.ExchangePrtAsync(
                prt,
                clientId: "1fec8e78-bce4-4aaf-ab1b-5451cc387264",
                resource: "https://api.spaces.skype.com",
                redirectUri: "https://login.microsoftonline.com/common/oauth2/nativeclient");

            Console.WriteLine();
            Console.WriteLine("ACCESS TOKEN:");
            Console.WriteLine(access ?? "(null)");

            Console.WriteLine();
            Console.WriteLine("REFRESH TOKEN:");
            Console.WriteLine(refresh ?? "(null)");

            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("ERROR: " + ex);
            return 1;
        }
    }
}