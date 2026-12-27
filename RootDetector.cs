using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using UnityEngine;
using UnityEngine.Events;

public class RootDetector : MonoBehaviour
{
    [Serializable] public class ReportEvent : UnityEvent<int, string> { }

    [Tooltip("SHA-256 of your release signing cert (hex, no colons). Empty = skip.")]
    public string expectedCertSha256 = "";
    public float rescanSeconds = 30f;
    public int flagThreshold = 50;
    public ReportEvent onFlagged;

    [Serializable] public class MinBuild { public string device; public long incremental; }

    [Tooltip("Oldest OS build allowed per codename. Update from your server.")]
    public MinBuild[] minBuilds =
    {
        new MinBuild { device = "eureka",  incremental = 53145330034700520 }, // Quest 3
        new MinBuild { device = "panther", incremental = 4183210022500610 }   // Quest 3S
    };
    public UnityEvent onOutdatedOs;

    // Matched against launcher app names, so package renames matter less.
    static readonly string[] RootLabels =
    {
        "singularity", "tiramisu", "lantern", "pisces", "rootbeer",
        "horizonx", "horizon x", "sukisu", "kernelsu", "magisk"
    };

    static readonly string[] SuPaths =
    {
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/system/sd/xbin/su", "/system/bin/failsafe/su", "/data/local/su",
        "/data/local/bin/su", "/data/local/xbin/su", "/system/app/Superuser.apk",
        "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap",
        "/data/adb/ksud"
    };

    // Every name here must also be in the manifest <queries> block.
    static readonly string[] RootPackages =
    {
        "com.topjohnwu.magisk", "io.github.vvb2060.magisk", "me.weishu.kernelsu",
        "me.bmax.apatch", "eu.chainfire.supersu", "com.koushikdutta.superuser",
        "com.noshufou.android.su", "com.kingroot.kinguser", "com.kingo.root",
        "org.lsposed.manager", "de.robv.android.xposed.installer",
        "moe.shizuku.privileged.api",
        "com.jamman.horizonx", "com.sukisu.nova", "com.sukisu.nova.pr",
        "com.sukisu.ultra", "com.rifsxd.ksunext"
    };

    static readonly string[] BadMaps =
    {
        "frida", "gum-js-loop", "xposed", "lsposed", "zygisk", "riru",
        "substrate", "libdobby"
    };

    readonly List<string> hits = new List<string>();
    int score;

    IEnumerator Start()
    {
        var wait = new WaitForSecondsRealtime(rescanSeconds);
        while (true)
        {
            Scan();
            yield return wait;
        }
    }

    public void Scan()
    {
#if UNITY_ANDROID && !UNITY_EDITOR
        hits.Clear();
        score = 0;

        Run(CheckSuFiles);
        Run(CheckPackages);
        Run(CheckBuildAndProps);
        Run(CheckMounts);
        Run(CheckAdb);
        Run(CheckDebugger);
        Run(CheckMaps);
        Run(CheckFridaPort);
        Run(CheckSignature);
        Run(CheckAppLabels);
        Run(CheckSelinux);
        Run(CheckOsVersion);

        if (score >= flagThreshold)
            onFlagged?.Invoke(score, string.Join(",", hits));
#endif
    }

    // One failing check must not stop the others.
    void Run(Action check)
    {
        try { check(); }
        catch (Exception e) { Debug.LogWarning($"[AC] {check.Method.Name}: {e.Message}"); }
    }

    void Flag(string reason, int weight)
    {
        hits.Add(reason);
        score += weight;
    }

    static AndroidJavaObject Activity()
    {
        using (var player = new AndroidJavaClass("com.unity3d.player.UnityPlayer"))
            return player.GetStatic<AndroidJavaObject>("currentActivity");
    }

    void CheckSuFiles()
    {
        foreach (var path in SuPaths)
            if (File.Exists(path) || Directory.Exists(path))
                Flag("su_path:" + path, 60);

        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(':'))
            if (dir.Length > 0 && File.Exists(dir + "/su"))
                Flag("su_in_PATH:" + dir, 60);
    }

    void CheckPackages()
    {
        using (var activity = Activity())
        using (var pm = activity.Call<AndroidJavaObject>("getPackageManager"))
        {
            foreach (var pkg in RootPackages)
            {
                try
                {
                    using (pm.Call<AndroidJavaObject>("getPackageInfo", pkg, 0))
                        Flag("root_app:" + pkg, 50);
                }
                catch (AndroidJavaException) { } // not installed
            }
        }
    }

    void CheckAppLabels()
    {
        using (var activity = Activity())
        using (var pm = activity.Call<AndroidJavaObject>("getPackageManager"))
        using (var intent = new AndroidJavaObject("android.content.Intent", "android.intent.action.MAIN"))
        {
            foreach (var category in new[] { "android.intent.category.LAUNCHER", "android.intent.category.INFO" })
            {
                using (intent.Call<AndroidJavaObject>("addCategory", category))
                using (var list = pm.Call<AndroidJavaObject>("queryIntentActivities", intent, 0))
                {
                    int count = list.Call<int>("size");
                    for (int i = 0; i < count; i++)
                    {
                        using (var app = list.Call<AndroidJavaObject>("get", i))
                        using (var label = app.Call<AndroidJavaObject>("loadLabel", pm))
                        {
                            var name = label.Call<string>("toString").ToLowerInvariant();
                            foreach (var bad in RootLabels)
                                if (name.Contains(bad)) { Flag("root_label:" + bad, 50); break; }
                        }
                    }
                }
                intent.Call("removeCategory", category);
            }
        }
    }

    // Kernel exploits often leave SELinux permissive.
    void CheckSelinux()
    {
        if (File.ReadAllText("/sys/fs/selinux/enforce").Trim() == "0")
            Flag("selinux_permissive", 80);
    }

    void CheckOsVersion()
    {
        using (var build = new AndroidJavaClass("android.os.Build"))
        using (var version = new AndroidJavaClass("android.os.Build$VERSION"))
        {
            string device = build.GetStatic<string>("DEVICE");
            if (!long.TryParse(version.GetStatic<string>("INCREMENTAL"), out long current)) return;

            foreach (var min in minBuilds)
                if (min.device == device && current < min.incremental)
                {
                    onOutdatedOs?.Invoke();
                    return;
                }
        }
    }

    void CheckBuildAndProps()
    {
        using (var build = new AndroidJavaClass("android.os.Build"))
            if ((build.GetStatic<string>("TAGS") ?? "").Contains("test-keys"))
                Flag("test_keys", 30);

        using (var props = new AndroidJavaClass("android.os.SystemProperties"))
        {
            if (props.CallStatic<string>("get", "ro.debuggable") == "1") Flag("ro_debuggable", 40);
            if (props.CallStatic<string>("get", "ro.secure") == "0") Flag("ro_insecure", 50);
            string boot = props.CallStatic<string>("get", "ro.boot.verifiedbootstate");
            if (boot == "orange" || boot == "red") Flag("boot_" + boot, 40);
        }
    }

    void CheckMounts()
    {
        foreach (var line in File.ReadLines("/proc/self/mounts"))
        {
            var l = line.ToLowerInvariant();
            if (l.Contains("magisk") || l.Contains("kernelsu"))
            {
                Flag("root_mount", 60);
                return;
            }
        }
    }

    // Weighted low: plenty of honest Quest owners have developer mode on.
    void CheckAdb()
    {
        using (var activity = Activity())
        using (var resolver = activity.Call<AndroidJavaObject>("getContentResolver"))
        using (var global = new AndroidJavaClass("android.provider.Settings$Global"))
        {
            if (global.CallStatic<int>("getInt", resolver, "adb_enabled", 0) == 1)
                Flag("adb_enabled", 10);
            if (global.CallStatic<int>("getInt", resolver, "adb_wifi_enabled", 0) == 1)
                Flag("adb_wifi", 10);
        }
    }

    void CheckDebugger()
    {
        using (var debug = new AndroidJavaClass("android.os.Debug"))
            if (debug.CallStatic<bool>("isDebuggerConnected"))
                Flag("java_debugger", 50);

        foreach (var line in File.ReadLines("/proc/self/status"))
            if (line.StartsWith("TracerPid:") && line.Substring(10).Trim() != "0")
                Flag("ptrace_attached", 60);

        using (var activity = Activity())
        using (var info = activity.Call<AndroidJavaObject>("getApplicationInfo"))
            if ((info.Get<int>("flags") & 2) != 0 && !Debug.isDebugBuild) // FLAG_DEBUGGABLE
                Flag("apk_made_debuggable", 80);
    }

    void CheckMaps()
    {
        var found = new HashSet<string>();
        foreach (var line in File.ReadLines("/proc/self/maps"))
        {
            var l = line.ToLowerInvariant();
            foreach (var bad in BadMaps)
                if (l.Contains(bad) && found.Add(bad))
                    Flag("injected:" + bad, 80);
        }
    }

    void CheckFridaPort()
    {
        using (var client = new TcpClient())
        {
            var task = client.ConnectAsync("127.0.0.1", 27042);
            try
            {
                if (task.Wait(100) && client.Connected) Flag("frida_port", 50);
            }
            catch (AggregateException) { } // refused = nothing listening
        }
    }

    void CheckSignature()
    {
        if (string.IsNullOrEmpty(expectedCertSha256)) return;

        using (var activity = Activity())
        using (var pm = activity.Call<AndroidJavaObject>("getPackageManager"))
        using (var info = pm.Call<AndroidJavaObject>("getPackageInfo", Application.identifier, 64))
        {
            var sigs = info.Get<AndroidJavaObject[]>("signatures");
            var signed = sigs[0].Call<sbyte[]>("toByteArray");
            var bytes = new byte[signed.Length];
            Buffer.BlockCopy(signed, 0, bytes, 0, signed.Length);

            using (var sha = SHA256.Create())
            {
                var hash = BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "");
                if (!hash.Equals(expectedCertSha256, StringComparison.OrdinalIgnoreCase))
                    Flag("bad_signature", 100);
            }
            foreach (var s in sigs) s.Dispose();
        }
    }
}
