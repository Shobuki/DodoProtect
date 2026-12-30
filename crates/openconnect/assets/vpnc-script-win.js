// Based on https://gitlab.com/openconnect/vpnc-scripts/-/blob/6cdb2fe2d75be324564fe27ff85a5e1bb17a66b0/vpnc-script-win.js
// Routing, IP and DNS configuration for OpenConnect (Windows JScript / ES3).
// Originally part of vpnc source code:
// © 2007-2008 Maurice Massar, Jörg Mayer, Antonio Borneo, et al.
// © 2014 David Woodhouse <dwmw2@infradead.org>
// © 2020-2022 Daniel Lenski <dlenski@gmail.com> et al.
// Previous local updates (2025-07-27): Malcolm Chan <mmwelt@gmail.com>.
// Local changes: idempotent interface-scoped cleanup and live routing modes.
// Physical endpoint/exclusion routes are deliberately retained in ActiveStore:
// another independent VPN window may still need the same physical bypass.

var accumulatedExitCode = 0;
var ws = WScript.CreateObject("WScript.Shell");
var env = ws.Environment("Process");
var comspec = ws.ExpandEnvironmentStrings("%comspec%");
var validateOnly = false;

function run(cmd) {
    if (validateOnly) return "";
    var process = ws.Exec(comspec + " /C \"" + cmd + "\" 2>&1");
    process.StdIn.Close();
    var output = process.StdOut.ReadAll();
    if (process.ExitCode != 0) {
        accumulatedExitCode = 1;
        WScript.Echo(cmd + " failed (" + process.ExitCode + "): " + output);
        throw new Error("Windows network configuration failed");
    }
    return output;
}

function ps(body) {
    // All interpolated inputs below are validated numbers, IPs, prefixes or
    // DNS labels. No portal-provided text is evaluated as a shell command.
    return run("powershell.exe -NoLogo -NoProfile -NonInteractive -Command \"" +
        "$ErrorActionPreference='Stop'; " + body + "\"");
}

function integer(input, minimum, maximum) {
    if (!/^\d+$/.test(input) || Number(input) < minimum || Number(input) > maximum)
        throw new Error("Invalid integer in network configuration: " + input);
    return String(Number(input));
}

function ip4(input) {
    var parts = input.split(".");
    if (parts.length != 4) throw new Error("Invalid IPv4 address");
    for (var i = 0; i < 4; i++) parts[i] = integer(parts[i], 0, 255);
    return parts.join(".");
}

function ip6(input) {
    if (!/^[0-9a-fA-F:]+$/.test(input) || input.indexOf(":") == -1)
        throw new Error("Invalid IPv6 address");
    return input;
}

function address(input) {
    return input.indexOf(":") == -1 ? ip4(input) : ip6(input);
}

function prefix6(input) {
    var parts = input.split("/");
    if (parts.length != 2) throw new Error("Invalid IPv6 prefix");
    return ip6(parts[0]) + "/" + integer(parts[1], 0, 128);
}

function maskLength(mask) {
    var parts = ip4(mask).split(".");
    var length = 0, ended = false;
    for (var i = 0; i < 4; i++) {
        for (var bit = 7; bit >= 0; bit--) {
            if ((Number(parts[i]) & (1 << bit)) != 0) {
                if (ended) throw new Error("Non-contiguous IPv4 mask");
                length++;
            } else ended = true;
        }
    }
    return length;
}

function prefix4(network, mask) {
    var parts = ip4(network).split(".");
    var masks = ip4(mask).split(".");
    for (var i = 0; i < 4; i++) parts[i] = Number(parts[i]) & Number(masks[i]);
    return parts.join(".") + "/" + maskLength(mask);
}

function count(name) {
    return env(name) ? Number(integer(env(name), 0, 4096)) : 0;
}

var index, internal4, internal6, netmask;

function routeSpec(routes, prefix, nextHop) {
    routes.push({ prefix: prefix, nextHop: nextHop || "::" });
}

function physicalRoute(prefix, remote) {
    // Only hardware adapters qualify; never use this or another Wintun as the
    // physical gateway when a different process already owns full routing.
    // Prefer the best physical path for the actual remote, including on-link
    // LAN endpoints; otherwise choose the lowest combined-metric default.
    ps("$physical=@(Get-NetAdapter -Physical -ErrorAction Stop | ForEach-Object { $_.ifIndex }); " +
        "$best=@(Find-NetRoute -RemoteIPAddress '" + remote + "' -ErrorAction Stop | " +
        "Where-Object { $_.DestinationPrefix -and $physical -contains $_.InterfaceIndex -and $_.InterfaceIndex -ne " + index + " }); " +
        "if (-not $best.Count) { $best=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | " +
        "Where-Object { $physical -contains $_.InterfaceIndex -and $_.DestinationPrefix -eq '" +
        (remote.indexOf(":") == -1 ? "0.0.0.0/0" : "::/0") + "' } | " +
        "Sort-Object @{Expression={ $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex " +
        "-AddressFamily $_.AddressFamily -ErrorAction Stop).InterfaceMetric }}) }; " +
        "if (-not $best.Count) { throw 'No physical gateway is available for the VPN bypass' }; " +
        "$best=$best[0]; $existing=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { " +
        "$_.DestinationPrefix -eq '" + prefix + "' -and $_.InterfaceIndex -eq $best.InterfaceIndex -and $_.NextHop -eq $best.NextHop }); " +
        "if (-not $existing.Count) { try { New-NetRoute -PolicyStore ActiveStore -DestinationPrefix '" + prefix +
        "' -InterfaceIndex $best.InterfaceIndex -NextHop $best.NextHop -RouteMetric 1 -ErrorAction Stop | Out-Null } catch { " +
        // Another window can create the same bypass between lookup and add.
        // Only accept that race when the exact desired physical tuple exists.
        "$existing=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq '" + prefix +
        "' -and $_.InterfaceIndex -eq $best.InterfaceIndex -and $_.NextHop -eq $best.NextHop }); if (-not $existing.Count) { throw } } }");
}

function bypass() {
    if (!env("VPNGATEWAY")) throw new Error("VPNGATEWAY is required to protect endpoint reachability");
    var gateway = address(env("VPNGATEWAY"));
    physicalRoute(gateway + (gateway.indexOf(":") == -1 ? "/32" : "/128"), gateway);
}

function clearDns() {
    ps("Set-DnsClientServerAddress -InterfaceIndex " + index + " -ResetServerAddresses -ErrorAction Stop");
    run("netsh interface ipv4 set winsservers " + index + " source=static address=none");
    // Empty suffix works on Set-DnsClient; there is no
    // -ResetConnectionSpecificSuffix parameter in Windows PowerShell.
    ps("Set-DnsClient -InterfaceIndex " + index + " -ConnectionSpecificSuffix '' -ErrorAction Stop");
}

function tunnelRoutes(remove) {
    var routes = [];
    var n4 = count("CISCO_SPLIT_INC");
    if (n4 > 0) {
        for (var i = 0; i < n4; i++)
            routeSpec(routes, prefix4(env("CISCO_SPLIT_INC_" + i + "_ADDR"), env("CISCO_SPLIT_INC_" + i + "_MASK")), internal4);
    } else routeSpec(routes, "0.0.0.0/0", internal4);
    if (internal6) {
        if (env("INTERNAL_IP6_NETMASK")) {
            var prefix = prefix6(env("INTERNAL_IP6_NETMASK"));
            if (!/\/128$/.test(prefix)) routeSpec(routes, prefix, null);
        }
        var n6 = count("CISCO_IPV6_SPLIT_INC");
        if (n6 > 0) {
            for (var i = 0; i < n6; i++)
                routeSpec(routes, ip6(env("CISCO_IPV6_SPLIT_INC_" + i + "_ADDR")) + "/" +
                    integer(env("CISCO_IPV6_SPLIT_INC_" + i + "_MASKLEN"), 0, 128), null);
        } else routeSpec(routes, "2000::/3", "fe80::8");
    }

    if (!routes.length) return;
    // Starting a PowerShell process for every portal route made gateways with
    // many split routes spend tens of seconds in setup. Read this interface's
    // routes once, then apply the full route list in a single PowerShell process.
    var desired = [];
    for (var i = 0; i < routes.length; i++) {
        desired.push(routes[i].prefix + "|" + routes[i].nextHop);
    }
    var apply = remove ?
        "if ($routeMatches.Count) { $routeMatches | Remove-NetRoute -Confirm:$false -ErrorAction Stop; " +
            "$currentRoutes = @($currentRoutes | Where-Object { $_.DestinationPrefix -ne $prefix -or $_.NextHop -ne $nextHop }) }" :
        "if (-not $routeMatches.Count) { $newRoute = New-NetRoute -PolicyStore ActiveStore -InterfaceIndex " +
            index + " -DestinationPrefix $prefix -NextHop $nextHop -RouteMetric 1 -ErrorAction Stop; $currentRoutes += $newRoute }";
    ps("$desiredRoutes = @('" + desired.join("','") + "'); " +
        "$currentRoutes = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq " + index + " }); " +
        "foreach ($spec in $desiredRoutes) { $parts = $spec -split '\\|', 2; $prefix = $parts[0]; $nextHop = $parts[1]; " +
        "$routeMatches = @($currentRoutes | Where-Object { $_.DestinationPrefix -eq $prefix -and $_.NextHop -eq $nextHop }); " +
        apply + " }");
}

function configure() {
    maskLength(netmask); // Validate before passing a netmask to netsh.
    if (!validateOnly && env("CISCO_BANNER")) WScript.Echo(env("CISCO_BANNER"));
    bypass(); // Must be present BEFORE adding portal routes or any default.
    if (env("INTERNAL_IP4_MTU") && env("INTERNAL_IP4_MTU") != "0") {
        var mtu = integer(env("INTERNAL_IP4_MTU"), 576, 9000);
        run("netsh interface ipv4 set subinterface " + index + " mtu=" + mtu + " store=active");
        if (internal6) run("netsh interface ipv6 set subinterface " + index + " mtu=" + mtu + " store=active");
    }
    // A portal default needs a lower combined route/interface metric than
    // the physical default. Split includes do not require a global preference.
    if (count("CISCO_SPLIT_INC") == 0)
        run("netsh interface ipv4 set interface " + index + " metric=1 store=active");
    if (internal6 && count("CISCO_IPV6_SPLIT_INC") == 0)
        run("netsh interface ipv6 set interface " + index + " metric=1 store=active");
    // Never set an interface gateway implicitly: explicit routes below honor
    // portal split includes rather than accidentally creating a global 0/0.
    run("netsh interface ip set address " + index + " static " + internal4 + " " + netmask + " store=active");
    if (internal6)
        run("netsh interface ipv6 set address " + index + " " + internal6 + " store=active");
    tunnelRoutes(false);
    for (var i = 0; i < count("CISCO_SPLIT_EXC"); i++) {
        var network = ip4(env("CISCO_SPLIT_EXC_" + i + "_ADDR"));
        physicalRoute(prefix4(network, env("CISCO_SPLIT_EXC_" + i + "_MASK")), network);
    }
    for (var i = 0; i < count("CISCO_IPV6_SPLIT_EXC"); i++) {
        var network = ip6(env("CISCO_IPV6_SPLIT_EXC_" + i + "_ADDR"));
        physicalRoute(network + "/" + integer(env("CISCO_IPV6_SPLIT_EXC_" + i + "_MASKLEN"), 0, 128), network);
    }
    clearDns();
    if (env("INTERNAL_IP4_NBNS")) {
        var wins = env("INTERNAL_IP4_NBNS").split(/\s+/);
        for (var i = 0; i < wins.length; i++) if (wins[i])
            run("netsh interface ipv4 add winsservers " + index + " " + ip4(wins[i]));
    }
    if (env("INTERNAL_IP4_DNS")) {
        var dns = env("INTERNAL_IP4_DNS").split(/\s+/);
        for (var i = 0; i < dns.length; i++) if (dns[i]) {
            var server = address(dns[i]);
            run("netsh interface " + (server.indexOf(":") == -1 ? "ipv4" : "ipv6") +
                " add dnsservers " + index + " " + server + " validate=no");
        }
    }
    if (env("CISCO_DEF_DOMAIN")) {
        var domain = env("CISCO_DEF_DOMAIN").replace(/\.$/, "");
        if (domain.length > 253 || !/^[A-Za-z0-9.-]+$/.test(domain)) throw new Error("Invalid VPN DNS suffix");
        var labels = domain.split(".");
        for (var i = 0; i < labels.length; i++)
            if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(labels[i])) throw new Error("Invalid VPN DNS suffix label");
        ps("Set-DnsClient -InterfaceIndex " + index + " -ConnectionSpecificSuffix '" + domain + "' -ErrorAction Stop");
    }
}

function cleanup() {
    // No global route delete, and no physical bypass delete. Remove only the
    // routes described by this session snapshot on this session's interface.
    // Idempotence permits cleanup after partial setup and failed rollback.
    // Setup validates every input before issuing its first command. A snapshot
    // that fails that validation cannot have installed any tunnel routes; still
    // allow idempotent DNS/address cleanup so an initial error can release its
    // ownership lease. Never swallow an actual deletion/PowerShell failure.
    var valid = true;
    validateOnly = true;
    try { configure(); } catch (error) { valid = false; }
    validateOnly = false;
    if (valid) tunnelRoutes(true);
    clearDns(); // Always clear both DNS families and suffix on downgrade/exit.
    ps("Get-NetIPAddress -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq " + index +
        " -and $_.IPAddress -eq '" + internal4 + "' } | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop");
    if (internal6)
        ps("Get-NetIPAddress -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq " + index +
            " -and $_.IPAddress -eq '" + internal6 + "' } | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop");
}

try {
    var reason = env("reason");
    if (reason == "connect" || reason == "reconnect" || reason == "disconnect" || reason == "host-disconnect" || reason == "bypass") {
        index = integer(env("TUNIDX"), 1, 4294967295);
        if (reason == "bypass") bypass();
        else {
            internal4 = ip4(env("INTERNAL_IP4_ADDRESS"));
            netmask = ip4(env("INTERNAL_IP4_NETMASK") || "255.255.255.255");
            internal6 = env("INTERNAL_IP6_ADDRESS") ? ip6(env("INTERNAL_IP6_ADDRESS")) : "";
            if (reason == "disconnect") cleanup();
            else if (reason == "host-disconnect") {
                clearDns();
                ps("Get-NetIPAddress -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq " + index +
                    " -and $_.IPAddress -eq '" + internal4 + "' } | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop");
            } else {
                // Validate the complete portal plan (including late DNS and
                // suffix inputs) without running even the endpoint command.
                validateOnly = true;
                configure();
                validateOnly = false;
                configure();
            }
        }
    }
} catch (error) {
    accumulatedExitCode = 1;
    WScript.Echo("VPN network configuration failed: " + error.message);
}
WScript.Quit(accumulatedExitCode);
