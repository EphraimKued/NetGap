# ===========================
# NETGAP
# Testing for Port gaps within Your Network
# ===========================

# This function adds colors to indicate the risk/danger of the open ports
function Write-Risk {
    param([string]$Level,[string]$Text)
    switch ($Level) {
        "HIGH"   { Write-Host $Text -ForegroundColor Red }
        "MEDIUM" { Write-Host $Text -ForegroundColor Yellow }
        "LOW"    { Write-Host $Text -ForegroundColor Green }
        default  { Write-Host $Text }
    }
}

# Added a dictionary for common ports using a hashmap
$PortMap = @{
  21 = @{Svc="FTP"; Risk="HIGH";   Why="Legacy file transfer; often plaintext creds."}
  23 = @{Svc="Telnet"; Risk="HIGH";Why="Plaintext remote shell."}
  25 = @{Svc="SMTP"; Risk="MEDIUM";Why="Mail transport; can leak info if exposed."}
  53 = @{Svc="DNS"; Risk="MEDIUM"; Why="Resolver should be local-only."}
  80 = @{Svc="HTTP"; Risk="MEDIUM";Why="Web UI; check auth/HTTPS."}
  135= @{Svc="RPC"; Risk="HIGH";   Why="Windows remote procedure call; common attack vector."}
  139= @{Svc="NetBIOS";Risk="HIGH";Why="Old Windows file sharing surface."}
  445= @{Svc="SMB"; Risk="HIGH";   Why="Common ransomware/bruteforce vector."}
  443= @{Svc="HTTPS";Risk="LOW";   Why="Okay if needed; keep patched."}
  3389=@{Svc="RDP"; Risk="HIGH";   Why="Bruteforce magnet; restrict."}
  5900=@{Svc="VNC"; Risk="HIGH";   Why="Remote desktop; often weak auth."}
  8080=@{Svc="HTTP-Alt";Risk="MEDIUM";Why="Web UI; check auth/HTTPS."}
 1337=@{Svc="TestPort"; Risk="HIGH"; Why="Custom test listener for validation."}

}

# Beginning
Write-Host "=== Basic System + Network Audit ===" -ForegroundColor Cyan
Write-Host ("Computer Name: {0}" -f $env:COMPUTERNAME)
try {
  $os = (Get-ComputerInfo -ErrorAction Stop | Select-Object -ExpandProperty WindowsProductName)
} catch { $os = (Get-CimInstance Win32_OperatingSystem).Caption }
Write-Host ("OS Version:   {0}" -f $os)

# This checks the Firewall status
Write-Host "`nFirewall profiles:" -ForegroundColor Yellow
$profiles = Get-NetFirewallProfile | Select-Object Name, Enabled

foreach ($p in $profiles) {
    if ($p.Enabled -eq $true) {
        Write-Risk "LOW"   (" {0,-8} : Enabled" -f $p.Name)
    }
    else {
        Write-Risk "HIGH"  (" {0,-8} : Disabled" -f $p.Name)
    }
}

# --- listening ports ---
Write-Host "`nListening TCP ports (with process + bind address):" -ForegroundColor Yellow

$procs = Get-Process | Select-Object Id, ProcessName
$pidToName = @{}
$procs | ForEach-Object { $pidToName[$_.Id] = $_.ProcessName }

$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
          Select-Object -Property LocalAddress, LocalPort, OwningProcess -Unique |
          Sort-Object LocalPort
#---why may be used for future extensions---
if (-not $listen) { 
    Write-Host " (none)"
} else {
    foreach ($l in $listen) {
        $port    = $l.LocalPort
        $procId  = $l.OwningProcess
        $proc    = if ($pidToName.ContainsKey($procId)) { $pidToName[$procId] } else { "PID $procId" }
        $addr    = $l.LocalAddress
	
	$port =[int]$l.LocalPort
        if ($PortMap.ContainsKey($port)) {
            $svc  = $PortMap[$port].Svc
            $risk = $PortMap[$port].Risk
            $why  = $PortMap[$port].Why
        } else {
            $svc  = "Other"
            $risk = "LOW"
            $why  = "Unclassified service."
        }

        if ($addr -eq "127.0.0.1") {
            $exposure = "Localhost-only (safe)"
        } else {
            $exposure = "LAN-exposed"
        }

        $line = (" {0,-6} {1,-10} {2,-7} {3,-15} {4,-25} {5}" -f $port, $svc, $risk, $proc, $addr, $exposure)
        Write-Risk $risk $line
    }
}



# Summarize
$counts = @{HIGH=0; MEDIUM=0; LOW=0}

$listen | ForEach-Object {
    $p = [int]$_.LocalPort
    if ($PortMap.ContainsKey($p)) {
        $risk = $PortMap[$p].Risk
    } else {
        $risk = "LOW"
    }
    $counts[$risk]++
}

Write-Host "`nSummary of Findings:" -ForegroundColor Cyan
Write-Risk "HIGH"   (" HIGH   : {0}" -f $counts["HIGH"])
Write-Risk "MEDIUM" (" MEDIUM : {0}" -f $counts["MEDIUM"])
Write-Risk "LOW"    (" LOW    : {0}" -f $counts["LOW"])


Write-Host "`nTip: Anything tagged HIGH deserves a look immediately. If not necessary, disable the service or block it in the firewall." -ForegroundColor DarkCyan
