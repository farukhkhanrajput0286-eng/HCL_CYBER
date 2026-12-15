<#
.SYNOPSIS
    Approved Windows Network Utility Runner for Project 16: Network Segmentation Verification.
.DESCRIPTION
    Runs Test-NetConnection against the 21 cross-segment rules in
    config/intended_access_rules.json and compares actual reachability against intended policy.
#>
param(
    [ValidateSet("Live", "LoopbackCheck")]
    [string]$Mode = "Live"
)

$ErrorActionPreference = "SilentlyContinue"
$RootDir = Split-Path -Parent $PSScriptRoot
$Topology = Get-Content (Join-Path $RootDir "config\lab_topology.json") -Raw | ConvertFrom-Json
$Policy   = Get-Content (Join-Path $RootDir "config\intended_access_rules.json") -Raw | ConvertFrom-Json

$HostMap = @{}
foreach ($seg in $Topology.segments) {
    foreach ($h in $seg.hosts) {
        $HostMap[$h.hostname] = $h
    }
}

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Project 16: Approved PowerShell Connectivity Check ($Mode Mode)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

$Mismatches = @()

foreach ($rule in $Policy.rules) {
    $hostObj = $HostMap[$rule.target_host]
    $targetIp = if ($Mode -eq "LoopbackCheck") { "127.0.0.1" } else { $rule.ip }
    $targetPort = [int]$rule.port
    if ($Mode -eq "LoopbackCheck" -and $hostObj) {
        $svc = $hostObj.services | Where-Object { [int]$_.port -eq $targetPort } | Select-Object -First 1
        if ($svc) { $targetPort = [int]$svc.demo_port }
    }

    Write-Host -NoNewline "[$($rule.rule_id)] $($rule.source) -> $($rule.destination):$($rule.port) ($targetIp) ... "
    $tnc = Test-NetConnection -ComputerName $targetIp -Port $targetPort -WarningAction SilentlyContinue
    $actual = if ($tnc.TcpTestSucceeded) { "ALLOWED" } else { "BLOCKED" }

    if ($actual -eq $rule.intended) {
        Write-Host "OK (Intended=$($rule.intended), Actual=$actual)" -ForegroundColor Green
    } else {
        Write-Host "MISMATCH (Intended=$($rule.intended), Actual=$actual)" -ForegroundColor Red
        $Mismatches += [PSCustomObject]@{
            RuleId   = $rule.rule_id
            Key      = $rule.key
            Intended = $rule.intended
            Actual   = $actual
            Finding  = $rule.finding_id
        }
    }
}

Write-Host "`nSummary: $($Policy.rules.Count - $Mismatches.Count)/$($Policy.rules.Count) tests match policy." -ForegroundColor Yellow
if ($Mismatches.Count -gt 0) {
    $Mismatches | Format-Table -AutoSize
}
