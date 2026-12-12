# Walks through one attack in the four steps of "How to run each attack live".
#   .\scripts\demo.ps1 -Attack A5
#   .\scripts\demo.ps1 -Attack A7
#   conhost powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Attack A5 -Seconds 12
#       timed instead of Enter, with the windows side by side (for a screen recording)
# Press Enter to go to the next step. The server (and Mallory) get their own window.
# It works in runtime\demo_<attack>, so your normal keys in runtime\ are not touched.
param(
    [Parameter(Mandatory)][ValidateSet("A5", "A7")][string]$Attack,
    [int]$Seconds = 0,     # wait this long between steps instead of for Enter
    [switch]$Auto          # no pauses, for a quick check
)
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { Write-Host "Create .venv first (README section 1)"; exit 1 }
$work = Join-Path $root "runtime\demo_$Attack"
$oldPath = $env:PYTHONPATH
$windows = @{}

# Puts the current console window at a part of the screen (fractions), above other windows.
function Set-Place($x, $y, $w, $h) {
    Add-Type -Namespace Demo -Name Win -MemberDefinition @"
[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int w, int t, uint f);
[DllImport("user32.dll")] public static extern int GetSystemMetrics(int i);
"@
    $sw = [Demo.Win]::GetSystemMetrics(0); $sh = [Demo.Win]::GetSystemMetrics(1)
    [void][Demo.Win]::SetWindowPos([Demo.Win]::GetConsoleWindow(), [IntPtr](-1),
        [int]($sw * $x), [int]($sh * $y), [int]($sw * $w), [int]($sh * $h), 0x40)
}

function Show-Line($line) {
    $text = "$line"
    if ($text -match "sent encrypted frame|keys derived|connection from|closed the connection|^M\d .*(handshake: |connected to)") { return }
    $color = "Gray"
    if ($text -match "WEAK|WITHOUT ANY|NOT CHECKED|NO signature") { $color = "Yellow" }
    if ($text -match "VAULT OPENED|result:") { $color = "Green" }
    if ($text -match "DID NOT OPEN|FAILED|REJECTED|CHEAT|A7:") { $color = "Red" }
    $max = if ($color -eq "Gray") { 110 } else { 230 }
    if ($text.Length -gt $max) { $text = $text.Substring(0, $max) + "..." }
    Write-Host $text -ForegroundColor $color
}
function Wait-Enter($text) {
    if ($Auto) { return }
    if ($Seconds) { Start-Sleep -Seconds $Seconds; return }
    Write-Host ""; Read-Host "[Enter] $text" | Out-Null
}
function Write-Step($title, $lines) {
    Write-Host "`n==== $title ====" -ForegroundColor Cyan
    foreach ($l in $lines) { Write-Host "  $l" -ForegroundColor White }
}
function Start-Window($title, $arguments, $port) {
    $file = Join-Path $work "window_$title.ps1"
    @(
        "`$Host.UI.RawUI.WindowTitle = '$title'"
        "function Show-Line {"
        ${function:Show-Line}.ToString()
        "}"
        "function Set-Place {"
        ${function:Set-Place}.ToString()
        "}"
        $(if ($Seconds) { "Set-Place $($places[$title])" })
        "Write-Host '$title : python -m $arguments' -ForegroundColor Cyan"
        "cmd /c '`"$py`" -u -m $arguments 2>&1' | ForEach-Object { Show-Line `$_ }"
    ) | Set-Content -Encoding utf8 $file
    Write-Host "`n[$title window] python -m $arguments" -ForegroundColor DarkCyan
    $script:windows[$title] = Start-Process conhost -PassThru -WorkingDirectory $work `
        -ArgumentList "powershell -NoProfile -NoExit -ExecutionPolicy Bypass -File `"$file`""
    foreach ($try in 1..40) {
        if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "$title did not start (port $port)"
}
# Prints the real log line as the result, so the script never claims something that did not happen.
function Show-Result($program, $pattern, $text) {
    $hit = Select-String -Path "runtime\logs\$program.log" -Pattern $pattern | Select-Object -Last 1
    if (-not $hit) { throw "expected line not found in $program.log: $pattern" }
    Write-Host "`n$program.log:" -ForegroundColor Cyan
    Show-Line $hit.Line
    foreach ($l in $text) { Write-Host "  $l" -ForegroundColor White }
}
function Stop-Window($title) {
    if ($windows[$title]) { cmd /c "taskkill /T /F /PID $($windows[$title].Id) >nul 2>&1"; $windows.Remove($title) }
    Start-Sleep -Milliseconds 500
}
function Invoke-Member($name, $options, $commands) {
    $do = ($commands | ForEach-Object { "--do `"$_`"" }) -join " "
    Write-Host "`n> python -m treasury.member --name $name $options $do" -ForegroundColor DarkCyan
    cmd /c "`"$py`" -m treasury.member --name $name --login interactive $options $do --do quit 2>&1" |
        ForEach-Object { Show-Line $_ }
}
function Show-Code($file, $pattern, $after) {
    Write-Host "`nThe check, in $file :" -ForegroundColor Cyan
    Select-String -Path (Join-Path $root $file) -Pattern $pattern -Context 0, $after | Select-Object -First 1 |
        ForEach-Object { "$($_.LineNumber): $($_.Line)"; $_.Context.PostContext } |
        ForEach-Object { Write-Host "  $_" -ForegroundColor White }
}

$places = if ($Attack -eq "A5") { @{ SERVER = "0.5 0 0.5 0.95" } }
          else { @{ SERVER = "0.5 0 0.5 0.55"; MALLORY = "0.5 0.55 0.5 0.4" } }
if ($Seconds) { Set-Place 0 0 0.5 0.95; $Host.UI.RawUI.WindowTitle = "DEMO $Attack" }

if (Get-NetTCPConnection -State Listen -LocalPort 5050, 6000 -ErrorAction SilentlyContinue) {
    Write-Host "Port 5050 or 6000 is in use: stop the running server or Mallory first."; exit 1
}
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force $work | Out-Null
Push-Location $work
try {
    $env:PYTHONPATH = $root
    Write-Host "Preparing new keys, certificates, shares and vault ..."
    foreach ($n in "server", "M1", "M2", "M3", "M4", "M5") { cmd /c "`"$py`" -m treasury.keygen --name $n >nul 2>&1" }
    cmd /c "`"$py`" -m treasury.founder --t 3 --n 5 >nul 2>&1"
    if (-not (Test-Path "runtime\public\vault.json")) { Write-Host "Setup failed"; exit 1 }
    Wait-Enter "ready: start recording, then press Enter"

    if ($Attack -eq "A5") {
        Write-Step "A5, step 1: goal and weakness" @(
            "Goal: M3 makes the vault opening fail without being caught.",
            "Weakness: --weak no-proof, members send d_i without a proof.")
        Wait-Enter "step 2: run the attack"
        Write-Step "A5, step 2: weak version" @("M3 sends d_3 * g instead of d_3.")
        Start-Window "SERVER" "treasury.server --weak no-proof" 5050
        Invoke-Member "M1" "--weak no-proof" @("open-vault")
        Invoke-Member "M2" "--weak no-proof" @("open-vault")
        Invoke-Member "M3" "--weak no-proof" @("cheat-vault")
        Write-Step "A5, step 3: damage (look at the SERVER window)" @()
        Show-Result "server" "DID NOT OPEN" @(
            "The vault did not open. All three shares were accepted,",
            "so nobody can tell who cheated.")
        Wait-Enter "step 4: secure version"
        Stop-Window "SERVER"
        Write-Step "A5, step 4: secure version" @("The same attack, now every d_i needs a proof.")
        Start-Window "SERVER" "treasury.server" 5050
        Invoke-Member "M1" "" @("open-vault")
        Invoke-Member "M2" "" @("open-vault")
        Invoke-Member "M3" "" @("cheat-vault")
        Invoke-Member "M4" "" @("open-vault")
        Write-Step "Result" @()
        Show-Result "server" "from M3 .*proof FAILED" @("M3's share was rejected.")
        Show-Result "server" "VAULT OPENED by M1, M2, M4" @("M4 took its place and the vault opened.")
        Show-Code "treasury\opening.py" "if pow\(g, z, p\) != T1" 3
    }
    else {
        $mitm = "--weak unsigned-handshake"
        $weak = "$mitm --weak unsigned-ballots"
        Write-Step "A7, step 1: goal and weakness" @(
            "Goal: Mallory adds a yes vote without decrypting anything.",
            "Weakness: --weak unsigned-ballots, ballots are not signed.",
            "She uses the proxy of A1 (--weak unsigned-handshake).",
            "Real votes: M1 yes, M2 yes, M3 no, M4 no, M5 no. That is 2 yes, so it should be rejected.")
        Wait-Enter "step 2: run the attack"
        Write-Step "A7, step 2: weak version" @("M3's ballot goes through Mallory on port 6000.")
        Start-Window "SERVER" "treasury.server $weak" 5050
        Start-Window "MALLORY" "treasury.mallory --attack A7 --weak unsigned-ballots" 6000
        Invoke-Member "M1" $weak @("propose 500 party", "vote 1 yes")
        Invoke-Member "M2" $weak @("vote 1 yes")
        Invoke-Member "M3" "--port 6000 $weak" @("vote 1 no")
        Invoke-Member "M4" $weak @("vote 1 no")
        Invoke-Member "M5" $weak @("vote 1 no")
        foreach ($n in "M1", "M2", "M4") { Invoke-Member $n $mitm @("decrypt 1") }
        Write-Step "A7, step 3: damage (look at the SERVER and MALLORY windows)" @()
        Show-Result "mallory" "A7: ballot" @()
        Show-Result "server" "T=3 yes of 5.*PASSES" @(
            "Only 2 members voted yes, but the server says T=3 and the request PASSES.",
            "Mallory multiplied c2 by g and never learned the vote.")
        Wait-Enter "step 4: signed ballots"
        Stop-Window "SERVER"
        Write-Step "A7, step 4: signed ballots" @(
            "Mallory is still in the middle, but ballots are signed again.")
        Start-Window "SERVER" "treasury.server $mitm" 5050
        Invoke-Member "M1" $mitm @("propose 500 party")
        Invoke-Member "M3" "--port 6000 $mitm" @("vote 2 no")
        Write-Step "Result" @()
        Show-Result "server" "from M3 in vote #2.*ballot signature FAILED" @("The server rejected the changed ballot.")
        Show-Code "treasury\voting.py" "public_key.verify\(bytes" 2
        Wait-Enter "last: the fully secure version"
        Stop-Window "SERVER"
        Start-Window "SERVER" "treasury.server" 5050
        Invoke-Member "M3" "--port 6000" @("vote 2 no")
        Write-Step "Result" @()
        Show-Result "M3" "handshake REJECTED" @("With no --weak at all, M3 already refuses Mallory's handshake.")
    }
    Wait-Enter "stop recording, then press Enter to close the windows"
}
finally {
    foreach ($w in @($windows.Keys)) { Stop-Window $w }
    $env:PYTHONPATH = $oldPath
    Pop-Location
}
