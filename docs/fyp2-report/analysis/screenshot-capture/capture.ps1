# Answers the driver's requests. Touches only the VS Code window (process Code) whose title ends in " - <Ws> - Visual Studio Code".
# shot-NAME  : PrintWindow capture of that window to NAME.png (never a screen grab)
# click-NAME : invoke the UI Automation button whose name is the file's text, inside that window
# wait-NAME  : wait until such a button exists
param([string]$Out, [string]$Ws, [int]$Width = 1600, [int]$Height = 1100)
Add-Type -AssemblyName System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type @"
using System; using System.Runtime.InteropServices; using System.Text;
public class W {
  public delegate bool EnumProc(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc f, IntPtr p);
  [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int ht, bool r);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
}
"@
[W]::SetProcessDPIAware() | Out-Null
$suffix = " - $Ws - Visual Studio Code"
function Press-El($e) {
  $pats = $e.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName }
  if ($pats -contains 'InvokePatternIdentifiers.Pattern') { $e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); return 'invoke' }
  if ($pats -contains 'ExpandCollapsePatternIdentifiers.Pattern') { $x = $e.GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern); if ($x.Current.ExpandCollapseState -eq 'Collapsed') { $x.Expand() } else { $x.Collapse() }; return 'expand' }
  if ($pats -contains 'TogglePatternIdentifiers.Pattern') { $e.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle(); return 'toggle' }
  return 'no pattern: ' + ($pats -join ',')
}
function Find-Win {
  $script:found = [IntPtr]::Zero
  [W]::EnumWindows({ param($h, $p) $sb = New-Object Text.StringBuilder 512; [W]::GetWindowText($h, $sb, 512) | Out-Null
    $t = $sb.ToString(); if ([W]::IsWindowVisible($h) -and $t.Contains($suffix)) { $pid2 = 0; [W]::GetWindowThreadProcessId($h, [ref]$pid2) | Out-Null
      if ((Get-Process -Id $pid2 -ErrorAction SilentlyContinue).ProcessName -eq 'Code') { $script:found = $h; return $false } }; return $true }, [IntPtr]::Zero) | Out-Null
  return $script:found
}
function Find-Button($h, $label) {
  $root = [Windows.Automation.AutomationElement]::FromHandle($h)
  $c = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Button)
  foreach ($el in $root.FindAll([Windows.Automation.TreeScope]::Descendants, $c)) {
    if ($el.Current.ControlType -eq [Windows.Automation.ControlType]::Button -and $el.Current.Name.StartsWith($label)) { return $el } }
  return $null
}
function Log($m) { "$(Get-Date -Format o) $m" | Add-Content "$Out\controller.log" }
$sized = $false
$deadline = (Get-Date).AddMinutes(40)
while ((Get-Date) -lt $deadline -and -not (Test-Path "$Out\finished")) {
  $h = Find-Win
  if ($h -ne [IntPtr]::Zero -and -not $sized) { [W]::ShowWindow($h, 9) | Out-Null; [W]::MoveWindow($h, 20, 20, $Width, $Height, $true) | Out-Null; $sized = $true; Log "window sized ${Width}x$Height" }
  Get-ChildItem "$Out" -File | Where-Object { $_.Name -match '^(shot|click|wait|scroll)-' } | ForEach-Object {
    $req = $_.Name; $done = "$Out\done-$req"
    if (Test-Path $done) { return }
    $kind, $name = $req -split '-', 2; $arg = (Get-Content $_.FullName -Raw); if ($arg) { $arg = $arg.Trim() }
    $res = 'no window'
    if ($h -ne [IntPtr]::Zero) {
      if ($kind -eq 'shot') {
        $r = New-Object W+RECT; [W]::GetWindowRect($h, [ref]$r) | Out-Null; $w = $r.R - $r.L; $ht = $r.B - $r.T
        $bmp = New-Object Drawing.Bitmap $w, $ht; $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
        [W]::PrintWindow($h, $hdc, 2) | Out-Null; $g.ReleaseHdc($hdc)
        $bmp.Save("$Out\$name.png", [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose(); $res = "captured ${w}x$ht"
      } elseif ($kind -eq 'click') {
        $res = 'not found'
        for ($i = 0; $i -lt 30; $i++) { $b = Find-Button $h $arg
          if ($b) { try { $b.GetCurrentPattern([Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView() } catch {}; Start-Sleep -Milliseconds 1200
            $b = Find-Button $h $arg; if ($b) { try { $res = 'pressed ' + (Press-El $b) } catch { $res = 'press error ' + $_ }; if ($res -like 'pressed invoke*' -or $res -like 'pressed expand*' -or $res -like 'pressed toggle*') { break } } }
          Start-Sleep -Seconds 2 }
      } elseif ($kind -eq 'scroll') {
        $b = Find-Button $h $arg; $res = 'not found'
        if ($b) { try { $b.GetCurrentPattern([Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView(); $res = 'scrolled' } catch { $res = 'scroll failed ' + $_ } }
      } else {
        $res = 'not found'
        for ($i = 0; $i -lt 300; $i++) { if (Find-Button $h $arg) { $res = 'present'; break }; Start-Sleep -Seconds 2 }
      }
    }
    Log "$req [$arg] $res"; Set-Content -Path $done -Value $res -NoNewline
  }
  Start-Sleep -Milliseconds 400
}
Log 'controller end'
