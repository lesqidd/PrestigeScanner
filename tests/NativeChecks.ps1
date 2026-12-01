param(
    [string]$Scanner=(Join-Path $PSScriptRoot '..\PrestigeScanner.ps1'),
    [string]$Reference
)
$ErrorActionPreference='Stop'
$tokens=$null
$errors=$null
$tree=[Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Scanner),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors -join ' ')}
$assignment=$tree.Find({param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$engine'},$true)
$code=$assignment.Right.Expression.Value
Add-Type -TypeDefinition $code -ReferencedAssemblies 'System.dll','System.Core.dll','System.Xml.Linq.dll','System.Xml.dll','System.IO.Compression.dll'
$type=[type]([regex]::Match($code,'public class (PrestigeConsoleScannerV\d+)').Groups[1].Value)
$flags=[Reflection.BindingFlags]'NonPublic,Static'
$check=$type.GetMethod('CheckModuleFile',$flags)
$hits=$type.GetField('Findings',$flags).GetValue($null)
$file=Join-Path $env:TEMP ([guid]::NewGuid().ToString('N')+'.dll')
try{
    $source=@'
using System.Reflection;
[assembly: AssemblyProduct("Prestige Client")]
[assembly: AssemblyTitle("Prestige Client Native Library")]
public class HarmlessVersionFixture {}
'@
    Add-Type -TypeDefinition $source -OutputAssembly $file
    foreach($hasHostname in $false,$true){
        $hits.Clear()
        $check.Invoke($null,@([int]1,$file.psobject.BaseObject,$hasHostname))
        if($hits.Count -ne [int]$hasHostname -or ($hits -like 'NATIVE FILE MATCH*')){throw 'Different binary incorrectly classified'}
        if($hasHostname -and !($hits -like 'MODULE INDICATOR*')){throw 'Missing product information lead'}
    }
    'PASS different binary with and without hostname'
    $hits.Clear()
    $check.Invoke($null,@([int]1,[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName,$true))
    if($hits.Count){throw 'Unrelated image flagged'}
    'PASS unrelated module'
    if($Reference){
        $path=(Resolve-Path -LiteralPath $Reference).Path
        $check.Invoke($null,@([int]1,$path,$false))
        if(!($hits -like 'NATIVE FILE MATCH*')){throw 'Reference file missed'}
        'PASS native file hash'
        $data=[IO.File]::ReadAllBytes($path)
        # The fixture holds only the header and version resource, in a read-only inspection scenario.
        $header=New-Object byte[] 4096
        [Array]::Copy($data,$header,$header.Length)
        $pe=[BitConverter]::ToInt32($header,60)
        [BitConverter]::GetBytes([int]4096).CopyTo($header,$pe+24+112+16)
        $bytes=New-Object byte[] 1224
        [Array]::Copy($data,0xe22600,$bytes,0,$bytes.Length)
        $memory=[Runtime.InteropServices.Marshal]::AllocHGlobal($header.Length+$bytes.Length)
        $self=[Diagnostics.Process]::GetCurrentProcess()
        try{
            [Runtime.InteropServices.Marshal]::Copy($header,0,$memory,$header.Length)
            $key=[Text.Encoding]::Unicode.GetString($bytes).IndexOf('Prestige Client Native Library')
            if($key -lt 0){throw 'Fixture version string unavailable'}
            foreach($expected in $true,$false){
                if(!$expected){$bytes[2*$key]=0}
                [Runtime.InteropServices.Marshal]::Copy($bytes,0,[IntPtr]::Add($memory,4096),$bytes.Length)
                $hits.Clear()
                $type.GetMethod('CheckBrandedImage',$flags).Invoke($null,@([int]1,$self.Handle,$memory,'renamed.tmp'))
                if([bool]($hits -like 'MODULE INDICATOR*') -ne $expected){throw 'Mapped branding result incorrect'}
            }
            'PASS relocated version resource and changed description'
        }finally{$self.Dispose();[Runtime.InteropServices.Marshal]::FreeHGlobal($memory)}
    }
}finally{if([IO.File]::Exists($file)){[IO.File]::Delete($file)}}
