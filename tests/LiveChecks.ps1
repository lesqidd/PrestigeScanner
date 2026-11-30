param(
    [string]$Scanner=(Join-Path $PSScriptRoot '..\PrestigeScanner.ps1'),
    [string]$Jar225,
    [string]$Jar2515,
    [switch]$JvmStacks,
    [switch]$LiveAttach
)
$ErrorActionPreference='Stop'
if($Jar225){$Jar225=(Resolve-Path -LiteralPath $Jar225).Path}
if($Jar2515){$Jar2515=(Resolve-Path -LiteralPath $Jar2515).Path}
$tokens=$null
$errors=$null
$tree=[Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Scanner),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors -join ' ')}
$assignment=$tree.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$engine'},$true)
$engine=$assignment.Right.Expression.Value
Add-Type -TypeDefinition $engine -ReferencedAssemblies 'System.dll','System.Core.dll','System.Xml.Linq.dll','System.Xml.dll','System.IO.Compression.dll'
$type=[type]([regex]::Match($engine,'public class (PrestigeConsoleScannerV\d+)').Groups[1].Value)
$flags=[Reflection.BindingFlags]'NonPublic,Static'
if($LiveAttach){$JvmStacks=$true}
if($JvmStacks){
    foreach($name in 'Find-JvmDiagnostic','Get-SchedulerFrames','Get-GameDiagnostics'){
        $fn=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
        . ([scriptblock]::Create($fn.Extent.Text))
    }
}
$devices=[System.Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
$serials=[System.Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
$devices.Add('C:','\Device\HarddiskVolume2\')
$serials.Add('88B99C38','C:')
$resolveJar=$type.GetMethod('ResolvePrefetchJar',$flags)
foreach($path in 'C:\mods\game.jar','\Device\HarddiskVolume2\mods\game.jar','\VOLUME{01d8ce9fb98b75b9-88b99c38}\mods\game.jar'){
    if($resolveJar.Invoke($null,@($path,$devices,$serials)) -ne 'C:\mods\game.jar'){throw 'Prefetch path mismatch'}
}
foreach($path in '\VOLUME{01d8ce9fb98b75b9-88888888}\mods\game.jar','C:\..\game.jar','\\remote\game.jar'){
    if($resolveJar.Invoke($null,@($path,$devices,$serials))){throw 'Unresolved Prefetch reference accepted'}
}
Write-Output 'PASS Prefetch path resolution'
$work=Join-Path $env:TEMP ('prestige-regression-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
Push-Location $work
try {
    Set-Content Label.cs 'public static class Label { public const string Value="api.prestigeclient.vip"; }'
    Set-Content Fixture.java 'public class Fixture { static byte[] sample; public static void main(String[] args) throws Exception { if (!args[0].equals("clean")) System.load(new java.io.File("label.tmp").getCanonicalPath()); if(args.length>1) sample=java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(args[1])); System.out.println("ready"); Thread.sleep(90000); } }'
    & "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:library /platform:x64 /out:label.tmp Label.cs
    if($LASTEXITCODE){throw 'Fixture DLL compilation failed'}
    & javac Fixture.java
    if($LASTEXITCODE){throw 'Java fixture compilation failed'}
    $cases=@(
        @{Name='clean'; Args=@('clean'); Suspect=$false}
        @{Name='hostname only'; Args=@('neutral'); Suspect=$false}
        @{Name='v23 regression'; Args=@('net.taskflow.sched.TaskScheduler'); Suspect=$true}
        @{Name='util class name'; Args=@('net.taskflow.util.TaskScheduler'); Suspect=$true}
    )
    if($JvmStacks){
        Set-Content StackFixture.java @'
public class StackFixture {
    static byte[] sample;
    public static void main(String[] args) throws Exception {
        if(args.length>2) sample=java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(args[2]));
        Class<?> type=Class.forName(args[0]);
        Thread main=Thread.currentThread();
        Thread observer=new Thread(()->{
            try {
                while(main.getState()!=Thread.State.TIMED_WAITING) Thread.sleep(10);
                for(StackTraceElement frame:main.getStackTrace()) System.out.println("    at "+frame);
                System.out.println("snapshot");
            } catch(InterruptedException ignored) {}
        });
        observer.setDaemon(true);
        observer.start();
        if(args[1].equals("active")) type.getMethod("hold").invoke(null);
        else { System.out.println("ready"); Thread.sleep(90000); }
    }
}
'@
        foreach($pkg in 'util','sched'){
            Set-Content TaskScheduler.java "package net.taskflow.$pkg; public class TaskScheduler { public static void hold() throws Exception { System.out.println(`"ready`"); Thread.sleep(90000); } }"
            & javac -d . TaskScheduler.java StackFixture.java
            if($LASTEXITCODE){throw 'Stack fixture compilation failed'}
            foreach($state in 'loaded','active'){
                $cases+=@{Name="$pkg $state";Main='StackFixture';Args=@("net.taskflow.$pkg.TaskScheduler",$state);Frame=($state -eq 'active');Suspect=$false}
            }
        }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach($ref in @(@($Jar225,'util','2.2.5'),@($Jar2515,'sched','2.5.15'))){
        if(!$ref[0]){continue}
        $file=$ref[2]+'.bin'
        $zip=[IO.Compression.ZipFile]::OpenRead($ref[0])
        try{[IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry("net/taskflow/$($ref[1])/TaskScheduler.class"),(Join-Path $work $file))}
        finally{$zip.Dispose()}
        $cases+=@{Name="reference $($ref[2])";Args=@('neutral',$file);Suspect=$true;Exact=$ref[2]}
        if($JvmStacks){
            foreach($pkg in 'util','sched'){
                $cases+=@{Name="$pkg active with $($ref[2]) bytes";Main='StackFixture';Args=@("net.taskflow.$pkg.TaskScheduler",'active',$file);Frame=$true;Linked=($pkg -eq $ref[1]);Exact=$ref[2];Suspect=$false}
            }
        }
        $modified=[IO.File]::ReadAllBytes((Join-Path $work $file))
        $modified[-1]=$modified[-1] -bxor 1
        $changed='changed-'+$file
        [IO.File]::WriteAllBytes((Join-Path $work $changed),$modified)
        $cases+=@{Name="one byte changed $($ref[2])";Args=@('neutral',$changed);Suspect=$true}
    }
    foreach($case in $cases){
        $main=if($case.Main){$case.Main}else{'Fixture'}
        $arguments=@('-Xmx32m','-cp','.',$main)+$case.Args
        $p=Start-Process (Get-Command java.exe).Source -ArgumentList $arguments -WorkingDirectory $work -WindowStyle Hidden -PassThru -RedirectStandardOutput "$work\ready.txt" -RedirectStandardError "$work\err.txt"
        try {
            $ready=$false
            for($i=0;$i -lt 100 -and !$p.HasExited;$i++){
                $marker=if($case.Main){'snapshot'}else{'ready'}
                if((Get-Content "$work\ready.txt" -ErrorAction SilentlyContinue) -contains $marker){$ready=$true;break}
                Start-Sleep -Milliseconds 100
            }
            if(!$ready){throw 'Fixture JVM did not start'}
            $ids=$type.GetField('gamePids',$flags).GetValue($null)
            $ids.Clear()
            $null=$ids.Add($p.Id)
            $type.GetField('NativeHostModules',$flags).GetValue($null).Clear()
            $hits=$type.GetField('Findings',$flags).GetValue($null)
            $hits.Clear()
            $type.GetField('StackFrames',$flags).GetValue($null).Clear()
            if($case.Main -and $LiveAttach){
                $row=[pscustomobject]@{ProcessId=$p.Id;CommandLine='';ExecutablePath=(Get-Command java.exe).Source}
                $diag=@(Get-GameDiagnostics $row)
                if(!($diag -like 'REVIEW | JVM reports the reference TaskScheduler class loaded*')){throw "Loaded class missed: $diag"}
                foreach($record in $diag -like 'JVM stack sample | *'){
                    $type.GetMethod('AcceptStackFrame',$flags).Invoke($null,@($record.Substring('JVM stack sample | '.Length)))
                }
            }elseif($case.Main){
                $stackText=Get-Content -LiteralPath "$work\ready.txt" -Raw
                foreach($pkg in @(Get-SchedulerFrames $stackText)){
                    $record="$($p.Id)@$($p.StartTime.ToUniversalTime().Ticks)@$pkg"
                    $type.GetMethod('AcceptStackFrame',$flags).Invoke($null,@($record))
                }
            }
            $argsList=New-Object 'object[]' 1
            $argsList[0]=[Diagnostics.Process[]]@([Diagnostics.Process]::GetProcessById($p.Id))
            $watch=[Diagnostics.Stopwatch]::StartNew()
            $type.GetMethod('ScanJavaProcesses',$flags).Invoke($null,$argsList)
            $suspect=@($hits | Where-Object {$_ -like 'SUSPECTED INJECTION*'}).Count -gt 0
            $exact=@($hits | Where-Object {$_ -like 'REFERENCE BYTES*'})
            if($suspect -ne $case.Suspect -or $exact.Count -ne [int][bool]$case.Exact){throw "Unexpected result for $($case.Name)"}
            if($case.Exact -and $exact[0] -notmatch [regex]::Escape($case.Exact)){throw 'Wrong class version'}
            $frame=[bool]@($hits | Where-Object {$_ -like 'JVM FRAME | *'}).Count
            $linked=[bool]@($hits | Where-Object {$_ -like 'LINKED | *stack frame and exact*'}).Count
            if($frame -ne [bool]$case.Frame -or $linked -ne [bool]$case.Linked){throw "Unexpected stack evidence for $($case.Name)"}
            Write-Output ("PASS {0} ({1} ms)" -f $case.Name,$watch.ElapsedMilliseconds)
        } finally {if(!$p.HasExited){$p.Kill();$p.WaitForExit()};$p.Dispose()}
    }
} finally {
    Pop-Location
    foreach($name in 'Label.cs','Fixture.java','Fixture.class','label.tmp','ready.txt','err.txt','2.2.5.bin','2.5.15.bin','changed-2.2.5.bin','changed-2.5.15.bin','StackFixture.java','StackFixture.class','TaskScheduler.java','net/taskflow/util/TaskScheduler.class','net/taskflow/sched/TaskScheduler.class'){
        $file=Join-Path $work $name
        if([IO.File]::Exists($file)){[IO.File]::Delete($file)}
    }
    foreach($name in 'net/taskflow/util','net/taskflow/sched','net/taskflow','net'){
        $dir=Join-Path $work $name
        if([IO.Directory]::Exists($dir)){[IO.Directory]::Delete($dir)}
    }
    [IO.Directory]::Delete($work)
}
