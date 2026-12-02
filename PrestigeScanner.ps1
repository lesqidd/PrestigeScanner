#Requires -Version 5.1
[CmdletBinding()]
param([ValidateSet('1','2','3')][string]$Mode = '3')

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'ERROR: ' -ForegroundColor Red -NoNewline
    Write-Host 'Administrator privileges required!'
    Write-Host
    Write-Host 'Please launch CMD or PowerShell as admin!' -ForegroundColor Yellow
    return
}
if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'Open 64-bit Windows PowerShell 5.1 as administrator to run this scanner.'
}

function Start-KoiIntro {
    if (!$Host.UI -or [Console]::IsOutputRedirected -or ![Environment]::UserInteractive) { return }
    $intro = @'
$ErrorActionPreference="Stop"
Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

public static class KoiIntro {
    [StructLayout(LayoutKind.Sequential)] struct Point { public short X,Y; public Point(int x,int y){X=(short)x;Y=(short)y;} }
    [StructLayout(LayoutKind.Sequential)] struct Rect { public short L,T,R,B; }
    [StructLayout(LayoutKind.Explicit,Size=4)] public struct Cell {
        [FieldOffset(0)] public ushort Glyph;
        [FieldOffset(2)] public ushort Color;
    }
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int code);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool WriteConsoleOutputW(IntPtr h,Cell[] cells,Point size,Point origin,ref Rect rect);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct FontInfo {
        public int Size,Index;public Point Cell;public int Family,Weight;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=32)]public string Face;
    }
    [StructLayout(LayoutKind.Sequential)] struct ScreenInfo {
        public int Size;public Point Buffer,Cursor;public ushort Attributes;public Rect Window;
        public Point Maximum;public ushort Popup;public int FullScreen;
        [MarshalAs(UnmanagedType.ByValArray,SizeConst=16)]public uint[] Colors;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool GetCurrentConsoleFontEx(IntPtr h,bool maximum,ref FontInfo info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool SetCurrentConsoleFontEx(IntPtr h,bool maximum,ref FontInfo info);
    [DllImport("kernel32.dll")] static extern bool GetConsoleScreenBufferInfoEx(IntPtr h,ref ScreenInfo info);
    [DllImport("kernel32.dll")] static extern bool SetConsoleScreenBufferInfoEx(IntPtr h,ref ScreenInfo info);
    static bool tinted;
    static void SetUpConsole(IntPtr output){
        var info=new ScreenInfo {Size=Marshal.SizeOf(typeof(ScreenInfo)),Colors=new uint[16]};
        if(GetConsoleScreenBufferInfoEx(output,ref info)){
            int[] rgb={0x06070a,0x20366d,0x0b101a,0x101a2b,0x303f54,0x374d81,0xa38264,0xaaaeb5,
                       0x536475,0x415fbc,0x7695de,0x769cb4,0x162037,0x354475,0xcab59b,0xe5e3dc};
            for(int i=0;i<rgb.Length;i++)info.Colors[i]=(uint)(((rgb[i]&255)<<16)|(rgb[i]&0xff00)|(rgb[i]>>16));
            info.Window.R++;info.Window.B++;
            tinted=SetConsoleScreenBufferInfoEx(output,ref info);
        }
        var font=new FontInfo {Size=Marshal.SizeOf(typeof(FontInfo))};
        if(!GetCurrentConsoleFontEx(output,false,ref font) || font.Cell.Y<13)return;
        int cols=Console.WindowWidth,rows=Console.WindowHeight,oldHeight=font.Cell.Y;
        font.Cell=new Point(0,Math.Max(9,oldHeight*2/3));
        if(!SetCurrentConsoleFontEx(output,false,ref font))return;
        try {
            int width=Math.Min(Console.LargestWindowWidth,cols*oldHeight/font.Cell.Y);
            int height=Math.Min(Console.LargestWindowHeight,rows*oldHeight/font.Cell.Y);
            if(Console.BufferWidth<width || Console.BufferHeight<height)
                Console.SetBufferSize(Math.Max(width,Console.BufferWidth),Math.Max(height,Console.BufferHeight));
            Console.SetWindowSize(width,height);
        } catch(ArgumentException){} catch(System.IO.IOException){}
    }

    const double Tau=Math.PI*2;
    static double Clamp(double n){return Math.Max(0,Math.Min(1,n));}
    static double Ease(double n){n=Clamp(n);return n*n*(3-2*n);}
    static double Noise(int x,int y,int seed){
        uint v=unchecked((uint)(x*73856093 ^ y*19349663 ^ seed*83492791));
        v^=v>>16;v*=0x7feb352d;v^=v>>15;return (v&65535)/65535.0;
    }
    static readonly byte[] Pose=LoadPose();
    static byte[] LoadPose(){
        byte[] pose=new byte[2*72*72];
        using(var data=new System.IO.MemoryStream(Convert.FromBase64String("H4sIAAAAAAAC/+2Zy3brIAxFowmSGET//7dXD+NHGsDFTLouZ6Vx2oTtIwlhh75eS0tLS0tLf1UAwJNIDDMoxoEpHNeUuGBKbByawcn28zywe466ieQ7IEuiqgWCCKzFUYigoHGgGxhgw0sWU+4ZMszrRfX30Tnc53zvM/1rJOYO51X8fJ+lnLM+DIPtuMxQJYHmJWcrA3qeO81Ys1OKmYOWexyog9wQl+deSzc5UQbmblhbhiozMMbHXO0uMfWCbcO3A9xYPaA612E/wo2u//EhgEt2wg50S/9xvqBYrflsB5ihvwztIDjMHC8A4nM31lfYdP6Vr3a6nJhwF30gjZM7S+eWjSOzfiGBM9Li1ZNBZwEuS/6P6E5zp9FC1xR5W/7klAoA37jYnUYddfpoiFsXXwb+pnNDwO+uZvmKGbgj+gSN3kZ8ZPfJzUhUCvj5PU0p/IybtaWlpaWlpaWlpaXWltwsEE/a+YQJu3GEiBP29UjQt6MyP9tqBAllwUe3+IhShI84IjNAcOYIPeAoyPe38iNDZH7iG6KCkJ6kuXzdlHGQpgd3joFSGraD2zdf4+AghzyuHFsNbmeAQ16uiEtBMsYhG0MbKIedEU7yMUg7SLOjHPw1B20MoTa8grwt9NVg4cHjEoluVcroRIy4FIBuZ7i9DGMgCtrY5NFHsWPLYhtDjXcU4yCi1I2KaqdJYccyTe6LevOkegpwitqxuLA3395U7VKvuhnpz5yUao4wioVxpPZ/9VKNU0olUXisrQfM5JT3VxAVjJpJDTtu1QnBwa9mvBXsk1BNjlZAHKPSp5ToNG0ivyJbftqXCbsUvDeUDyJXYRycbnOiWTI7ZZjg5bJXynWnnT07IrijDorcMrNnQznXaE5mBtYbiDUiioSjlGPakN7n2GHdXy/9V/oHgzaxmoAoAAA=")))
        using(var gzip=new System.IO.Compression.GZipStream(data,System.IO.Compression.CompressionMode.Decompress)){
            for(int i=0;i<pose.Length;){
                int n=gzip.Read(pose,i,pose.Length-i);
                if(n==0)throw new System.IO.EndOfStreamException();
                i+=n;
            }
        }
        return pose;
    }
    sealed class Pond {
        readonly int w,h;
        readonly double scale,cos,sin,spread,fade,light;
        readonly byte[] pixels;
        public Pond(int width,int height,double t){
            w=width;h=height*2;scale=Math.Min(w,h)*.45;
            pixels=new byte[w*h];
            double angle=-.276-Travel(t);
            cos=Math.Cos(angle);sin=Math.Sin(angle);
            spread=Ease((t-4.34)/1.03);fade=Ease((t-4.42)/.94);
            light=Ease((t-.44)/1.42)*(1-Ease((t-4.57)/.77));
        }
        static double Travel(double t){
            // The pair eases into the turn, hangs at the completed ring, then swims on.
            return 2.94*Ease((t-.92)/1.56)+2.84*Ease((t-2.60)/2.22);
        }
        // Local coordinates turn with the fish, so the scales and flecks stay on its body.
        public void Dot(double x,double y,int color,int fish,int seed){
            double n=Noise((int)Math.Round(x*180),(int)Math.Round(y*180),seed);
            if(fade>=1 || n<fade)return;
            double sign=fish==0?1:-1;
            double dx=sign*(x*cos-y*sin),dy=sign*(x*sin+y*cos);
            double drift=Noise(seed,(int)(x*97),(int)(y*113))-.5;
            dx+=spread*(.42*dx+.71*(n-.5));
            dy+=spread*(.32*dy+.61*drift);
            if(spread>.18 && n<.34+.59*spread)color=fish==0?1:(drift>.12?6:8);
            int col=(int)Math.Round(w*.5+scale*dx),row=(int)Math.Round(h*.5+scale*dy);
            if(col>=0 && col<w && row>=0 && row<h)pixels[row*w+col]=(byte)color;
        }
        public void PaintFish(int fish,double time){
            bool blue=fish==0;
            const double headAngle=-1.73+2.72*.16;
            double headRadius=.32+.50*Math.Sin(.16*Math.PI*.72);
            double hx=headRadius*Math.Cos(headAngle),hy=headRadius*Math.Sin(headAngle);
            double split=Ease((time-.59)/.39), grow=Ease((time-.92)/.80);
            if(time<.05)return;
            if(grow<1){
                // Both spots begin together as a dash viewed edge-on.
                double width=.021+.091*Ease((time-.05)/.39);
                double height=.008+.104*Ease((time-.34)/.26);
                if(blue || split>0){
                    for(int j=-10;j<=10;j++)for(int k=-10;k<=10;k++){
                        if(j*j+k*k>100)continue;
                        double lx=j*.1*width,ly=k*.1*height,c=Math.Cos(.276),s=Math.Sin(.276);
                        int ink=blue?(time>.47 && split<.7 && j<-3?9:15):9;
                        Dot(split*hx+c*lx-s*ly,split*hy+s*lx+c*ly,ink,fish,13);
                    }
                }
            }
            if(grow<=0)return;
            double ca=Math.Cos(headAngle),sa=Math.Sin(headAngle);
            double origin=fish==0?.436:.539;
            for(int iy=0;iy<112;iy++)for(int ix=0;ix<112;ix++){
                int u=ix*72/112,v=iy*72/112;
                int ink=Pose[(fish*72+v)*72+u];
                if(ink==0)continue;
                double x=(ix-55.5)/51.33,y=(iy-55.5)/51.33;
                double lag=Ease((origin-x)/1.28);
                double flex=.115*lag*lag*Math.Sin(5.6*time-3.5*lag+fish*.48);
                y+=flex;
                x+=.046*lag*Math.Cos(time*5.6-3.5*lag);
                double dx=(x-origin)*grow,dy=y*grow;
                if(grow<.70 && dx*dx+dy*dy<.0125)continue;
                Dot(hx+ca*dx-sa*dy,hy+sa*dx+ca*dy,ink,fish,13);
            }
        }
        public void Ripple(double time){
            double growth=Ease((time-1.68)/.68);
            for(int i=0;i<255*growth;i++){
                double a=1.08-Math.PI*i/255,noise=Noise(i,1,12);
                if(noise<.24)continue;
                double r=.958+.009*Math.Sin(8*a-time*2.7);
                for(int fish=0;fish<2;fish++){
                    Dot(r*Math.Cos(a),r*Math.Sin(a),noise>.89?11:(noise>.35?8:1),fish,43);
                    if(noise>.72)Dot((r-.022)*Math.Cos(a),(r-.022)*Math.Sin(a),1,fish,44);
                }
            }
        }
        public Cell[] Cells(){
            Cell[] cells=new Cell[w*h/2];
            for(int row=0;row<h/2;row++)for(int col=0;col<w;col++){
                int i=row*w+col,top=pixels[2*row*w+col],bottom=pixels[(2*row+1)*w+col];
                int ink=top!=0?top:bottom;
                double grain=Noise(col,row,29);
                string ramp=ink==8 || ink==1?".:+=*":ink==7 || ink==9?":+*#%":"+*#%@";
                char glyph=ink==0?' ':spread>.12 && grain<spread?(grain<.4?'.':':'):
                    top==0 || bottom==0?(grain<.5?'.':':'):ramp[(int)(grain*4.99)];
                if(top!=0 && bottom!=0 && spread<.5){
                    // Short rows follow the terminal lettering visible on each koi.
                    const string lettering="in balance ";
                    if((row%6==2 || row%6==3) && w>=68)
                        glyph=lettering[(col+row/6*3)%lettering.Length];
                    else if(row%3==0 && ink!=1)glyph=grain<.42?'x':'+';
                }
                int bg=0;
                if(tinted){
                    double dx=(col-w*.5)/scale,dy=(row*2-h*.5)/scale;
                    double radius=Math.Sqrt(dx*dx+dy*dy);
                    if(ink==0 && light>.04){
                        double halo=light*Math.Max(0,1-Math.Abs(radius-.95)*3.5);
                        if(halo>.12 && grain<.55*halo)bg=2;
                        if(grain>.985 && radius<1.45 && light>.32){ink=halo>.54?4:3;glyph='.';}
                    }else if(top!=0 && bottom!=0 && fade<.48){
                        bg=ink==15 || ink==7?4:ink==9?5:ink==1?12:0;
                    }
                }
                cells[i].Glyph=(ushort)glyph;
                cells[i].Color=(ushort)(ink|(bg<<4));
            }
            return cells;
        }
    }
    public static Cell[] Frame(int w,int h,double time){
        var pond=new Pond(w,h,time);
        pond.Ripple(time);pond.PaintFish(0,time);pond.PaintFish(1,time);return pond.Cells();
    }
    public static void Play(){
        Console.Title="Prestige Scanner";Console.BackgroundColor=ConsoleColor.Black;
        var output=GetStdHandle(-11);
        SetUpConsole(output);Console.Clear();Console.CursorVisible=false;
        var clock=Stopwatch.StartNew();
        while(clock.Elapsed.TotalSeconds<5.45){
            double time=clock.Elapsed.TotalSeconds;
            int w=Math.Min(164,Console.WindowWidth),h=Math.Min(68,Console.WindowHeight);
            if(w<12 || h<6)return;
            int x=Console.WindowLeft+(Console.WindowWidth-w)/2,y=Console.WindowTop+(Console.WindowHeight-h)/2;
            var rect=new Rect {L=(short)x,T=(short)y,R=(short)(x+w-1),B=(short)(y+h-1)};
            if(!WriteConsoleOutputW(output,Frame(w,h,time),new Point(w,h),new Point(0,0),ref rect))return;
            int wait=33-(int)(clock.ElapsedMilliseconds-time*1000);
            if(wait>0)Thread.Sleep(wait);
        }
    }
}
"@
[KoiIntro]::Play()
'@
    $launchText=[regex]::Replace($intro.Replace("`r",''),'(?m)^[ \t]+','')
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($launchText))
    $psExe=Join-Path $PSHOME 'powershell.exe'
    $console=Join-Path ([Environment]::SystemDirectory) 'conhost.exe'
    try {
        Start-Process -FilePath $console -ArgumentList ('"{0}" -NoLogo -NoProfile -NonInteractive -EncodedCommand {1}' -f $psExe,$encoded) -WindowStyle Normal -ErrorAction Stop
    } catch { Write-Verbose 'Koi intro could not open.' }
}
Start-KoiIntro

$banner = @(
    '### ##  ###  ## ### ###  ## ###     ##  ##  #  #  # #  # ### ##'
    '# # # # #   #    #   #  #   #      #   #   # # ## # ## # #   # #'
    '### ##  ##   #   #   #  # # ##      #  #   ### # ## # ## ##  ##'
    '#   # # #     #  #   #  # # #        # #   # # #  # #  # #   # #'
    '#   # # ### ##   #  ###  ## ###    ##   ## # # #  # #  # ### # #'
)
if ($Host.Name -eq 'ConsoleHost' -and ![Console]::IsOutputRedirected -and [Console]::WindowWidth -gt 64) {
    foreach ($row in $banner) { Write-Host ($row.Replace([char]'#', [char]0x2588)) -ForegroundColor Cyan }
} else {
    Write-Host 'PRESTIGE SCANNER' -ForegroundColor Cyan
}
Write-Host 'Credits ' -ForegroundColor Magenta -NoNewline
Write-Host 'Discord:LeSqid' -ForegroundColor Gray
Write-Host 'Starting scan...' -ForegroundColor Cyan

$engine = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;

public class PrestigeConsoleScannerV38 {
    const string Jar = "c2a6f8fb26c88eb9fc823fc9dd8373f268cdacdc59b2b636ace353a9b0dc59f1";
    const string Jar225 = "0eff19985a1e650c6f00dc5b198c028d4d2db004582171525eb4eb8162d3a1e1";
    const string Exe = "d7508c0022d959e4566d2cc1742cc0b7752b6fd1e692ecab7cef7ac6b9d8eec3";
    const int NativeImageSize=46555136;
    const string NativeFileHash="3BDACDCB462BD9F763D9CF20C28563FEA08C1BD8D06E893A8DC9FC72E7D459C2";
    const int NativeFileSize=26091360;
    const string Host = "api.prestigeclient.vip";
    static readonly Encoding Bytes = Encoding.GetEncoding(28591);
    static readonly HashSet<string> Findings = new HashSet<string>();
    static HashSet<int> gamePids=new HashSet<int>();
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int handle);
    [DllImport("kernel32.dll")] static extern bool GetConsoleMode(IntPtr handle,out uint mode);
    static bool SupportsAnsi() { uint mode; return GetConsoleMode(GetStdHandle(-11),out mode) && (mode&4)!=0; }
    static void Paint(string label, ConsoleColor color, string detail="", bool bold=false, bool orange=false) {
        if(Console.IsOutputRedirected){Console.WriteLine(label+detail);return;}
        var original=Console.ForegroundColor;
        try {
            Console.ForegroundColor=color;
            if(bold && SupportsAnsi()){
                Console.Write(orange?"\u001b[1;38;2;255;165;0m":"\u001b[1m");
                Console.Write(label);
                Console.Write("\u001b[22m");
            } else Console.Write(label);
            Console.ForegroundColor=original;
            Console.WriteLine(detail);
        } finally {Console.ForegroundColor=original;}
    }
    static readonly object OutputLock=new object();
    static void Heading(string title,bool major=true,string suffix="") {
        lock(OutputLock) {
            Console.WriteLine();
            string line=title+suffix;
            if(Console.IsOutputRedirected){Console.WriteLine(line);return;}
            int width=0;
            try{width=Console.WindowWidth;}catch(IOException){}
            Paint(line,major?ConsoleColor.White:ConsoleColor.Cyan,bold:true);
            Paint(new string(major?'=':'-',Math.Min(line.Length,Math.Max(0,width-1))),ConsoleColor.DarkCyan);
        }
    }
    static void Log(string s) { lock(OutputLock) LogLine(s); }
    static void LogLine(string s) {
        string line=s.TrimStart('\r','\n');
        if(line.Length>=8 && line.StartsWith("--- ") && line.EndsWith(" ---")){
            Heading(line.Substring(4,line.Length-8),false);
            return;
        }
        int split=line.IndexOf(" | ",StringComparison.Ordinal);
        if(split>0){
            string kind=line.Substring(0,split);
            string detail=line.Substring(split);
            switch(kind){
                case "REFERENCE BYTES": Paint("[REFERENCE CLASS BYTES]",ConsoleColor.Red,detail,true);return;
                case "NATIVE FILE MATCH": Paint("[PRESTIGE NATIVE MODULE]",ConsoleColor.Red,detail,true);return;
                case "PAST LOAD": Paint("[RECORDED MODULE LOAD]",ConsoleColor.Red,detail,true);return;
                case "PAST LOAD LEAD": Paint("[RECORDED MODULE LEAD]",ConsoleColor.Yellow,detail,true,true);return;
                case "MODULE INDICATOR": Paint("[MODULE INDICATOR]",ConsoleColor.Yellow,detail,true,true);return;
                case "JVM FRAME": Paint("[JVM STACK]",ConsoleColor.Yellow,detail,true,true);return;
                case "EXACT": Paint("[DIRECT PRESTIGE MATCH]",ConsoleColor.Red,detail,true);return;
                case "FILE INDICATOR": Paint("[FILE INDICATOR]",ConsoleColor.Yellow,detail,true,true);return;
                case "SUSPECTED INJECTION": Paint("[SUSPECTED INJECTION]",ConsoleColor.Red,detail,true);return;
                case "LINKED":
                    if(detail.StartsWith(" | Minecraft PID ",StringComparison.Ordinal)) Paint("[MINECRAFT TRACE]",ConsoleColor.Red,detail,true);
                    else Paint("[LINKED]",ConsoleColor.Magenta,detail,true);
                    return;
                case "REVIEW": Paint("[REVIEW]",ConsoleColor.Yellow,detail,true);return;
                case "GENERIC": Paint("[GENERIC]",ConsoleColor.DarkCyan,detail);return;
                case "MINECRAFT CLIENT": Paint(kind,ConsoleColor.Cyan,detail,true);return;
            }
        }
        if(line.StartsWith("Coverage incomplete:") || line.StartsWith("Unavailable:"))
            Paint("[UNAVAILABLE]",ConsoleColor.DarkYellow," "+line.Substring(line.IndexOf(':')+1).TrimStart());
        else if(line.StartsWith("Distinct findings:"))
            Paint("Distinct findings:",ConsoleColor.White,line.Substring("Distinct findings:".Length),true);
        else Paint(line,ConsoleColor.Gray);
    }
    static void Hit(string s) { lock(OutputLock) if (Findings.Add(s)) LogLine(s); }

    static readonly string[] SessionOrder={
        "NATIVE FILE MATCH","REFERENCE BYTES","EXACT","LINKED","MODULE INDICATOR",
        "SUSPECTED INJECTION","JVM FRAME","REVIEW","GENERIC"
    };
    static readonly Dictionary<int,List<string>> SessionLines=new Dictionary<int,List<string>>();
    static int SessionRank(string line) {
        int split=line.IndexOf(" | ",StringComparison.Ordinal);
        int index=split<0?-1:Array.IndexOf(SessionOrder,line.Substring(0,split));
        return index<0?SessionOrder.Length:index;
    }
    static void SessionLine(int pid,string line,bool finding=true) {
        if(!gamePids.Contains(pid)){if(finding)Hit(line);else Log(line);return;}
        lock(OutputLock){
            if(finding && !Findings.Add(line))return;
            List<string> lines;
            if(!SessionLines.TryGetValue(pid,out lines))SessionLines[pid]=lines=new List<string>();
            lines.Add(line);
        }
    }
    static void PrintSessionLines(int pid) {
        List<string> lines;
        if(!SessionLines.TryGetValue(pid,out lines))return;
        foreach(string line in lines.OrderBy(SessionRank))Log(line);
        SessionLines.Remove(pid);
    }
    static string Sample(string hashes) {
        foreach (string item in hashes.Split(',',';')) {
            string h = item.Trim();
            if (h.StartsWith("SHA256=",StringComparison.OrdinalIgnoreCase)) h=h.Substring(7);
            if (h.Equals(Jar,StringComparison.OrdinalIgnoreCase) || h.Equals(Jar225,StringComparison.OrdinalIgnoreCase)) return "JAR loader";
            if (h.Equals(Exe,StringComparison.OrdinalIgnoreCase)) return "EXE loader";
        }
        return null;
    }
    static bool Java(string path) {
        if(String.IsNullOrEmpty(path))return false;
        int slash=Math.Max(path.LastIndexOf('\\'),path.LastIndexOf('/'));
        string name=path.Substring(slash+1);
        return name.Equals("java.exe",StringComparison.OrdinalIgnoreCase) || name.Equals("javaw.exe",StringComparison.OrdinalIgnoreCase);
    }
    static bool LoaderStructure(string path) {
        using(var f=File.OpenRead(path)) using(var z=new ZipArchive(f,ZipArchiveMode.Read)) return LoaderStructure(z);
    }
    static bool LoaderStructure(ZipArchive z) {
            var mf=z.GetEntry("META-INF/MANIFEST.MF");
            if(mf==null || mf.Length>65536) return false;
            using(var reader=new StreamReader(mf.Open())) {
                var lines=reader.ReadToEnd().Replace("\r","").Split('\n');
                if(!lines.Contains("Implementation-Title: taskflow"))return false;
                string main=lines.Contains("Implementation-Version: 2.2.5")?"net.taskflow.util.TaskScheduler":
                            lines.Contains("Implementation-Version: 2.5.15")?"net.taskflow.sched.TaskScheduler":null;
                if(main==null || !lines.Contains("Main-Class: "+main))return false;
                var cls=z.GetEntry(main.Replace('.','/')+".class");
                if(cls==null || cls.Length<8)return false;
                using(var code=cls.Open())return code.ReadByte()==202 && code.ReadByte()==254 && code.ReadByte()==186 && code.ReadByte()==190;
            }
    }
    static readonly string[] Apis={"java/lang/ClassLoader","defineClass","javax/crypto/Cipher","java/net/","java/lang/reflect/","loadLibrary"};
    static readonly byte[][] ApiBytes=Apis.Select(a=>Encoding.ASCII.GetBytes(a)).ToArray();
    // Match API names directly against class bytes.
    static int MatchApis(byte[] bytes,int length,int found) {
        for(int i=0;i<length && found!=63;i++) {
            byte first=bytes[i];
            if(first!=106 && first!=100 && first!=108)continue;
            for(int t=0;t<ApiBytes.Length;t++) {
                int bit=1<<t;var needle=ApiBytes[t];
                if((found&bit)!=0 || first!=needle[0] || length-i<needle.Length)continue;
                int j=1;while(j<needle.Length && bytes[i+j]==needle[j])j++;
                if(j==needle.Length)found|=bit;
            }
        }
        return found;
    }
    sealed class JarBuffers {
        public readonly byte[] Block=new byte[65536+Overlap],Chunk=new byte[65536];
    }
    static string JarFileIndicator(ZipArchive z,JarBuffers buffers) {
        // Limit decompressed class data to bound memory use.
        if(LoaderStructure(z)) return "Known loader manifest and class structure";
        int budget=4*1024*1024; int traits=0;
        byte[] block=buffers.Block,chunk=buffers.Chunk;
        foreach(var entry in z.Entries) {
            if(!entry.FullName.EndsWith(".class",StringComparison.OrdinalIgnoreCase) || entry.Length<4) continue;
            int carry=0,mask=0;
            using(var stream=entry.Open()) {
                while(budget>0) {
                    int n=stream.Read(chunk,0,Math.Min(chunk.Length,budget));
                    if(n==0)break;
                    Buffer.BlockCopy(chunk,0,block,carry,n); int length=carry+n;
                    mask=MatchBlock(block,length,mask);budget-=n;
                    traits=MatchApis(block,length,traits);
                    if((mask&3)!=0) return "Prestige loader endpoint in "+entry.FullName;
                    int pair=3<<Markers.Length;
                    if((mask&pair)==pair) return "Paired Prestige console strings in "+entry.FullName;
                    carry=Math.Min(length,Overlap);Buffer.BlockCopy(block,length-carry,block,0,carry);
                }
            }
            if(budget==0)break;
        }
        if((traits&31)==31){
            bool blob=z.Entries.Any(e=>e.Length>=256 && Regex.IsMatch(e.FullName,@"\.(enc|bin|dat)$",RegexOptions.IgnoreCase));
            return "GENERIC: class-definition, encryption, network and reflection API references"+((traits&32)!=0?"; native loading API":"")+(blob?"; binary resource present":"");
        }
        return null;
    }
    // Seed class hashes only from a JAR matching the reference SHA-256.
    static HashSet<string> ClassHashes(ZipArchive z,HashSet<long> referenceLengths,bool reference=false) {
        var hashes=new HashSet<string>(); long remaining=4*1024*1024;
        using(var sha=SHA256.Create()) foreach(var e in z.Entries) {
            if(!e.FullName.EndsWith(".class",StringComparison.OrdinalIgnoreCase)||e.Length<64 || e.Length>remaining)continue;
            remaining-=e.Length;
            if(reference)referenceLengths.Add(e.Length);
            else if(!referenceLengths.Contains(e.Length))continue;
            using(var st=e.Open())hashes.Add(BitConverter.ToString(sha.ComputeHash(st)));
            if(remaining<=0)break;
        }
        return hashes;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileHandleInfo {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
        public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle file,out FileHandleInfo info);

    static void Disk(string[] roots) {
        int files=0, hashes=0, errors=0, links=0;
        var referenceLengths=new HashSet<long>();
        var refClasses=new HashSet<string>();
        var jarCandidates=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var jars=new List<string>();
        var pending=new Stack<FileSystemInfo>();
        foreach(string root in roots.Where(p=>!String.IsNullOrWhiteSpace(p))){
            try {pending.Push(new DirectoryInfo(root));}
            catch(ArgumentException){errors++;}
            catch(IOException){errors++;}
        }
        var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while(pending.Count>0 && files<250000) {
            var item=pending.Pop();
            try {
                string path=item.FullName;
                if(!seen.Add(path))continue;
                var attr=item.Attributes;
                if((int)attr==-1){errors++;continue;}
                if((attr & FileAttributes.ReparsePoint)!=0) {links++; continue;}
                if((attr & FileAttributes.Directory)!=0) {
                    foreach(var child in ((DirectoryInfo)item).EnumerateFileSystemInfos()) pending.Push(child);
                    continue;
                }
                files++;
                var file=item as FileInfo;
                long length=file==null?new FileInfo(path).Length:file.Length;
                if(length==8107 || length==8119 || length==237848 || length==NativeFileSize) {
                    hashes++;
                    using(var f=File.OpenRead(path)) using(var sha=SHA256.Create()) {
                        string h=BitConverter.ToString(sha.ComputeHash(f)).Replace("-","").ToLowerInvariant();
                        if(String.Equals(h,NativeFileHash,StringComparison.OrdinalIgnoreCase)){
                            Hit("EXACT | Prestige Client native library 1.21.11.0 on disk | "+path+" | "+h);
                            continue;
                        }
                        string sample=Sample(h);
                        if(sample!=null){
                            if(sample=="JAR loader"){
                                f.Position=0;
                                using(var z=new ZipArchive(f,ZipArchiveMode.Read,true))refClasses.UnionWith(ClassHashes(z,referenceLengths,true));
                            }
                            Hit("EXACT | "+sample+" on disk | "+path+" | "+h);
                            FileHandleInfo info;
                            if(GetFileInformationByHandle(f.SafeFileHandle,out info) && info.Links>1)
                                Hit("REVIEW | Known loader has "+info.Links+" hard links | "+path);
                            continue;}
                    }
                }
                if(path.EndsWith(".jar",StringComparison.OrdinalIgnoreCase) && length<=4*1024*1024 && length>0) {
                    if(length<=128*1024 && jarCandidates.Count<2048)jarCandidates.Add(path);
                    jars.Add(path);
                }
            } catch(UnauthorizedAccessException){errors++;} catch(IOException){errors++;} catch(ArgumentException){errors++;}
        }
        var options=new System.Threading.Tasks.ParallelOptions{MaxDegreeOfParallelism=Math.Min(2,Environment.ProcessorCount)};
        System.Threading.Tasks.Parallel.ForEach(jars,options,()=>new JarBuffers(),(path,loop,buffers)=>{
            bool compare=refClasses.Count>=2 && jarCandidates.Contains(path);
            int pendingChecks=compare?2:1;
            try{
                using(var f=File.OpenRead(path))using(var z=new ZipArchive(f,ZipArchiveMode.Read)){
                    try{
                        string reason=JarFileIndicator(z,buffers);
                        if(reason!=null)Hit((reason.StartsWith("GENERIC:")?"GENERIC | ":"FILE INDICATOR | ")+reason+" | "+path);
                    }catch(Exception e){
                        if(!ArchiveReadError(e))throw;
                        System.Threading.Interlocked.Increment(ref errors);
                    }
                    pendingChecks--;
                    if(compare){
                        int shared=ClassHashes(z,referenceLengths).Count(refClasses.Contains);
                        if(shared>=2)Hit("FILE INDICATOR | "+shared+" identical class files shared with verified JAR loader | "+path);
                    }
                }
            }catch(Exception e){
                if(!ArchiveReadError(e))throw;
                System.Threading.Interlocked.Add(ref errors,pendingChecks);
            }
            return buffers;
        },buffers=>{});
        Log("Reference class fingerprints available: "+refClasses.Count+"; small repack candidates retained: "+jarCandidates.Count+" (limit 2048)");
        Log("Disk coverage: "+files+" files inspected; "+hashes+" size candidates hashed; "+errors+" unavailable; "+links+" links skipped; scan limit reached: "+(pending.Count>0));
    }
    static bool ArchiveReadError(Exception e){
        return e is InvalidDataException || e is IOException || e is UnauthorizedAccessException || e is ArgumentException;
    }
    [StructLayout(LayoutKind.Sequential)] struct Region {
        public IntPtr Base, AllocationBase; public uint AllocationProtect; public UIntPtr Size; public uint State,Protect,Type;
    }
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern UIntPtr VirtualQueryEx(IntPtr h,IntPtr p,out Region r,UIntPtr size);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h,IntPtr p,byte[] data,UIntPtr size,out UIntPtr count);
    static readonly string[] Markers = {Host+"/stage2Download", Host+"/launcherDownload","net/taskflow/sched/TaskScheduler","net.taskflow.sched.TaskScheduler","net/taskflow/util/TaskScheduler","net.taskflow.util.TaskScheduler"};
    const int SchedulerBits=0x3c;
    static readonly string[] ConsoleLines = {"Initializing Prestige","Hook mode: Legacy (JVMTI retransform)"};
    // Use byte-pair shifts to skip impossible matches.
    static readonly string[] Labels = Markers.Concat(ConsoleLines).Concat(new[]{Host}).ToArray();
    static readonly int HostBit=1<<(Labels.Length-1);
    static readonly Dictionary<int,DateTime> GameStarts=new Dictionary<int,DateTime>();
    static readonly byte[][] Patterns = Labels.SelectMany(s => new[]{Encoding.ASCII.GetBytes(s),Encoding.Unicode.GetBytes(s)}).ToArray();
    static readonly int Window = Patterns.Min(p=>p.Length);
    static readonly int Overlap = Patterns.Max(p=>p.Length)-1;
    static readonly byte[] Shift = BuildShift();
    static int Pair(byte[] b,int i) { return (b[i-1]<<8)|b[i]; }
    static byte[] BuildShift() {
        var shifts=Enumerable.Repeat((byte)(Window-1),65536).ToArray();
        foreach(var p in Patterns)
            for(int i=1;i<Window;i++) {
                int key=Pair(p,i);
                shifts[key]=Math.Min(shifts[key],(byte)(Window-1-i));
            }
        return shifts;
    }
    static int MatchBlock(byte[] b,int n,int mask) {
        for(int end=Window-1; end<n;) {
            int shift=Shift[Pair(b,end)];
            if(shift>0) {end+=shift;continue;}
            int start=end-Window+1;
            for(int i=0;i<Patterns.Length;i++) {
                int bit=1<<(i/2);
                var p=Patterns[i];
                if((mask&bit)!=0 || start+p.Length>n || b[start]!=p[0]) continue;
                int j=1;
                while(j<p.Length && b[start+j]==p[j]) j++;
                if(j==p.Length) mask|=bit;
            }
            end++;
        }
        return mask;
    }
    static bool PrivateDll(IntPtr process, IntPtr allocation) {
        byte[] header=new byte[4096]; UIntPtr read;
        ReadProcessMemory(process,allocation,header,(UIntPtr)header.Length,out read);
        int n=(int)read.ToUInt64();
        if(n<64 || header[0]!='M' || header[1]!='Z') return false;
        int pe=BitConverter.ToInt32(header,60);
        if(pe<64 || pe>n-24 || BitConverter.ToUInt32(header,pe)!=0x4550) return false;
        int sections=BitConverter.ToUInt16(header,pe+6);
        int optional=BitConverter.ToUInt16(header,pe+20);
        if(sections<1 || sections>96 || optional<64 || pe+24+optional+sections*40>n) return false;
        int magic=BitConverter.ToUInt16(header,pe+24);
        if((magic!=267 && magic!=523) || (BitConverter.ToUInt16(header,pe+22)&0x2000)==0) return false;
        for(int i=0;i<sections;i++)
            if((BitConverter.ToUInt32(header,pe+24+optional+i*40+36)&0x20000000)!=0) return true;
        return false;
    }
    sealed class MarkedRegion {
        public long Start,End;
        public string Name;
    }
    static readonly Dictionary<int,Dictionary<long,MarkedRegion>> MarkedRegions=new Dictionary<int,Dictionary<long,MarkedRegion>>();
    static void RecordNativeRegion(int pid,IntPtr allocation,long end,string name) {
        Dictionary<long,MarkedRegion> regions;
        if(!MarkedRegions.TryGetValue(pid,out regions)) MarkedRegions[pid]=regions=new Dictionary<long,MarkedRegion>();
        long start=allocation.ToInt64();
        regions[start]=new MarkedRegion{Start=start,End=end,Name=name};
    }
    static string RegionAt(int pid,string address) {
        Dictionary<long,MarkedRegion> regions;long start;
        if(!address.StartsWith("0x",StringComparison.OrdinalIgnoreCase) || !MarkedRegions.TryGetValue(pid,out regions) ||
            !long.TryParse(address.Substring(2),System.Globalization.NumberStyles.HexNumber,System.Globalization.CultureInfo.InvariantCulture,out start))return null;
        foreach(var r in regions.Values) if(start>=r.Start && start<r.End)return r.Name;
        return null;
    }
    static readonly Dictionary<int,long> LoadedSchedulerPids=new Dictionary<int,long>();
    static readonly Dictionary<int,Tuple<long,int>> StackFrames=new Dictionary<int,Tuple<long,int>>();
    static void AcceptStackFrame(string record) {
        string[] parts=record.Split('@');
        int pid;long ticks;
        if(parts.Length!=3 || !int.TryParse(parts[0],out pid) || !long.TryParse(parts[1],out ticks) ||
           ticks<0 || ticks>DateTime.MaxValue.Ticks || !gamePids.Contains(pid) || !SameLiveProcess(pid,new DateTime(ticks,DateTimeKind.Utc)))return;
        int bit=parts[2]=="util"?1:parts[2]=="sched"?2:0;
        if(bit==0)return;
        Tuple<long,int> previous;
        int combined=StackFrames.TryGetValue(pid,out previous) && previous.Item1==ticks?previous.Item2|bit:bit;
        StackFrames[pid]=Tuple.Create(ticks,combined);
        SessionLine(pid,"JVM FRAME | Minecraft PID "+pid+" | JVM thread stack contains net.taskflow."+parts[2]+".TaskScheduler | class name attribution only");
    }
    static int NativeTraceLevel(int mask) {
        int legacyPair=3<<Markers.Length;
        if((mask&3)!=0 || (mask&legacyPair)==legacyPair ||
           ((mask&HostBit)!=0 && (mask&SchedulerBits)!=0)) return 2;
        return (mask&HostBit)!=0?1:0;
    }
    static string JavaAgentExport(byte[] directory, uint directoryRva, uint imageSize) {
        if(directory.Length<40) return null;
        uint names=BitConverter.ToUInt32(directory,24);
        uint functions=BitConverter.ToUInt32(directory,20);
        long nameTable=(long)BitConverter.ToUInt32(directory,32)-directoryRva;
        long ordinals=(long)BitConverter.ToUInt32(directory,36)-directoryRva;
        long addresses=(long)BitConverter.ToUInt32(directory,28)-directoryRva;
        if(names>65536 || functions>65536 || nameTable<0 || ordinals<0 || addresses<0 ||
           nameTable+4L*names>directory.Length || ordinals+2L*names>directory.Length ||
           addresses+4L*functions>directory.Length) return null;
        for(int i=0;i<names;i++){
            long name=(long)BitConverter.ToUInt32(directory,(int)nameTable+4*i)-directoryRva;
            if(name<0 || name+13>directory.Length || directory[(int)name]!='A') continue;
            int ordinal=BitConverter.ToUInt16(directory,(int)ordinals+2*i);
            if(ordinal>=functions) continue;
            uint function=BitConverter.ToUInt32(directory,(int)addresses+4*ordinal);
            if(function==0 || function>=imageSize || (function>=directoryRva && function-directoryRva<directory.Length)) continue;
            int end=(int)name;
            while(end<directory.Length && end-name<=14 && directory[end]!=0)end++;
            if(end==directory.Length || directory[end]!=0)continue;
            string entry=Encoding.ASCII.GetString(directory,(int)name,end-(int)name);
            if(entry=="Agent_OnAttach" || entry=="Agent_OnLoad")return entry;
        }
        return null;
    }
    static string InspectAgentModule(IntPtr process,IntPtr allocation,int moduleSize) {
        byte[] header=new byte[4096]; UIntPtr count;
        if(moduleSize<header.Length || !ReadProcessMemory(process,allocation,header,(UIntPtr)header.Length,out count) ||
           count.ToUInt64()!=(ulong)header.Length || header[0]!='M' || header[1]!='Z')return null;
        int pe=BitConverter.ToInt32(header,60);
        if(pe<64 || pe>header.Length-144 || BitConverter.ToUInt32(header,pe)!=0x4550)return null;
        int optional=pe+24, magic=BitConverter.ToUInt16(header,optional);
        int dataDirectory=magic==523?112:magic==267?96:0;
        if(dataDirectory==0 || BitConverter.ToUInt16(header,pe+20)<dataDirectory+8 ||
           BitConverter.ToUInt32(header,optional+dataDirectory-4)==0)return null;
        uint rva=BitConverter.ToUInt32(header,optional+dataDirectory);
        uint size=BitConverter.ToUInt32(header,optional+dataDirectory+4);
        if(rva==0 || size<40 || size>1024*1024 || (ulong)rva+size>(ulong)moduleSize)return null;
        byte[] directory=new byte[size];
        if(!ReadProcessMemory(process,IntPtr.Add(allocation,(int)rva),directory,(UIntPtr)size,out count) ||
           count.ToUInt64()!=size)return null;
        return JavaAgentExport(directory,rva,(uint)moduleSize);
    }
    static readonly Dictionary<int,string> NativeHostModules=new Dictionary<int,string>();
    static void ReportSessionMarkers(int pid,int mask) {
        string module;
        if(!NativeHostModules.TryGetValue(pid,out module))return;
        if((mask&SchedulerBits)!=0)
            SessionLine(pid,"SUSPECTED INJECTION | Minecraft PID "+pid+" | Prestige hostname in "+module+" and TaskScheduler marker in this process | text correlation; execution unverified");
    }
    static bool CheckNativeResource(int pid,IntPtr process,IntPtr image,string name){
        // Resource directory of the 1.21.11.0 x64 reference image.
        byte[] bytes=new byte[1224];UIntPtr count;
        if(!ReadProcessMemory(process,IntPtr.Add(image,0xee0000),bytes,(UIntPtr)bytes.Length,out count) || count.ToUInt64()!=(ulong)bytes.Length)return false;
        using(var sha=SHA256.Create()){
            string digest=BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","");
            if(digest=="DBA80F1CDAFC834149EC91E4EDF08A12241E3DBB9EC8920650B7453BD50E9382"){
                SessionLine(pid,"MODULE INDICATOR | Minecraft PID "+pid+" | "+name+" contains matching Prestige 1.21.11.0 resource bytes in memory");
                return true;
            }
        }
        return false;
    }
    static void CheckModuleFile(int pid,string path,bool hasHostname) {
        if(String.IsNullOrEmpty(path) || path.Length<3 || path[1]!=':' || path[2]!='\\')return;
        try {
            if(new DriveInfo(Path.GetPathRoot(path)).DriveType!=DriveType.Fixed)return;
            using(var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
                if(file.Length>64L*1024*1024 || (!hasHostname && file.Length!=NativeFileSize))return;
                string digest;
                using(var sha=SHA256.Create())digest=BitConverter.ToString(sha.ComputeHash(file)).Replace("-","");
                string name=Path.GetFileName(path);
                if(digest==NativeFileHash)
                    SessionLine(pid,"NATIVE FILE MATCH | Minecraft PID "+pid+" | "+name+" | backing file matches Prestige Client Native Library 1.21.11.0 (SHA-256 "+digest+")");
                else if(hasHostname){
                    var info=FileVersionInfo.GetVersionInfo(path);
                    if(info.ProductName=="Prestige Client" && info.FileDescription=="Prestige Client Native Library")
                        SessionLine(pid,"MODULE INDICATOR | Minecraft PID "+pid+" | "+name+" | Prestige hostname in memory and Prestige Client Native Library product information on disk | build unverified");
                }
                if(hasHostname)SessionLine(pid,"Module file | PID "+pid+" | "+name+" | SHA-256 on disk "+digest,false);
            }
        } catch(IOException){} catch(UnauthorizedAccessException){} catch(ArgumentException){} catch(System.ComponentModel.Win32Exception){}
    }
    static bool HasVersionString(byte[] resource,string key,string value){
        byte[] label=Encoding.Unicode.GetBytes(key+"\0"),text=Encoding.Unicode.GetBytes(value+"\0");
        for(int p=0;p+6+label.Length+text.Length<=resource.Length;p+=4){
            int length=BitConverter.ToUInt16(resource,p);
            if(length<6+label.Length+text.Length || p+length>resource.Length ||
               BitConverter.ToUInt16(resource,p+2)!=value.Length+1 || BitConverter.ToUInt16(resource,p+4)!=1)continue;
            int pos=(p+6+label.Length+3)&~3;
            if(pos+text.Length<=p+length && label.SequenceEqual(new ArraySegment<byte>(resource,p+6,label.Length)) &&
               text.SequenceEqual(new ArraySegment<byte>(resource,pos,text.Length)))return true;
        }
        return false;
    }
    static bool CheckBrandedImage(int pid,IntPtr process,IntPtr image,string name){
        byte[] header=new byte[4096];UIntPtr count;
        if(!ReadProcessMemory(process,image,header,(UIntPtr)header.Length,out count) || count.ToUInt64()!=4096 ||
           BitConverter.ToUInt16(header,0)!=0x5a4d)return false;
        int pe=BitConverter.ToInt32(header,60);
        if(pe<64 || pe>header.Length-176 || BitConverter.ToInt32(header,pe)!=0x4550 ||
           (BitConverter.ToUInt16(header,pe+22)&0x2000)==0)return false;
        int optional=pe+24,magic=BitConverter.ToUInt16(header,optional);
        int directories=magic==0x20b?112:magic==0x10b?96:0;
        if(directories==0 || BitConverter.ToUInt16(header,pe+20)<directories+24 ||
           BitConverter.ToUInt32(header,optional+directories-4)<3)return false;
        int resource=optional+directories+16;
        uint rva=BitConverter.ToUInt32(header,resource),length=BitConverter.ToUInt32(header,resource+4);
        if(rva==0 || rva>int.MaxValue || length<64 || length>1024*1024 ||
           (ulong)rva+length>BitConverter.ToUInt32(header,optional+56))return false;
        byte[] bytes=new byte[length];
        if(!ReadProcessMemory(process,IntPtr.Add(image,(int)rva),bytes,(UIntPtr)length,out count) || count.ToUInt64()!=length)return false;
        if(HasVersionString(bytes,"ProductName","Prestige Client") && HasVersionString(bytes,"FileDescription","Prestige Client Native Library")){
            SessionLine(pid,"MODULE INDICATOR | Minecraft PID "+pid+" | "+name+" contains the Prestige hostname and both native library version strings in mapped memory | build unverified");
            return true;
        }
        return false;
    }
    const int ClassOverlap=5878-1;
    static readonly byte[][] ClassHeaders={
        Convert.FromBase64String("yv66vgAAADQBSwEAH25ldC90YXNrZmxv"),
        Convert.FromBase64String("yv66vgAAADQBTQEAIG5ldC90YXNrZmxv")
    };
    static readonly int[] ClassSizes={5813,5878};
    static readonly string[] ClassDigests={
        "8F44AA1B8EDC2164364D35691775E0FB220FF5B110F60C189756838D756A79AC",
        "4DBD96D5E80D99B314FAD08583649E75D2DBA0FDBC5D6B6CC60DA322FA39BC7B"
    };
    static readonly string[] ClassVersions={"2.2.5","2.5.15"};
    static int MatchClassBytes(byte[] data,int length,int found) {
        for(int pos=0;pos+ClassSizes[0]<=length && found!=3;pos++){
            pos=Array.IndexOf(data,(byte)0xca,pos,length-ClassSizes[0]-pos+1);
            if(pos<0)break;
            for(int i=0;i<ClassSizes.Length;i++){
                if((found&(1<<i))!=0 || pos+ClassSizes[i]>length)continue;
                byte[] prefix=ClassHeaders[i];int j=1;
                while(j<prefix.Length && data[pos+j]==prefix[j])j++;
                if(j!=prefix.Length)continue;
                using(var sha=SHA256.Create()){
                    string digest=BitConverter.ToString(sha.ComputeHash(data,pos,ClassSizes[i])).Replace("-","");
                    if(digest==ClassDigests[i])found|=1<<i;
                }
            }
        }
        return found;
    }
    static void Memory() {
        var processes=Process.GetProcessesByName("java").Concat(Process.GetProcessesByName("javaw")).OrderByDescending(p=>gamePids.Contains(p.Id)).ToArray();
        ScanJavaProcesses(processes);
    }
    static void ScanJavaProcesses(Process[] processes) {
        Log("Live Java processes: "+processes.Length+" (includes non-Minecraft JVMs)");
        foreach(var p in processes) using(p) {
            int pid=p.Id;
            string target=gamePids.Contains(pid)?"MINECRAFT CLIENT":"Java (client identity unconfirmed)";
            Log(target+" | scanning live PID "+pid);
            try { var start=p.StartTime.ToUniversalTime(); if(gamePids.Contains(pid)) GameStarts[pid]=start; Log("Java PID "+pid+" | start UTC "+start.ToString("u")+" | uptime "+(DateTime.UtcNow-start).ToString(@"d\.hh\:mm\:ss")); }
            catch(System.ComponentModel.Win32Exception){Log("Start time unavailable for PID "+pid);}
            catch(InvalidOperationException){Log("PID "+pid+" exited.");continue;}
            var cleanupPaths=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            IntPtr h=OpenProcess(0x410,false,pid);
            if(h==IntPtr.Zero){Log("Unavailable: JVM PID "+pid+" could not be opened.");if(gamePids.Contains(pid))SessionCleanup(pid,cleanupPaths);continue;}
            var moduleSizes=new Dictionary<IntPtr,int>();
            var modulePaths=new Dictionary<IntPtr,string>();
            var agentChecks=new HashSet<IntPtr>();
            var moduleNames=new Dictionary<IntPtr,string>();var privateImages=new HashSet<IntPtr>();
            if(gamePids.Contains(pid)) try {
                foreach(ProcessModule module in p.Modules) using(module) {
                    IntPtr image=module.BaseAddress;
                    moduleNames[image]=module.ModuleName;
                    moduleSizes[image]=module.ModuleMemorySize;
                    bool resourceMatch=moduleSizes[image]==NativeImageSize && CheckNativeResource(pid,h,image,moduleNames[image]);
                    try{
                        modulePaths[image]=module.FileName;
                        if(resourceMatch)cleanupPaths.Add(modulePaths[image]);
                        if(moduleSizes[image]==NativeImageSize)CheckModuleFile(pid,modulePaths[image],false);
                    } catch(System.ComponentModel.Win32Exception){}
                }
            }
            catch(System.ComponentModel.Win32Exception){Log("Coverage incomplete: native module enumeration PID "+pid);}
            catch(InvalidOperationException){Log("Coverage incomplete: process exited during module enumeration");}
            long address=0,total=0; IntPtr allocation=IntPtr.Zero;int localMask=0; int failures=0;
            int mask=0;
            int reportedNativeLevel=0;
            var inspectedAllocations=new HashSet<IntPtr>();
            bool hostnameImageChecked=false;
            var clock=Stopwatch.StartNew();
            byte[] buf=new byte[512*1024];
            int overlap=gamePids.Contains(pid)?ClassOverlap:Overlap;
            int classMatches=0;
            byte[] block=new byte[buf.Length+overlap];
            int tail=0;
            try {
                Region r;
                while(clock.Elapsed.TotalSeconds<60 && VirtualQueryEx(h,new IntPtr(address),out r,(UIntPtr)Marshal.SizeOf(typeof(Region))).ToUInt64()>0) {
                    long end=checked(r.Base.ToInt64()+(long)r.Size.ToUInt64());
                    if(end<=address) break;
                    if(allocation!=r.AllocationBase){allocation=r.AllocationBase;localMask=0;reportedNativeLevel=0;tail=0;hostnameImageChecked=false;}
                    uint perm=r.Protect & 255;
                    if(r.State==0x1000 && r.Type==0x20000 && (r.Protect&256)==0 && perm>=16 &&
                        inspectedAllocations.Add(r.AllocationBase) && PrivateDll(h,r.AllocationBase))
                        { privateImages.Add(allocation); SessionLine(pid,"GENERIC | Private allocation with executable protection and DLL headers | PID "+pid+" | allocation 0x"+r.AllocationBase.ToInt64().ToString("X")+" | possible manual map; payload identity unknown"); }
                    if(r.State==0x1000 && (r.Protect&256)==0 && (perm==2||perm==4||perm==8||perm==32||perm==64||perm==128)) {
                        for(long pos=address;pos<end && clock.Elapsed.TotalSeconds<60;) {
                            int size=(int)Math.Min(buf.Length,end-pos);
                            UIntPtr count;
                            ReadProcessMemory(h,new IntPtr(pos),buf,(UIntPtr)size,out count);
                            int n=(int)count.ToUInt64();
                            if(n==0 && size>Environment.SystemPageSize){
                                // Retry one page when a larger read fails.
                                size=Math.Min(size,Environment.SystemPageSize-(int)(pos%Environment.SystemPageSize));
                                ReadProcessMemory(h,new IntPtr(pos),buf,(UIntPtr)size,out count);
                                n=(int)count.ToUInt64();
                            }
                            if(n>0) {
                                Buffer.BlockCopy(buf,0,block,tail,n);
                                int length=tail+n;
                                if(gamePids.Contains(pid) && classMatches!=3){
                                    int next=MatchClassBytes(block,length,classMatches);
                                    for(int i=0;i<ClassSizes.Length;i++)
                                        if(((classMatches^next)&(1<<i))!=0)
                                            SessionLine(pid,"REFERENCE BYTES | Minecraft PID "+pid+" | TaskScheduler "+ClassVersions[i]+" class SHA-256 matched in memory");
                                    classMatches=next;
                                }
                                int previous=mask;
                                localMask=MatchBlock(block,length,localMask);
                                mask|=localMask;
                                for(int i=0;i<Markers.Length;i++)
                                    if(((mask^previous)&(1<<i))!=0)
                                        SessionLine(pid,"REVIEW | JVM PID "+pid+" contains loader marker | "+Markers[i]+" | string presence alone does not establish execution");
                                if(gamePids.Contains(pid) && (previous&HostBit)==0 && (mask&HostBit)!=0)
                                    SessionLine(pid,"REVIEW | Prestige API hostname in Minecraft memory | PID "+pid+" | hostname text alone does not confirm injection");
                                int pairMask=3<<Markers.Length;
                                if((previous&pairMask)!=pairMask && (mask&pairMask)==pairMask)
                                    SessionLine(pid,"REVIEW | Both reported Prestige Legacy console strings in Java PID "+pid+" | same-process text evidence; build and execution unverified");
                                total+=n;
                                tail=Math.Min(length,overlap);
                                Buffer.BlockCopy(block,length-tail,block,0,tail);
                            }
                            if(n<size)failures++;
                            if(n==0)tail=0;
                            pos+=n>0?n:size;
                        }
                    } else tail=0;
                    string backing;
                    bool listed=moduleNames.TryGetValue(allocation,out backing);
                    bool moduleCandidate=listed || privateImages.Contains(allocation);
                    if(gamePids.Contains(pid) && (localMask&HostBit)!=0 && !hostnameImageChecked &&
                       (moduleCandidate || r.Type==0x1000000)){
                        hostnameImageChecked=true;
                        if(moduleCandidate || PrivateDll(h,allocation)){
                            bool branded=CheckBrandedImage(pid,h,allocation,backing??"DLL image at 0x"+allocation.ToInt64().ToString("X"));
                            string modulePath;
                            if(listed && modulePaths.TryGetValue(allocation,out modulePath)){
                                if(branded)cleanupPaths.Add(modulePath);
                                CheckModuleFile(pid,modulePath,true);
                            }
                            if(!NativeHostModules.ContainsKey(pid))
                                NativeHostModules[pid]=backing??"DLL image at 0x"+allocation.ToInt64().ToString("X");
                        }
                    }
                    if(gamePids.Contains(pid) && localMask!=0 && moduleCandidate){
                        int moduleSize;
                        if((localMask&HostBit)!=0 && moduleSizes.TryGetValue(allocation,out moduleSize) && agentChecks.Add(allocation)){
                            string entry=InspectAgentModule(h,allocation,moduleSize);
                            if(entry!=null) SessionLine(pid,"LINKED | Minecraft PID "+pid+" | "+backing+" contains the Prestige hostname and exports "+entry+" | Java agent entry point present; invocation unverified");
                        }
                        int level=NativeTraceLevel(localMask);
                        if(level>reportedNativeLevel){
                            reportedNativeLevel=level;
                            SessionLine(pid,(level==2?"LINKED":"REVIEW")+" | Minecraft PID "+pid+" | "+
                                (level==2?((localMask&3)!=0?"Prestige loader endpoint":(localMask&(3<<Markers.Length))==(3<<Markers.Length)?"paired Prestige legacy markers":"Prestige hostname and TaskScheduler class marker"):"Prestige hostname")+
                                " in "+(backing??"private DLL-like memory")+" at 0x"+allocation.ToInt64().ToString("X"));
                        }
                        if(level>0) RecordNativeRegion(pid,allocation,end,backing??"private DLL-like memory");
                    }
                    address=end;
                }
                if(MarkedRegions.ContainsKey(pid)) try {
                    var seenStarts=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach(ProcessThread thread in p.Threads) using(thread) {
                        try {
                            string owner=RegionAt(pid,"0x"+thread.StartAddress.ToInt64().ToString("X"));
                            if(owner!=null && seenStarts.Add(owner))
                                SessionLine(pid,"LINKED | Minecraft PID "+pid+" | live thread start in "+owner+" with a Prestige marker");
                        } catch(System.ComponentModel.Win32Exception){} catch(InvalidOperationException){}
                    }
                } catch(System.ComponentModel.Win32Exception){Log("Coverage incomplete: Minecraft thread check");}
                  catch(InvalidOperationException){Log("Coverage incomplete: Minecraft thread check");}
                ReportSessionMarkers(pid,mask);
                Tuple<long,int> frames;DateTime sampledStart;
                if(StackFrames.TryGetValue(pid,out frames) && GameStarts.TryGetValue(pid,out sampledStart) && frames.Item1==sampledStart.Ticks){
                    for(int i=0;i<ClassVersions.Length;i++)if((frames.Item2 & classMatches & (1<<i))!=0)
                        SessionLine(pid,"LINKED | Minecraft PID "+pid+" | TaskScheduler "+ClassVersions[i]+" stack frame and exact reference class bytes in this JVM | executing class origin unverified");
                }
                long classStart; DateTime memoryStart;
                if(LoadedSchedulerPids.TryGetValue(pid,out classStart) && GameStarts.TryGetValue(pid,out memoryStart) && memoryStart.Ticks==classStart && (mask&HostBit)!=0)
                    SessionLine(pid,"LINKED | Minecraft PID "+pid+" | JVM reports TaskScheduler loaded and the Prestige API hostname was found in this process | injection unconfirmed");
                PrintSessionLines(pid);
                if(gamePids.Contains(pid)){
                    string nativeHost;
                    Log("Session evidence | PID "+pid+" | hostname in native module: "+
                        (NativeHostModules.TryGetValue(pid,out nativeHost)?nativeHost:"not observed")+
                        " | TaskScheduler text: "+((mask&SchedulerBits)!=0?"found":"not observed"));
                }
                int markerCount=Markers.Where((m,i)=>(mask&(1<<i))!=0).Count();
                bool consolePair=(mask&(3<<Markers.Length))==(3<<Markers.Length);
                Log(target+" | PID "+pid+" | loader markers: "+markerCount+" | API hostname in memory: "+((mask&HostBit)!=0)+" | Prestige console pair: "+consolePair+" | "+(total/1048576)+" MiB read; partial/unreadable chunks "+failures+"; time limit reached: "+(clock.Elapsed.TotalSeconds>=60));
            } finally { CloseHandle(h); PrintSessionLines(pid); }
            if(gamePids.Contains(pid))SessionCleanup(pid,cleanupPaths);
        }
    }
    [DllImport("ntdll.dll")] static extern int RtlDecompressBufferEx(ushort format,byte[] dst,int capacity,byte[] src,int size,out int written,byte[] workspace);
    [DllImport("ntdll.dll")] static extern int RtlGetCompressionWorkSpaceSize(ushort format,out int compress,out int decompress);
    static byte[] Unpack(byte[] b) {
        if(b.Length<8) return null;
        if(Bytes.GetString(b,0,3)!="MAM") return b;
        int capacity=BitConverter.ToInt32(b,4),c,d,w;
        if(b[3]!=4 || capacity<=0 || capacity>32*1024*1024 || RtlGetCompressionWorkSpaceSize(4,out c,out d)!=0) return null;
        byte[] output=new byte[capacity], src=new byte[b.Length-8];
        Buffer.BlockCopy(b,8,src,0,src.Length);
        return RtlDecompressBufferEx(4,output,capacity,src,src.Length,out w,new byte[Math.Max(c,d)])==0 && w==capacity ? output:null;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
    static extern bool GetVolumeInformation(string root,StringBuilder name,uint capacity,out uint serial,out uint maxName,out uint flags,StringBuilder fs,uint fsCapacity);
    static readonly Regex PrefetchVolume=new Regex(@"^\\VOLUME\{[0-9a-f]{16}-([0-9a-f]{8})\}\\",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    static string ResolvePrefetchJar(string reference,Dictionary<string,string> devices,Dictionary<string,string> serials) {
        string drive=null,relative=null;
        var volume=PrefetchVolume.Match(reference);
        if(volume.Success){
            if(!serials.TryGetValue(volume.Groups[1].Value,out drive) || drive==null)return null;
            relative=reference.Substring(volume.Length);
        }else foreach(var pair in devices){
            string prefix=reference.StartsWith(pair.Key+"\\",StringComparison.OrdinalIgnoreCase)?pair.Key+"\\":pair.Value;
            if(!reference.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))continue;
            drive=pair.Key;relative=reference.Substring(prefix.Length);break;
        }
        if(String.IsNullOrEmpty(relative) || relative.IndexOfAny(new[]{':','/','*','?','"','<','>','|'})>=0)return null;
        if(relative.Split('\\').Any(part=>part.Length==0 || part=="." || part==".." || part.TrimEnd(' ','.')!=part))return null;
        return drive+"\\"+relative;
    }
    static bool HasLinkedComponent(string path){
        string current=Path.GetPathRoot(path);
        foreach(string component in path.Substring(current.Length).Split('\\')){
            current=Path.Combine(current,component);
            if((File.GetAttributes(current)&FileAttributes.ReparsePoint)!=0)return true;
        }
        return false;
    }
    static void Prefetch() {
        int read=0, skipped=0, references=0;
        var volumes=new Dictionary<string,string>();
        var serials=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        int unresolved=0;
        foreach(var d in DriveInfo.GetDrives()){
            if(d.DriveType!=DriveType.Fixed)continue;
            string letter=d.Name.Substring(0,2);var device=new StringBuilder(1024);
            if(QueryDosDevice(letter,device,device.Capacity)!=0)volumes[letter]=device.ToString()+"\\";
            uint serial,maxName,flags;
            if(GetVolumeInformation(d.Name,null,0,out serial,out maxName,out flags,null,0)){
                string id=serial.ToString("X8");
                serials[id]=serials.ContainsKey(id)?null:letter;
            }
        }
        var checkedPaths=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var f in Directory.EnumerateFiles(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"Prefetch"),"*.pf")) {
            string name=Path.GetFileName(f);
            try {
                if(new FileInfo(f).Length>32*1024*1024){skipped++;continue;}
                byte[] b=Unpack(File.ReadAllBytes(f));
                if(b==null || b.Length<108 || Bytes.GetString(b,4,4)!="SCCA"){skipped++;continue;}
                int offset=BitConverter.ToInt32(b,100), length=BitConverter.ToInt32(b,104);
                if(offset<0 || length<0 || (length%2)!=0 || (long)offset+length>b.Length){skipped++;continue;}
                read++;
                foreach(string s in Encoding.Unicode.GetString(b,offset,length).Split('\0')) {
                    if(!s.EndsWith(".jar",StringComparison.OrdinalIgnoreCase)) continue;
                    if(s.EndsWith(@"\taskflow-2.5.15.jar",StringComparison.OrdinalIgnoreCase) || s.EndsWith(@"\taskflow-2.2.5.jar",StringComparison.OrdinalIgnoreCase))
                        Hit("REVIEW | Prefetch filename lead | "+name+" | "+s+" | filename evidence only");
                    references++;
                    string path=ResolvePrefetchJar(s,volumes,serials);
                    if(path==null){unresolved++;continue;}
                    if(!checkedPaths.Add(path))continue;
                    try {
                        if(!HasLinkedComponent(path) && new FileInfo(path).Length<=4*1024*1024 && LoaderStructure(path))
                            Hit("FILE INDICATOR | Prefetch-referenced JAR currently matches loader structure | "+name+" | "+path);
                    } catch(FileNotFoundException){} catch(DirectoryNotFoundException){} catch(InvalidDataException){skipped++;}
                      catch(IOException){skipped++;} catch(UnauthorizedAccessException){skipped++;} catch(ArgumentException){skipped++;}
                }
            } catch(IOException){skipped++;} catch(UnauthorizedAccessException){skipped++;}
        }
        Log("Prefetch records parsed: "+read+"; JAR references: "+references+"; unique resolved paths attempted: "+checkedPaths.Count+"; unresolved references: "+unresolved+"; skips/errors: "+skipped);
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern uint QueryDosDevice(string device,StringBuilder target,int size);
    static bool SameLiveProcess(int pid,DateTime start) {
        try {using(var p=Process.GetProcessById(pid)) return p.StartTime.ToUniversalTime()==start;}
        catch(ArgumentException){return false;} catch(InvalidOperationException){return false;} catch(System.ComponentModel.Win32Exception){return false;}
    }
    static readonly HashSet<string> CleanupEventsSeen=new HashSet<string>();
    static bool MissingModulePath(string path){
        if(String.IsNullOrEmpty(path) || path.Length<3 || path[1]!=':' || path[2]!='\\')return false;
        try{
            if(new DriveInfo(Path.GetPathRoot(path)).DriveType!=DriveType.Fixed)return false;
            File.GetAttributes(path);
        } catch(FileNotFoundException){return true;}
        catch(IOException){} catch(UnauthorizedAccessException){} catch(System.Security.SecurityException){} catch(ArgumentException){}
        return false;
    }
    static string DeletedComponent(int eventId,int pid,DateTime start,DateTime end,DateTime time,Func<string,string> field){
        int actor;
        if((eventId!=23 && eventId!=26) || time<start || time>end ||
           !int.TryParse(field("ProcessId"),out actor) || actor!=pid || !Java(field("Image")) ||
           String.IsNullOrWhiteSpace(field("TargetFilename")))return null;
        string hashes=field("Hashes")??"";
        if(hashes.Split(',',';').Any(h=>h.Trim().Equals("SHA256="+NativeFileHash,StringComparison.OrdinalIgnoreCase)))
            return "Prestige native library";
        return Sample(hashes);
    }
    static bool AuditedDeleteAccess(int pid,ISet<string> paths,Func<string,string> field){
        string actor=field("ProcessId"), mask=field("AccessMask");
        uint process,rights;
        return field("ObjectType")=="File" && Java(field("ProcessName")) &&
            actor.StartsWith("0x",StringComparison.OrdinalIgnoreCase) && mask.StartsWith("0x",StringComparison.OrdinalIgnoreCase) &&
            UInt32.TryParse(actor.Substring(2),System.Globalization.NumberStyles.HexNumber,null,out process) && process==pid &&
            UInt32.TryParse(mask.Substring(2),System.Globalization.NumberStyles.HexNumber,null,out rights) && (rights&0x10000)!=0 &&
            paths.Contains(field("ObjectName"));
    }
    static void AuditCleanup(int pid,DateTime start,DateTime end,IEnumerable<string> paths,string reason){
        var candidates=new HashSet<string>(paths,StringComparer.OrdinalIgnoreCase);
        Log("Sysmon deletion records unavailable | "+reason);
        if(candidates.Count==0){Log("No identified module path to correlate with Security auditing.");return;}
        string filter="*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4663 and TimeCreated[@SystemTime >= '"+start.ToString("o")+"']] and EventData[Data[@Name='ProcessId']='0x"+pid.ToString("x")+"' or Data[@Name='ProcessId']='0x"+pid.ToString("X")+"']]";
        int records=0,matches=0;
        try{
            WithEventFallback("Security",delegate(string src,PathType type){
                using(var reader=new EventLogReader(new EventLogQuery(src,type,filter){ReverseDirection=true})){
                    EventRecord e;
                    while(records<5000 && (e=reader.ReadEvent())!=null)using(e){
                        records++;
                        if(!e.TimeCreated.HasValue)continue;
                        DateTime time=e.TimeCreated.Value.ToUniversalTime();
                        if(time<start || time>end)continue;
                        var fields=XDocument.Parse(e.ToXml()).Descendants().Where(x=>x.Name.LocalName=="Data" && x.Attribute("Name")!=null)
                            .ToDictionary(x=>(string)x.Attribute("Name"),x=>x.Value,StringComparer.OrdinalIgnoreCase);
                        Func<string,string> field=k=>fields.ContainsKey(k)?fields[k]:"";
                        if(!AuditedDeleteAccess(pid,candidates,field))continue;
                        Hit("REVIEW | Minecraft PID "+pid+" used delete access on a module path with Prestige markers | "+field("ObjectName")+" | "+time.ToString("u")+" | Security 4663 record "+e.RecordId+" | deletion unconfirmed");
                        matches++;
                    }
                }
            });
            Log("Security audit fallback | "+records+" file-access records checked, "+matches+" matching delete-access records"+(records==5000?" (record limit reached)":""));
        }catch(Exception e){if(!EventSourceError(e))throw;Log("Unavailable: Security file-access audit | "+e.Message);}
    }
    static void SessionCleanup(int pid,IEnumerable<string> paths){
        Heading("Possible cleanup",false,"  |  PID "+pid);
        int traces=0;
        foreach(string path in paths.Where(MissingModulePath)){
            Hit("REVIEW | Minecraft PID "+pid+" | module with Prestige markers in memory, backing file missing | "+path+" | removal cause unknown");
            traces++;
        }
        DateTime start, end=DateTime.UtcNow;
        if(!GameStarts.TryGetValue(pid,out start) || !SameLiveProcess(pid,start)){
            Log("Unavailable: session identity could not be verified for deletion history");return;
        }
        string filter="*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and (EventID=23 or EventID=26) and TimeCreated[@SystemTime >= '"+start.ToString("o",System.Globalization.CultureInfo.InvariantCulture)+"']] and EventData[Data[@Name='ProcessId']='"+pid+"']]";
        try{
            WithEventFallback("Microsoft-Windows-Sysmon/Operational",delegate(string source,PathType type){
                var query=new EventLogQuery(source,type,filter){ReverseDirection=true};
                int count=0;
                using(var reader=new EventLogReader(query)){
                    EventRecord entry;
                    while(count<5000 && (entry=reader.ReadEvent())!=null)using(entry){
                        count++;
                        if(!entry.TimeCreated.HasValue || entry.ProviderName!="Microsoft-Windows-Sysmon")continue;
                        var fields=XDocument.Parse(entry.ToXml()).Descendants().Where(x=>x.Name.LocalName=="Data" && x.Attribute("Name")!=null)
                            .ToDictionary(x=>(string)x.Attribute("Name"),x=>x.Value,StringComparer.OrdinalIgnoreCase);
                        Func<string,string> field=k=>fields.ContainsKey(k)?fields[k]:"";
                        DateTime time=entry.TimeCreated.Value.ToUniversalTime();
                        string component=DeletedComponent(entry.Id,pid,start,end,time,field);
                        if(component==null)continue;
                        string where=" | "+time.ToString("u")+" | Sysmon "+entry.Id+" record "+entry.RecordId;
                        if(!CleanupEventsSeen.Add(pid+"|"+field("TargetFilename")+where))continue;
                        Hit("REVIEW | Minecraft PID "+pid+" deleted a hash-matched "+component+" | "+field("TargetFilename")+where+" | intent unknown");
                        traces++;
                    }
                }
                if(count==5000)Log("Coverage incomplete: session deletion record limit reached");
            });
            if(traces==0)Log("No cleanup indicators found in the evidence checked.");
        }catch(Exception e){if(!EventSourceError(e))throw;AuditCleanup(pid,start,end,paths,e.Message);}
    }
    static readonly Regex MinecraftMain=new Regex(@"(?:^|[\s""])(?:net\.minecraft\.client\.main\.Main|(?:net\.fabricmc\.loader(?:\.impl)?|org\.quiltmc\.loader\.impl)\.launch\.knot\.KnotClient)(?=[\s""]|$)",RegexOptions.CultureInvariant);
    static string PastModuleLoad(string image,string hashes,string module,string product,string description,bool minecraft,string pid){
        if(!Java(image) || String.IsNullOrWhiteSpace(module))return null;
        bool exact=!String.IsNullOrEmpty(hashes) && hashes.Split(',',';').Any(h=>h.Trim().Equals("SHA256="+NativeFileHash,StringComparison.OrdinalIgnoreCase));
        bool branded=product=="Prestige Client" && description=="Prestige Client Native Library";
        if(!exact && !branded)return null;
        string target=minecraft?"Minecraft":"Java (game unverified)";
        return (exact?"PAST LOAD":"PAST LOAD LEAD")+" | "+target+" PID "+pid+" loaded "+module+
            (exact?" | recorded SHA-256 matches Prestige native library 1.21.11.0":" | matching product details; build unverified");
    }
    static void Events(string channel,PathType kindOfPath) {
        var known=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var minecraftRuns=new HashSet<Guid>();
        var apiQueries=new Dictionary<string,DateTime>(StringComparer.OrdinalIgnoreCase);
        var remoteThreads=new Dictionary<string,DateTime>(StringComparer.OrdinalIgnoreCase);
        // Collect process identities before correlating events.
        foreach(var ids in new[]{new[]{1},new[]{8,22,23,26},new[]{10},new[]{13},new[]{7}}) {
            string query="*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and ("+String.Join(" or ",ids.Select(i=>"EventID="+i))+") and TimeCreated[timediff(@SystemTime) <= 604800000]]]";
            if(ids[0]==10 && known.Count==0)continue;
            var q=new EventLogQuery(channel,kindOfPath,query){ReverseDirection=true};
            int records=0;
            using(var reader=new EventLogReader(q)) {
                EventRecord e;
                while(records<50000 && (e=reader.ReadEvent())!=null) using(e) {
                    records++;
                    var values=XDocument.Parse(e.ToXml()).Descendants().Where(x=>x.Name.LocalName=="Data" && x.Attribute("Name")!=null).ToDictionary(x=>(string)x.Attribute("Name"),x=>x.Value,StringComparer.OrdinalIgnoreCase);
                    Func<string,string> v=k=>values.ContainsKey(k)?values[k]:"";
                    string kind=Sample(v("Hashes")), id=v("ProcessGuid"), target=v("TargetFilename");
                    string when=e.TimeCreated.HasValue?e.TimeCreated.Value.ToUniversalTime().ToString("u"):"time unknown";
                    string where=" | "+when+" | Sysmon "+e.Id+" record "+e.RecordId;
                    Guid processGuid;
                    bool hasGuid=Guid.TryParse(id,out processGuid) && processGuid!=Guid.Empty;
                    if(e.Id==1 && hasGuid && Java(v("Image")) && MinecraftMain.IsMatch(v("CommandLine")))minecraftRuns.Add(processGuid);
                    if(e.Id==7){
                        string load=PastModuleLoad(v("Image"),v("Hashes"),v("ImageLoaded"),v("Product"),v("Description"),hasGuid && minecraftRuns.Contains(processGuid),v("ProcessId"));
                        if(load!=null)Hit(load+where);
                        continue;
                    }
                    if(e.Id==13 && v("TargetObject").EndsWith(@"\Memory Management\PrefetchParameters\EnablePrefetcher",StringComparison.OrdinalIgnoreCase))
                        Hit("GENERIC | Prefetch setting changed | "+v("Details")+where);
                    if(e.Id==1 && String.Equals(Path.GetFileName(v("Image")),"fsutil.exe",StringComparison.OrdinalIgnoreCase) &&
                       Regex.IsMatch(v("CommandLine"),@"(?i)\busn\s+deletejournal\b"))
                        Hit("GENERIC | USN journal deletion command recorded | outcome unknown"+where);
                    if((e.Id==8 || e.Id==10) && known.Contains(v("SourceProcessGuid")) && Java(v("TargetImage"))){
                        int pid; DateTime started;
                        if(int.TryParse(v("TargetProcessId"),out pid) && GameStarts.TryGetValue(pid,out started) &&
                           e.TimeCreated.HasValue && e.TimeCreated.Value.ToUniversalTime()>=started && SameLiveProcess(pid,started))
                            Hit("LINKED | Minecraft PID "+pid+" | Known loader "+(e.Id==8?"created a remote thread":"accessed this process with rights "+v("GrantedAccess"))+where);
                    }
                    if(e.Id==1 && IsShell(v("Image"))) CheckCommand(v("CommandLine"),where);
                    if(e.Id==22 && v("QueryName").TrimEnd('.').Equals("prestigeclient.vip",StringComparison.OrdinalIgnoreCase))
                        Hit("REVIEW | Launcher domain DNS query by "+v("Image")+where+" | endpoint and execution unknown");
                    if(e.Id==1 && kind!=null) {
                        Hit("EXACT | "+kind+" process created | "+v("Image")+where);
                        if(id.Length>0) known.Add(id);
                    }
                    if(e.Id==22 && v("QueryName").TrimEnd('.').Equals(Host,StringComparison.OrdinalIgnoreCase)) {
                        int queryPid=0; DateTime started;
                        bool current=Java(v("Image")) && int.TryParse(v("ProcessId"),out queryPid) &&
                            GameStarts.TryGetValue(queryPid,out started) && e.TimeCreated.HasValue &&
                            e.TimeCreated.Value.ToUniversalTime()>=started && SameLiveProcess(queryPid,started);
                        string nativeModule;
                        if(current && NativeHostModules.TryGetValue(queryPid,out nativeModule))
                            Hit("LINKED | Minecraft PID "+queryPid+" | Sysmon recorded a DNS query for the Prestige API and the hostname is present in "+nativeModule+where);
                        else Hit("REVIEW | "+(current?"Running Minecraft session":"Process")+" queried Prestige API | "+v("Image")+" PID "+v("ProcessId")+where);
                    }
                    if(e.TimeCreated.HasValue) {
                        bool dns=e.Id==22 && Java(v("Image")) && String.Equals(v("QueryName").TrimEnd('.'),Host,StringComparison.OrdinalIgnoreCase);
                        bool thread=e.Id==8 && Java(v("TargetImage"));
                        if(dns || thread) {
                            string guid=dns?id:v("TargetProcessGuid"); DateTime other;
                            if(!String.IsNullOrEmpty(guid)) {
                                var currentMap=dns?apiQueries:remoteThreads;
                                var otherMap=dns?remoteThreads:apiQueries;
                                var time=e.TimeCreated.Value.ToUniversalTime();
                                if(otherMap.TryGetValue(guid,out other) && Math.Abs((time-other).TotalMinutes)<=5)
                                    Hit("LINKED | Remote thread and Prestige API DNS query within five minutes in the same Java process | "+guid+" | events at "+other.ToString("u")+" and "+time.ToString("u")+" | attribution requires review");
                                currentMap[guid]=time;
                            }
                        }
                    }
                    if(e.Id==8 && Java(v("TargetImage"))) {
                        int targetPid;DateTime targetStart;
                        if(int.TryParse(v("TargetProcessId"),out targetPid) && GameStarts.TryGetValue(targetPid,out targetStart) &&
                            e.TimeCreated.HasValue && e.TimeCreated.Value.ToUniversalTime()>=targetStart && SameLiveProcess(targetPid,targetStart)) {
                            string backing=RegionAt(targetPid,v("StartAddress"));
                            if(backing!=null)Hit("LINKED | Minecraft PID "+targetPid+" | remote thread from "+Path.GetFileName(v("SourceImage"))+" started at an address now in "+backing+" with a Prestige marker"+where);
                        }
                        bool linked=known.Contains(v("SourceProcessGuid"));
                        Hit((linked?"LINKED":"GENERIC")+" | remote thread into Java | "+v("SourceImage")+" -> "+v("TargetImage")+" PID "+v("TargetProcessId")+where);
                    }
                    if((e.Id==23||e.Id==26) && (kind!=null||known.Contains(id)) && !CleanupEventsSeen.Contains(v("ProcessId")+"|"+target+where)) {
                        string what=kind!=null?"Exact loader file deleted":"Known loader deleted a file";
                        Hit("LINKED | "+what+" | "+target+" | deleting process "+v("Image")+where);
                    }
                }
            }
            Log("Sysmon IDs "+String.Join(",",ids)+": "+records+" records examined over 7 days; record limit reached: "+(records==50000));
        }
        Log("Sysmon coverage depends on event types enabled at the time and retained records.");
    }
    static bool IsShell(string path) {
        string n=Path.GetFileName(path);
        return String.Equals(n,"powershell.exe",StringComparison.OrdinalIgnoreCase)||String.Equals(n,"pwsh.exe",StringComparison.OrdinalIgnoreCase);
    }
    static readonly Regex Endpoint=new Regex(@"https://prestigeclient\.vip/downloads/([rt])\.php(?=$|[\s'""?#)])",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    static readonly Regex Literal=new Regex(@"['""]([A-Za-z0-9+/=]{32,})['""]");
    static string ClassifyCommand(string command,int depth) {
        if(String.IsNullOrEmpty(command)||command.Length>1048576) return null;
        var endpoint=Endpoint.Match(command);
        if(endpoint.Success) {
            string route=endpoint.Groups[1].Value.ToLowerInvariant()+".php";
            if(route=="r.php" && Regex.IsMatch(command,@"(?i)\[(?:System\.)?Reflection\.Assembly\]\s*::\s*Load\s*\(\s*\(\s*Invoke-WebRequest\s+['""]https://prestigeclient\.vip/downloads/r\.php['""][^()\r\n]{0,128}\)\s*\.Content\s*\)\s*\.EntryPoint\s*\.\s*Invoke\s*\("))
                return "REVIEW | Prestige r.php assembly loader command in recorded text";
            return "REVIEW | Reported Prestige "+route+" endpoint in recorded text";
        }
        string normalized=command.Replace("\u0060","").ToLowerInvariant();
        if(!normalized.Contains("frombase64string") || !normalized.Contains("::reverse") ||
            !(normalized.Contains("iex")||normalized.Contains("invoke-expression"))) return null;
        if(depth<3) foreach(Match literal in Literal.Matches(command).Cast<Match>().Take(8)) {
            char[] reversed=literal.Groups[1].Value.ToCharArray(); Array.Reverse(reversed);
            string b64=new string(reversed).TrimEnd('=');
            if(b64.Length%4==1) b64=b64.Substring(0,b64.Length-1);
            try {
                byte[] bytes=Convert.FromBase64String(b64.PadRight((b64.Length+3)/4*4,'='));
                string inner=ClassifyCommand(Encoding.UTF8.GetString(bytes),depth+1);
                if(inner!=null && inner.StartsWith("REVIEW")) return inner+" (offline decoded)";
            } catch(FormatException) {}
        }
        return "GENERIC | Reverse/Base64 PowerShell wrapper; brand unverified";
    }
    static void CheckCommand(string data,string source) {
        string verdict=ClassifyCommand(data,0);
        if(verdict!=null) Hit(verdict+" | "+source);
    }
    static void History() {
        string baseDir=Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        foreach(string edition in new[]{"Windows\\PowerShell","PowerShell"}) {
            string path=Path.Combine(baseDir,"Microsoft",edition,"PSReadLine","ConsoleHost_history.txt");
            Run(edition+" console history",delegate {
                if(!File.Exists(path)){Log("No readable default history file.");return;}
                int line=0;
                foreach(string s in File.ReadLines(path)){line++;CheckCommand(s,edition+" console history line "+line+" (undated)");}
                Log("History lines examined: "+line);
            });
        }
        using(var key=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU")) {
            if(key==null){Log("Run history unavailable for current user.");return;}
            foreach(string name in key.GetValueNames()) if(name.Length==1) CheckCommand(key.GetValue(name) as string,"Current user Win+R history, entry "+name+" (undated)");
        }
    }
    static void ReadAmcacheHive(Stream f,string source) {
            if(f.ReadByte()!=114 || f.ReadByte()!=101 || f.ReadByte()!=103 || f.ReadByte()!=102)throw new InvalidDataException("Invalid hive header");
            const string name="taskflow-2.5.15.jar";
            byte[] data=new byte[65536+256];int carry=0,n;
            while((n=f.Read(data,carry,65536))>0){
                int length=carry+n;
                for(int offset=0;offset<=1;offset++){
                    string view=Encoding.Unicode.GetString(data,offset,(length-offset)&~1);
                    if(view.IndexOf(name,StringComparison.OrdinalIgnoreCase)>=0)
                        Hit("REVIEW | "+source+" filename string | "+name+" | inventory lead only");
                }
                carry=Math.Min(256,length);Buffer.BlockCopy(data,length-carry,data,0,carry);
            }
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string file,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    public static bool ReadAmcacheSnapshot(string device,string timestamp){
        if(device==null || !Regex.IsMatch(device,@"^\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy[0-9]+\z",RegexOptions.IgnoreCase))return false;
        string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string path=device+windows.Substring(Path.GetPathRoot(windows).Length-1)+@"\appcompat\Programs\Amcache.hve";
        using(var handle=CreateFileW(path,0x80000000,7,IntPtr.Zero,3,0,IntPtr.Zero)){
            if(handle.IsInvalid)return false;
            using(var stream=new FileStream(handle,FileAccess.Read)){
                string label="Amcache snapshot from "+timestamp;
                ReadAmcacheHive(stream,label);
                Log(label+" | historical filename check completed");return true;
            }
        }
    }
    static void ReadLiveAmcache(string hive,Action snapshotFallback){
        try{
            using(var f=new FileStream(hive,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))ReadAmcacheHive(f,"Amcache hive");
            return;
        }catch(IOException e){
            if(snapshotFallback==null)throw;
            int code=e.HResult&0xffff;
            Log(code==32 || code==33?"Amcache hive locked | checking existing snapshots":"Live Amcache hive unreadable | checking existing snapshots");
        }catch(UnauthorizedAccessException){if(snapshotFallback==null)throw;}
        catch(System.Security.SecurityException){if(snapshotFallback==null)throw;}
        snapshotFallback();
    }
    static void Amcache(Action snapshotFallback) {
        RegistryKey inventory=null;
        try {inventory=Registry.LocalMachine.OpenSubKey(@"Amcache\Root\InventoryApplicationFile");}
        catch(UnauthorizedAccessException){} catch(System.Security.SecurityException){}
        using(var root=inventory) {
            if(root==null){
                string hive=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"appcompat","Programs","Amcache.hve");
                ReadLiveAmcache(hive,snapshotFallback);return;
            }
            foreach(var name in root.GetSubKeyNames().Take(20000)) using(var item=root.OpenSubKey(name)) {
                string path=item==null?null:item.GetValue("LowerCaseLongPath") as string;
                if(path!=null && String.Equals(Path.GetFileName(path),"taskflow-2.5.15.jar",StringComparison.OrdinalIgnoreCase))
                    Hit("REVIEW | Mounted Amcache inventory filename | "+path);
            }
        }
    }
    static string AuditedLoader(string image,string command,Dictionary<string,string> cache){
        string path=image;
        if(Java(image)){
            var jar=Regex.Match(command,@"(?:^|\s)-jar\s+(?:""([^""]+)""|([^\s""]+))",RegexOptions.CultureInvariant);
            if(!jar.Success)return null;
            path=jar.Groups[1].Success?jar.Groups[1].Value:jar.Groups[2].Value;
        }
        if(!Regex.IsMatch(path,@"^[a-zA-Z]:\\") || path.Substring(2).Contains(":"))return null;
        string result;
        if(cache.TryGetValue(path,out result))return result;
        result=null;
        try{
            var file=new FileInfo(path);
            if(new DriveInfo(Path.GetPathRoot(path)).DriveType==DriveType.Fixed && file.Exists &&
               (file.Length==8107 || file.Length==8119 || file.Length==237848) && !HasLinkedComponent(file.FullName)){
                using(var stream=file.OpenRead())using(var sha=SHA256.Create()){
                    string sample=Sample(BitConverter.ToString(sha.ComputeHash(stream)).Replace("-",""));
                    if(sample!=null)result=sample+" | "+path;
                }
            }
        }catch(IOException){}catch(UnauthorizedAccessException){}catch(System.Security.SecurityException){}catch(ArgumentException){}catch(NotSupportedException){}
        cache[path]=result;return result;
    }
    static void ShellLog(string channel,int eventId,PathType kindOfPath,bool checkLoaders) {
        var loaderPaths=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        string query="*[System[EventID="+eventId+" and TimeCreated[timediff(@SystemTime) <= 604800000]]]";
        var q=new EventLogQuery(channel,kindOfPath,query){ReverseDirection=true};
        int count=0;
        using(var reader=new EventLogReader(q)) {
            EventRecord e;
            while(count<50000 && (e=reader.ReadEvent())!=null) using(e) {
                count++;
                var fields=XDocument.Parse(e.ToXml()).Descendants().Where(x=>x.Name.LocalName=="Data");
                Func<string,string> field=k=>(string)fields.FirstOrDefault(x=>(string)x.Attribute("Name")==k)??"";
                if(eventId==4688){
                    string image=field("NewProcessName");
                    if(checkLoaders){
                        string loader=AuditedLoader(image,field("CommandLine"),loaderPaths);
                        if(loader!=null)Hit("REVIEW | Security 4688 launch path currently matches "+loader+" | record "+e.RecordId+" | file identity at launch unverified");
                    }
                    if(!IsShell(image))continue;
                }
                CheckCommand(field(eventId==4688?"CommandLine":"ScriptBlockText"),channel+" event "+eventId+" record "+e.RecordId+" | "+(e.TimeCreated.HasValue?e.TimeCreated.Value.ToUniversalTime().ToString("u"):"time unknown"));
            }
        }
        Log("Records examined: "+count+" (7 days; limit 50000; split script blocks assessed individually)");
    }
    static bool EventSourceError(Exception e){return e is IOException || e is EventLogException || e is UnauthorizedAccessException || e is System.Security.SecurityException;}
    static void WithEventFallback(string channel,Action<string,PathType> scan) {
        string reason;
        try {scan(channel,PathType.LogName);return;}
        catch(EventLogNotFoundException){reason="Windows could not find the live channel";}
        catch(EventLogException e){reason=e.Message;}
        catch(UnauthorizedAccessException){reason="Windows denied access to the live channel";}
        catch(System.Security.SecurityException){reason="Windows denied access to the live channel";}
        string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"System32","winevt","Logs");
        string stem=channel.Replace("/","%4");
        var bases=new List<string>{Path.Combine(dir,stem+".evtx")};
        try{
            using(var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\"+channel)){
                string configured=key==null?null:key.GetValue("File") as string;
                if(!String.IsNullOrWhiteSpace(configured)){
                    string expanded=Environment.ExpandEnvironmentVariables(configured);
                    if(Regex.IsMatch(expanded,@"^[a-z]:\\",RegexOptions.IgnoreCase) && expanded.EndsWith(".evtx",StringComparison.OrdinalIgnoreCase))
                        bases.Add(expanded);
                }
            }
        }catch(UnauthorizedAccessException){}catch(System.Security.SecurityException){}
        var paths=new List<string>();
        bool denied=false;
        foreach(string file in bases.Distinct(StringComparer.OrdinalIgnoreCase)){
            paths.Add(file);
            try{paths.AddRange(Directory.EnumerateFiles(Path.GetDirectoryName(file),"Archive-"+Path.GetFileNameWithoutExtension(file)+"-*.evtx").OrderByDescending(File.GetLastWriteTimeUtc).Take(4));}
            catch(DirectoryNotFoundException){}catch(UnauthorizedAccessException){denied=true;}catch(System.Security.SecurityException){denied=true;}
        }
        bool readable=false;string lastError=null;
        foreach(var path in paths.Distinct(StringComparer.OrdinalIgnoreCase)){
            try{scan(path,PathType.FilePath);readable=true;}
            catch(FileNotFoundException){}catch(DirectoryNotFoundException){}catch(EventLogNotFoundException){}
            catch(EventLogException e){lastError=e.Message;}catch(IOException e){lastError=e.Message;}
            catch(UnauthorizedAccessException){denied=true;}catch(System.Security.SecurityException){denied=true;}
        }
        if(!readable)throw new IOException(reason+(denied?"; saved log access denied":lastError!=null?"; saved log: "+lastError:"; no saved log found"));
    }
    static void Run(string label, Action action, bool major=false) {
        if(major) Heading(label);
        else if(label!=null) Log(Environment.NewLine+"--- "+label+" ---");
        try {action();} catch(Exception e){Log("Coverage incomplete: "+(label??"File scan")+" - "+e.Message);}
    }
    public static int Scan(string[] args,int[] minecraftIds,string[] extra){return ScanWithSnapshots(args,minecraftIds,extra,null);}
    public static int ScanWithSnapshots(string[] args,int[] minecraftIds,string[] extra,Action snapshotFallback) { CleanupEventsSeen.Clear(); StackFrames.Clear(); LoadedSchedulerPids.Clear(); NativeHostModules.Clear(); MarkedRegions.Clear(); Findings.Clear(); SessionLines.Clear(); GameStarts.Clear(); gamePids=new HashSet<int>(minecraftIds);
        try {
            string mode=args.Length>0?args[0]:Console.ReadLine();
            if(mode!="1" && mode!="2" && mode!="3"){Console.WriteLine("Choose 1, 2 or 3.");return 2;}
            Log("Prestige Scanner | UTC "+DateTime.UtcNow.ToString("u")+" | mode "+mode);
            Log("EXACT = known loader bytes/hash; LINKED = attributed event; REVIEW/GENERIC = lead. No match cannot clear a player.");
            foreach(string line in extra) {
                const string stack="JVM stack sample | ";
                if(line.StartsWith(stack,StringComparison.Ordinal)){AcceptStackFrame(line.Substring(stack.Length));continue;}
                const string loaded="REVIEW | JVM reports the reference TaskScheduler class loaded | PID ";
                if(line.StartsWith(loaded,StringComparison.Ordinal)){
                    string[] identity=line.Substring(loaded.Length).Split('@');
                    int classPid; long startTicks;
                    if(identity.Length==2 && int.TryParse(identity[0],out classPid) && long.TryParse(identity[1],out startTicks) && gamePids.Contains(classPid)){
                        LoadedSchedulerPids[classPid]=startTicks;
                        SessionLine(classPid,loaded+classPid);
                        continue;
                    }
                }
                var sessionOption=Regex.Match(line,@"^(?:EXACT|GENERIC) \| Minecraft PID (\d+) ");
                int optionPid;
                if(sessionOption.Success && int.TryParse(sessionOption.Groups[1].Value,out optionPid)){
                    SessionLine(optionPid,line);continue;
                }
                if(line.StartsWith("EXACT |")||line.StartsWith("GENERIC |")||line.StartsWith("REVIEW |"))Hit(line);else Log(line);
            }
            if(mode!="2") Run("Live Java memory",Memory,true);
            foreach(int pendingPid in SessionLines.Keys.ToArray())PrintSessionLines(pendingPid);
            if(mode!="1") {
                string user=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                string[] roots=args.Length>1?args.Skip(1).ToArray():new[]{Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),Path.Combine(user,"Downloads"),Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),Path.GetTempPath(),Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),".minecraft")};
                Heading("Files and history");
                var disk=System.Threading.Tasks.Task.Factory.StartNew(delegate {Run(null,delegate {Disk(roots);});}, System.Threading.CancellationToken.None,System.Threading.Tasks.TaskCreationOptions.None,System.Threading.Tasks.TaskScheduler.Default);
                try {
                    Run("Amcache",delegate{Amcache(snapshotFallback);}); Run("Prefetch",Prefetch);
                    bool auditLoaders=false;
                    Run("Sysmon",delegate {
                        try{WithEventFallback("Microsoft-Windows-Sysmon/Operational",Events);}
                        catch(Exception e){
                            if(!EventSourceError(e))throw;
                            auditLoaders=true;
                            Log("Sysmon | "+e.Message+" | checking available Security 4688 launch records below");
                        }
                    });
                    Run("PowerShell and Win+R history",History);
                    foreach(string channel in new[]{"Microsoft-Windows-PowerShell/Operational","PowerShellCore/Operational","Security"})
                        Run(channel=="PowerShellCore/Operational"?"PowerShell 7 log":channel=="Security"?"Security log":"Windows PowerShell log",delegate {WithEventFallback(channel,delegate(string src,PathType type){ShellLog(src,channel=="Security"?4688:4104,type,auditLoaders);});});
                } finally {disk.Wait();}
            }
            Heading("Scan results");
            Log("Distinct findings: "+Findings.Count+". Deletion alone does not establish self-destruction. A JVM may belong to another application.");
            if(args.Length==0){Console.WriteLine("Press Enter to close.");Console.ReadLine();}
            return 0;
        } catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}
    }
}

'@
if (!('PrestigeConsoleScannerV38' -as [type])) {
    Add-Type -TypeDefinition $engine -ReferencedAssemblies 'System.dll','System.Core.dll','System.Xml.Linq.dll','System.Xml.dll','System.IO.Compression.dll'
}
function Find-JvmDiagnostic([string]$image) {
    if (!$image -or !(Test-Path -LiteralPath $image -PathType Leaf)) {return}
    $base=[Environment]::GetFolderPath('ProgramFiles')
    $targetBin=Split-Path -Parent $image
    $targetHome=Split-Path -Parent $targetBin
    $release=Join-Path $targetHome 'release'
    $major=''
    if(Test-Path -LiteralPath $release -PathType Leaf) {
        $versionLine=Get-Content -LiteralPath $release -TotalCount 80 | Where-Object {$_ -match '^JAVA_VERSION='} | Select-Object -First 1
        if($versionLine -match '^JAVA_VERSION="(?:1\.)?(\d+)'){$major=$Matches[1]}
    }
    $choices=@(Join-Path $targetBin 'jcmd.exe')
    if($major) {
        foreach($vendor in 'Java','Eclipse Adoptium','Microsoft','Zulu','Amazon Corretto','BellSoft') {
            $vendorDir=Join-Path $base $vendor
            if(!(Test-Path -LiteralPath $vendorDir -PathType Container)){continue}
            foreach($jdk in Get-ChildItem -LiteralPath $vendorDir -Directory -ErrorAction SilentlyContinue) {
                $choices+=Join-Path $jdk.FullName 'bin\jcmd.exe'
            }
        }
    }
    foreach($candidate in $choices | Select-Object -Unique) {
        if(!$candidate.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase) -or !(Test-Path -LiteralPath $candidate -PathType Leaf)){continue}
        $node=Get-Item -LiteralPath $candidate
        if($node.Attributes -band [IO.FileAttributes]::ReparsePoint){continue}
        $dir=$node.Directory
        while($dir -and !($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $dir.FullName -ne $base){$dir=$dir.Parent}
        if(!$dir -or $dir.FullName -ne $base){continue}
        if($candidate -ne $choices[0]) {
            $v=Get-Content -LiteralPath (Join-Path $node.Directory.Parent.FullName 'release') -TotalCount 80 -ErrorAction SilentlyContinue | Where-Object {$_ -match '^JAVA_VERSION='} | Select-Object -First 1
            if($v -notmatch '^JAVA_VERSION="(?:1\.)?(\d+)' -or $Matches[1] -ne $major){continue}
        }
        if((Get-AuthenticodeSignature -LiteralPath $candidate).Status -eq 'Valid'){return $candidate}
    }
}
function Get-SchedulerFrames([string]$data){
    $pattern='(?m)^[ \t]+at (?:[\w.$@/\-]+/)?net\.taskflow\.(util|sched)\.TaskScheduler\.[\w$<>]+\([^\r\n()]*\)\r?$'
    [regex]::Matches($data,$pattern) | ForEach-Object {$_.Groups[1].Value} | Sort-Object -Unique
}
function Get-GameDiagnostics($row) {
    $gameId = [int]$row.ProcessId
    $cmd = [string]$row.CommandLine
    foreach ($flag in '-javaagent:', '-agentpath:', '-agentlib:') {
        if ($cmd.IndexOf($flag,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
            "GENERIC | Minecraft PID $gameId has JVM option $flag (legitimate agents also use this)"
        }
    }
    foreach ($match in [regex]::Matches($cmd,'(?i)(?:^|\s)"?-(?:javaagent:|jar\s+"?)([A-Z]:[^"\r\n]*?\.jar)(?=["=\s]|$)')) {
        $file = $match.Groups[1].Value
        try {
            if ((Get-Item -LiteralPath $file).Length -in 8107,8119 -and (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -in '0eff19985a1e650c6f00dc5b198c028d4d2db004582171525eb4eb8162d3a1e1','c2a6f8fb26c88eb9fc823fc9dd8373f268cdacdc59b2b636ace353a9b0dc59f1') {
                "EXACT | Minecraft PID $gameId launch argument references a file currently matching the known JAR loader | $file"
            }
        } catch { "Coverage incomplete: launch-argument JAR unavailable for PID $gameId" }
    }
    $image = [string]$row.ExecutablePath
    $tool = Find-JvmDiagnostic $image
    if (!$tool) {
        "Coverage incomplete: JVM class inspection (no matching local JDK)"
        return
    }
    $identityProcess=Get-Process -Id $gameId -ErrorAction Stop
    try { $startTicks=$identityProcess.StartTime.ToUniversalTime().Ticks } finally { $identityProcess.Dispose() }
    $inspectStack=$false
    foreach ($query in 'VM.class_hierarchy net.taskflow.sched.TaskScheduler','VM.class_hierarchy net.taskflow.util.TaskScheduler','Thread.print','VM.classloaders') {
        if($query -eq 'Thread.print' -and !$inspectStack){continue}
        $info = New-Object Diagnostics.ProcessStartInfo
        $info.FileName=$tool
        $info.Arguments="$gameId $query"
        $info.WorkingDirectory=Split-Path -Parent $tool
        $info.UseShellExecute=$false
        $info.CreateNoWindow=$true
        $info.RedirectStandardOutput=$true
        $info.RedirectStandardError=$true
        foreach ($key in 'JAVA_TOOL_OPTIONS','_JAVA_OPTIONS','JDK_JAVA_OPTIONS','CLASSPATH') { $info.EnvironmentVariables.Remove($key) }
        $proc=[Diagnostics.Process]::Start($info)
        try {
            $stdout=$proc.StandardOutput.ReadToEndAsync()
            $stderr=$proc.StandardError.ReadToEndAsync()
            if (!$proc.WaitForExit(8000)) {
                try { $proc.Kill() } catch {}
                "Coverage incomplete: $query timed out for PID $gameId"
                return
            }
            $data=$stdout.GetAwaiter().GetResult()
            if($proc.ExitCode -ne 0 -or $data -match '(?i)unknown diagnostic command|diagnosticcommandexception') {
                if($query -like 'VM.class_hierarchy *'){$inspectStack=$true}
                "Coverage incomplete: $query unavailable in PID $gameId"; continue
            }
            if($query -eq 'Thread.print'){
                foreach($package in @(Get-SchedulerFrames $data)){
                    "JVM stack sample | ${gameId}@${startTicks}@$package"
                }
                continue
            }
            if($query -like 'VM.class_hierarchy *' -and $data -match '(?im)^[ \t|+\-]*net[./]taskflow[./](?:sched|util)[./]TaskScheduler(?:[/@ \t].*)?\r?$') {
                $inspectStack=$true
                "REVIEW | JVM reports the reference TaskScheduler class loaded | PID ${gameId}@$startTicks"
            } else { "Java diagnostics | PID $gameId | checked $query" }
        } finally {$proc.Dispose()}
    }
}
function Get-HistoricalIndicators {
    foreach($root in 'HKCU:','HKLM:'){
        foreach($subkey in 'Run','RunOnce'){
            $key=Get-Item -LiteralPath "$root\Software\Microsoft\Windows\CurrentVersion\$subkey" -ErrorAction SilentlyContinue
            if(!$key){continue}
            foreach($name in $key.GetValueNames()){
                $value=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if($value -is [string] -and $value -match '(?i)^\s*(?:"(?:[^"]*\\)?javaw?(?:\.exe)?"|(?:[^\s"]*\\)?javaw?(?:\.exe)?)\s+.*?-jar\s+(?:"([^"]+)"|(.+?))\s*$'){
                    $target=($Matches[1]+$Matches[2]).Trim()
                    if($target -match '(?i)\.(exe|txt)$'){
                        "REVIEW | Java startup entry targets a $($Matches[1]) file | $root\$subkey\$name | $target"
                    }
                }
            }
        }
    }
    $names='(?i)taskflow-2\.5\.15\.jar'
    $cache=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache' -Name AppCompatCache -ErrorAction SilentlyContinue
    if($cache -and $cache.AppCompatCache -is [byte[]]) {
        $text=[Text.Encoding]::Unicode.GetString($cache.AppCompatCache)
        foreach($hit in [regex]::Matches($text,$names) | Select-Object -First 10) { "REVIEW | ShimCache filename string | $($hit.Value) | inventory lead only" }
    } else { 'Coverage incomplete: ShimCache value unavailable' }
    $log=Join-Path $env:APPDATA '.minecraft\logs\latest.log'
    if(Test-Path -LiteralPath $log) {
        $found=Get-Content -LiteralPath $log -Tail 10000 | Select-String -Pattern 'api\.prestigeclient\.vip|net[./]taskflow[./](?:sched|util)[./]TaskScheduler' | Select-Object -First 1
        if($found){'REVIEW | Minecraft latest.log contains a known hostname or loader class name (chat and mod logs can contain text)'}
    }
    foreach($entry in @(@('Security',1102),@('System',104))) {
        try {
            $events=Get-WinEvent -FilterHashtable @{LogName=$entry[0];Id=$entry[1];StartTime=(Get-Date).AddDays(-7)} -MaxEvents 50 -ErrorAction Stop
            foreach($ev in $events){ if($entry[1] -eq 104 -and $ev.ProviderName -ne 'Microsoft-Windows-Eventlog'){continue}; "GENERIC | Windows log-clearing event | $($entry[0]) record $($ev.RecordId) | $($ev.TimeCreated.ToUniversalTime().ToString('u')) | cause unknown" }
        } catch { if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){"Coverage incomplete: $($entry[0]) log-clear history unavailable"} }
    }
}

$minecraftIds = @()
$extra = New-Object 'System.Collections.Generic.List[string]'
if ($Mode -ne '2') {
    try {
        $java = Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" -Property ProcessId,CommandLine,ExecutablePath -ErrorAction Stop
        $clientEntry = '(?i)(?:^|\s|")(?:net\.minecraft\.client\.main\.Main|(?:net\.fabricmc\.loader(?:\.impl)?|org\.quiltmc\.loader\.impl)\.launch\.knot\.KnotClient)(?=\s|"|$)'
        $minecraftIds = @($java | Where-Object {
            $_.CommandLine -match $clientEntry -or
            $_.CommandLine -match '(?i)--launchTarget"?(?:\s+|=)"?(?:forgeclient|neoforgeclient|fmlclient)(?:\s|"|$)' -or
            ($_.CommandLine -match '(?i)(?:^|\s)"?net\.minecraft\.launchwrapper\.Launch"?(?=\s|$)' -and
             $_.CommandLine -match '(?i)(?:^|\s)"?--tweakClass"?(?:\s+|=)"?(?:net\.minecraftforge\.fml\.common\.launcher\.FMLTweaker|cpw\.mods\.fml\.common\.launcher\.FMLTweaker|optifine\.OptiFineTweaker)"?(?=\s|$)') -or
            ($_.CommandLine -match '(?i)--gameDir\b' -and $_.CommandLine -match '(?i)--assetsDir\b' -and $_.CommandLine -match '(?i)--assetIndex\b')
        } | ForEach-Object { $row=$_; try { foreach ($line in @(Get-GameDiagnostics $row)) {$extra.Add([string]$line)} } catch {$extra.Add("Coverage incomplete: Java diagnostic unavailable for PID $($row.ProcessId)")} ; [int]$row.ProcessId })
    } catch { Write-Host 'Minecraft identification unavailable. Checking all Java processes.' -ForegroundColor Yellow }
    if (!$minecraftIds.Count) { Write-Host 'No Minecraft client identified by launch arguments. Checking all Java processes.' -ForegroundColor Yellow }
}
if ($Mode -ne '1') {
    try { Get-HistoricalIndicators | ForEach-Object {$extra.Add([string]$_)} } catch {$extra.Add("Coverage incomplete: history inspection interrupted")}
}
$snapshotFallback = [Action]{
    $drive = [IO.Path]::GetPathRoot($env:SystemRoot).TrimEnd('\')
    try {
        $volume = Get-CimInstance Win32_Volume -Filter "DriveLetter='$drive'" -Property DeviceID -OperationTimeoutSec 5 -ErrorAction Stop
        if (!$volume.DeviceID) { throw 'Windows volume could not be identified.' }
        $copies = @(Get-CimInstance Win32_ShadowCopy -Property VolumeName,DeviceObject,InstallDate -OperationTimeoutSec 5 -ErrorAction Stop |
            Where-Object { $_.VolumeName -eq $volume.DeviceID } | Sort-Object InstallDate -Descending)
    } catch { throw 'Existing Windows volume snapshots could not be queried.' }
    foreach ($copy in $copies) {
        $stamp = if ($copy.InstallDate) { $copy.InstallDate.ToUniversalTime().ToString('u') } else { 'unknown date' }
        try { if ([PrestigeConsoleScannerV38]::ReadAmcacheSnapshot($copy.DeviceObject,$stamp)) { return } }
        catch [System.IO.IOException] { continue }
        catch [System.IO.InvalidDataException] { continue }
        catch [UnauthorizedAccessException] { continue }
    }
    throw 'No readable Amcache snapshot on the Windows volume.'
}
$status = [PrestigeConsoleScannerV38]::ScanWithSnapshots([string[]]@($Mode), [int[]]$minecraftIds, $extra.ToArray(), $snapshotFallback)
if ($status -ne 0) { throw "Scanner exited with code $status." }
