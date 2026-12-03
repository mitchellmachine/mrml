# Run from the repository root after building the native Windows Git package.
# Every key, process, and Git repository in this check belongs to a disposable fixture.
param([switch]$Mailbox,[switch]$SingleProof,[switch]$LinkedWorktree,[switch]$PublicationChain,[ValidateSet('sha1','sha256')][string]$Format='sha1')
$ErrorActionPreference='Stop'
if($LinkedWorktree){. (Join-Path $PSScriptRoot linked-write.ps1)}
if($Mailbox){$PublicationChain=$true}
$base=Join-Path $env:TEMP ('MRML established '+[guid]::NewGuid())
New-Item -ItemType Directory $base|Out-Null
$client=Join-Path $base 'approved client.exe'
$src=Join-Path $base 'client.rs'
[IO.File]::WriteAllText($src,@'
use std::{
    fs,
    io::{self, BufRead, Write},
    thread,
    time::Duration,
};
fn main() {
    use std::ffi::c_void;
    use std::os::windows::io::FromRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            n: *const u16,
            mode: u32,
            pipe: u32,
            count: u32,
            out: u32,
            input: u32,
            timeout: u32,
            sa: *mut c_void,
        ) -> *mut c_void;
        fn ConnectNamedPipe(p: *mut c_void, over: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }
    let n = std::env::args().nth(1).unwrap();
    let name = format!(r"\\.\pipe\mrml-git-fixture-{}", std::process::id())
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    // SAFETY: The terminated UTF-16 name outlives the call and the default security descriptor is selected.
    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            3 | 0x80000,
            8,
            1,
            4096,
            4096,
            0,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(pipe as isize, -1);
    fs::write(format!("ready{n}"), "ready").unwrap();
    // SAFETY: The process owns a valid synchronous pipe handle. An already-connected peer is success.
    assert!(
        unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } != 0
            || unsafe { GetLastError() } == 535
    );
    // SAFETY: Transfer the sole owned pipe handle to File exactly once.
    let mut out = unsafe { fs::File::from_raw_handle(pipe) };
    let mut input = io::BufReader::new(out.try_clone().unwrap());
    for i in 1..=2 {
        if i == 2 {
            while !std::path::Path::new(&format!("go{n}")).exists() {
                thread::sleep(Duration::from_millis(20))
            }
        }
        writeln!(out, "commit fixture {n} {i}").unwrap();
        out.flush().unwrap();
        let mut line = String::new();
        input.read_line(&mut line).unwrap();
        fs::write(format!("reply{n}-{i}"), line).unwrap();
    }
}
'@)
rustc --edition 2024 $src -o $client
if($LASTEXITCODE){throw 'client build failed'}
$wrong=Join-Path $base 'wrong.exe'
Copy-Item -LiteralPath $client -Destination $wrong
$agent=(Resolve-Path 'target/mrml-native/windows/release/mrml-git-session-agent.exe').Path
$oracle=(Get-Command git).Source
$native=(Resolve-Path 'target/mrml-native/windows/release/mrml-git.exe').Path
$env:GIT_CONFIG_NOSYSTEM='1'
$env:GIT_CONFIG_GLOBAL='NUL'
$env:MRML_GIT_EXPERIMENTAL_SSH='1'
function Broker($n) {
$psi=[Diagnostics.ProcessStartInfo]::new($agent)
$psi.UseShellExecute=$false
$psi.RedirectStandardInput=$true
$psi.RedirectStandardOutput=$true
$mode=if($LinkedWorktree){'fixture-linked-session'}else{'fixture-session'}
foreach($a in @($mode,(Join-Path $base "repo $n"),$client,'--headless-fixture',"--object-format=$Format")){$psi.ArgumentList.Add($a)}
$psi.Environment['PATH']="$env:SystemRoot\System32"
[Diagnostics.Process]::Start($psi)
}
function Line { $t=$p.StandardOutput.ReadLineAsync();if(!$t.Wait(10000)){throw 'timeout'};$t.Result }
function Cmd($c){$p.StandardInput.WriteLine($c);$r=Line;if($r -ne 'OK'){throw "command $c returned $r"}}
function ProtectedCmd($c,$factor){$p.StandardInput.WriteLine($c);$p.StandardInput.Flush();$p.StandardInput.BaseStream.Write($factor,0,32);$p.StandardInput.BaseStream.Flush();Line}
function FileText($f){$f=Join-Path $base $f;for($j=0;$j -lt 200;$j++){if(Test-Path -LiteralPath $f){$r=[IO.File]::ReadAllText($f).Trim();if($r){return $r}};Start-Sleep -Milliseconds 50};throw "missing $f"}
function Peer($image,$n){Start-Process -FilePath $image -WorkingDirectory $base -ArgumentList "$n" -WindowStyle Hidden -PassThru}
$f=[Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
$badfactor=[Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
$p=Broker 1
try {
if((Line) -ne 'READY locked'){throw 'start'}
$r=ProtectedCmd 'enroll-fixture' $f
if($r -notmatch '^IDENTITY ([a-f0-9]{64})$'){throw "enroll failed $r"}
$id=$Matches[1]
if((Line) -ne 'OK'){throw 'enroll status'}
$p.StandardInput.WriteLine('quit')
if(!$p.WaitForExit(5000)){throw 'quit'}
$p=Broker 2
if((Line) -ne 'READY locked'){throw 'restart'}
if((ProtectedCmd "unlock-fixture $id" $badfactor) -ne 'DENIED identity unavailable'){throw 'factor accepted'}
if((ProtectedCmd "unlock-fixture $id" $f) -ne "IDENTITY $id" -or (Line) -ne 'OK'){throw 'correct unlock'}
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public class FixtureLogon {
 [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct SI {public uint cb; public string reserved,desktop,title; public uint x,y,xsize,ysize,xc,yc,fill,flags; public ushort show,r2; public IntPtr p2,input,output,error;}
 [StructLayout(LayoutKind.Sequential)] struct PI {public IntPtr process,thread; public int pid,tid;}
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcessWithLogonW(string user,string domain,string password,uint flags,string app,System.Text.StringBuilder cmd,uint create,IntPtr env,string dir,ref SI s,out PI p);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 public static int Run(string app,string dir) {var s=new SI();s.cb=(uint)Marshal.SizeOf(s);PI p;
 if(!CreateProcessWithLogonW("MRMLDisposableFixture",".","disposable-placeholder",2,app,new System.Text.StringBuilder("\""+app+"\" 4"),0x08000000,IntPtr.Zero,dir,ref s,out p)) throw new Win32Exception(Marshal.GetLastWin32Error());
 CloseHandle(p.thread); CloseHandle(p.process);return p.pid;}
}
'@
try {
$altPid=[FixtureLogon]::Run($client,$base)
$alt=[Diagnostics.Process]::GetProcessById($altPid)
try {$null=FileText 'ready4';$p.StandardInput.WriteLine("attach $altPid 2");$answer=Line;if($answer -ne 'DENIED client logon identity mismatch'){throw "unexpected alternate logon result $answer"};"PASS separate Windows logon rejected"}finally{if(!$alt.HasExited){$alt.Kill()}}
}catch{throw "Alternate logon check incomplete: $_"}
$b=Peer $wrong 3
try{ $null=FileText 'ready3';$p.StandardInput.WriteLine("attach $($b.Id) 2");if((Line) -ne 'DENIED client image mismatch'){throw 'wrong image'} }finally{if(!$b.HasExited){$b.Kill()}}
$primary=Join-Path $base 'repo 2'
$linked=$primary+'.linked'
if($LinkedWorktree){SetupLinked;$initial=PrimarySnapshot;$baseCommit=Oracle $primary @('rev-parse','HEAD');$admin=Oracle $linked @('rev-parse','--absolute-git-dir');$initialHead=Digest "$admin/HEAD";StageLinked}
$signedProofs=@{}
$count=if($SingleProof -or $LinkedWorktree){1}else{2}
foreach($n in 1..$count){
if($Mailbox){$repo=Join-Path $base "repo 2";$content=if($n -eq 1){"first fixture line"}else{"second fixture line"};[IO.File]::WriteAllText((Join-Path $repo change.txt),$content+[char]10);& $native -C $repo stage change.txt | Out-Null;if($LASTEXITCODE){throw "native fixture stage"}}
$b=Peer $client $n
try{
$null=FileText "ready$n"
Cmd "attach $($b.Id) 2"
$r=FileText "reply$n-1"
$width=if($Format -eq "sha256"){64}else{40}
if($r -notmatch "^SIGNED ([a-f0-9]{$width}) ([a-f0-9]{$width}) ([a-f0-9]{64})$" -or $Matches[3] -ne $id){throw 'bad signature receipt'}
$commit=$Matches[1];$proof=$Matches[2];$repo=Join-Path $base 'repo 2';$pub=Join-Path $repo ".git/$id";$ssh=Join-Path $pub allowed-signers
& $oracle -C $repo -c "gpg.ssh.allowedSignersFile=$ssh" verify-commit $commit
if($LASTEXITCODE){throw 'ssh oracle'}
$signedProofs[$commit]=$proof
foreach($target in $signedProofs.Keys){
    $noteBlob=& $oracle -C $repo notes --ref=mrml-ml-dsa-65-v1 list $target
    if($LASTEXITCODE -or $noteBlob -ne $signedProofs[$target]){throw 'proof note oracle mismatch'}
}
& $native -C $repo verify-dual $commit $ssh (Join-Path $pub ml-dsa.pub)
if($LASTEXITCODE){throw 'dual'}
if($LinkedWorktree){ActivateLinked $commit $ssh (Join-Path $pub ml-dsa.pub)}
if($PublicationChain -and $n -eq 1){
    $first=$commit
    $stream=[IO.File]::Open((Join-Path $repo '.git/refs/heads/main'),[IO.FileMode]::CreateNew)
    try{$stream.Write([Text.Encoding]::ASCII.GetBytes($commit+[char]10))}finally{$stream.Dispose()}
}
if($n -eq 1){Cmd revoke}else{Cmd lock;if((ProtectedCmd "unlock-fixture $id" $f) -ne "IDENTITY $id" -or (Line) -ne 'OK'){throw 'reload'}}
[IO.File]::WriteAllText((Join-Path $base "go$n"),'go')
if((FileText "reply$n-2") -ne 'DENIED grant revoked'){throw 'revocation'}
}finally{if(!$b.HasExited){$b.Kill()}}
}
if($Mailbox){
    $zero="0"*$width
    Cmd "attest-mailbox $zero $commit"
    node (Join-Path $PSScriptRoot verified-mailbox.cjs) $repo $Format $first $commit $ssh (Join-Path $pub ml-dsa.pub)
    if($LASTEXITCODE){throw "mailbox fixture failed"}
}
Cmd "forget-fixture $id"
if((ProtectedCmd "unlock-fixture $id" $f) -ne 'DENIED identity unavailable'){throw 'forgotten identity usable'}
$a=@(Get-Content (Join-Path $base 'repo 2/.git/agent-audit'))
if(@($a -match 'use-start$').Count -ne (2*$count+[int]$Mailbox.IsPresent)){throw 'audit count'}
if($SingleProof -or $PublicationChain){"PUBLICATION_FIXTURE $base"}
"PASS protected restart, wrong factor/image, active revoke and lock/unlock, forgotten identity, verified audit count, $base"
}finally{
if(!$p.HasExited){if($id){$p.StandardInput.WriteLine("forget-fixture $id")};$p.StandardInput.WriteLine('quit');if(!$p.WaitForExit(2000)){$p.Kill()}}
[Array]::Clear($f);[Array]::Clear($badfactor)
}