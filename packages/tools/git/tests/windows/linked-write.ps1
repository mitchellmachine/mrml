# Dot-sourced only by the disposable Windows signing-session test.
function Oracle([string]$root,[string[]]$arguments) {
    $output=& $oracle --no-optional-locks -C $root @arguments
    if($LASTEXITCODE){throw "Git fixture/oracle failed: $($arguments[0])"}
    $output
}
function NativeLinked([string[]]$arguments,[switch]$Denied) {
    $old=$env:PATH
    try {
        $env:PATH=Join-Path $env:SystemRoot System32
        $output=& $native -C $linked @arguments 2>&1
        if(($LASTEXITCODE -ne 0) -ne $Denied.IsPresent){throw "unexpected native result $arguments : $output"}
    } finally {$env:PATH=$old}
}
function Digest($path){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}
function PrimarySnapshot {
    @((Digest "$primary/.git/HEAD"),(Digest "$primary/.git/index"),(Digest "$primary/one.txt"),(Digest "$primary/two.txt"),(Oracle $primary @('rev-parse','main')),(Oracle $primary @('rev-parse','unrelated'))) -join ' '
}
function Contended($path,[string[]]$arguments) {
    [IO.File]::WriteAllText($path,'other writer')
    try {
        $before=Digest "$admin/index"
        $ref=Oracle $linked @('rev-parse','HEAD')
        NativeLinked $arguments -Denied
        if((Digest "$admin/index") -ne $before -or (Oracle $linked @('rev-parse','HEAD')) -ne $ref -or [IO.File]::ReadAllText($path) -cne 'other writer'){throw 'contention changed index, ref or competing lock'}
    } finally {Remove-Item -LiteralPath $path}
}
function SetupLinked {
    foreach($f in 'one.txt','two.txt'){[IO.File]::WriteAllText("$primary/$f","base $f")}
    Oracle $primary @('add','one.txt','two.txt')
    Oracle $primary @('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','-c','commit.gpgsign=false','commit','-qm','base')
    Oracle $primary @('branch','unrelated')
    Oracle $primary @('worktree','add','-q','-b','fixture-linked',$linked)
    [IO.File]::WriteAllText("$primary/one.txt",'primary staged')
    Oracle $primary @('add','one.txt')
    [IO.File]::WriteAllText("$primary/two.txt",'primary pending')
}
function StageLinked {
    [IO.File]::WriteAllText("$linked/one.txt",'linked staged')
    [IO.File]::WriteAllText("$linked/two.txt",'linked pending')
    [IO.File]::WriteAllText("$linked/new file.txt",'untracked')
    $junction=Join-Path $linked "redirect"
    New-Item -ItemType Junction -Path $junction -Target $primary | Out-Null
    try {NativeLinked @('stage','redirect/one.txt') -Denied} finally {[IO.Directory]::Delete($junction)}
    Contended "$admin/index.lock" @('stage','one.txt')
    NativeLinked @('stage','ONE.txt') -Denied
    $duplicate=Join-Path $base "duplicate ownership"
    Oracle $primary @('worktree','add','--quiet','--force',$duplicate,'fixture-linked')
    try { NativeLinked @('stage','one.txt') -Denied } finally {Oracle $primary @('worktree','remove',$duplicate)}
    NativeLinked @('stage','one.txt')
    if((Oracle $linked @('show',':one.txt')) -cne 'linked staged' -or (Oracle $linked @('show',':two.txt')) -cne 'base two.txt'){throw 'wrong linked index'}
    if((PrimarySnapshot) -ne $initial){throw 'primary changed while staging'}
}
function ActivateLinked($commit,$ssh,$pq) {
    $activate=@('commit','--verified-dual','fixture-linked',$commit,$ssh,$pq)
    Contended "$primary/.git/refs/heads/fixture-linked.lock" $activate
    Contended "$admin/HEAD.lock" $activate
    Contended "$admin/index.lock" $activate
    [IO.File]::WriteAllText("$linked/one.txt",'stage drift')
    NativeLinked @('stage','one.txt')
    NativeLinked $activate -Denied
    if((Oracle $linked @('rev-parse','HEAD')) -ne $baseCommit){throw 'stale tree advanced HEAD'}
    [IO.File]::WriteAllText("$linked/one.txt",'linked staged')
    NativeLinked @('stage','one.txt')
    $index=Digest "$admin/index"
    NativeLinked $activate
    if((Digest "$admin/index") -ne $index -or (Digest "$admin/HEAD") -ne $initialHead -or (PrimarySnapshot) -ne $initial){throw 'commit altered primary, private HEAD or private index'}
    if((Oracle $linked @('rev-parse','HEAD')) -ne $commit -or (Oracle $primary @('rev-parse','fixture-linked')) -ne $commit -or (Oracle $primary @('rev-parse',"$commit^")) -ne $baseCommit){throw 'incorrect commit or parent'}
    if((Oracle $primary @('show',"${commit}:one.txt")) -cne 'linked staged' -or (Oracle $primary @('show',"${commit}:two.txt")) -cne 'base two.txt' -or [IO.File]::ReadAllText("$linked/two.txt") -cne 'linked pending' -or [IO.File]::ReadAllText("$linked/new file.txt") -cne 'untracked'){throw 'incorrect tree or lost pending edits'}
    Oracle $linked @('-c',"gpg.ssh.allowedSignersFile=$ssh",'verify-commit',$commit)
    Oracle $primary @('fsck','--strict')
    "PASS native linked stage, dual-signed commit, lock contention, primary and unrelated branch $Format $commit"
}
