import os, hashlib, tempfile, zlib, subprocess as sp
from pathlib import Path
lib=(Path.cwd()/'target/mrml-native/linux/release').resolve()
assert os.geteuid() != 0, 'run permission checks as an unprivileged user'
base=Path(tempfile.mkdtemp(prefix='checkpoint-', dir=Path.cwd()/'target'))
bin=base/'fixture-bin'
bin.mkdir()
(bin/'git').symlink_to(lib/'mrml-git')
src=base/'fixture-host.rs'
src.write_text('use mrml_tools::{Tool,block_on,git::GitCheckpointTool};fn main(){match block_on(GitCheckpointTool.execute(&std::env::args().nth(1).unwrap(),serde_json::Value::Null)){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("{e}");std::process::exit(1)}}}')
host=bin/'fixture-host'
sp.run(['rustc','--edition','2024','-C','panic=abort','-L','dependency='+str(lib),'--extern','mrml_tools='+str(lib/'libmrml_tools.rlib'),'--extern','serde_json='+str(lib/'libmrml_json.rlib'),src,'-o',host],check=True)
for fmt in ['sha1','sha256']:
    repo=base/('save '+fmt)
    env=dict(PATH=str(bin), HOME=str(base))
    def run(*args,fail=None):
        r=sp.run(args,cwd=repo if repo.exists() else base,env=env,capture_output=True)
        if fail:
            assert r.returncode and fail in r.stderr and not r.stdout,(r.returncode,r.stdout,r.stderr)
        else:
            assert not r.returncode,r.stderr
        return r.stdout
    git=bin/'git'
    run(git,'init','--object-format='+fmt,repo)
    def obj(kind,body):
        raw=kind+b' '+str(len(body)).encode()+b'\0'+body
        oid=hashlib.new(fmt,raw).hexdigest()
        dest=repo/'.git/objects'/oid[:2]/oid[2:]
        dest.parent.mkdir(exist_ok=True)
        dest.write_bytes(zlib.compress(raw))
        return oid
    blob=obj(b'blob',b'base\n')
    tree=obj(b'tree',b'100644 tracked\0'+bytes.fromhex(blob))
    ident=b'Fixture <f@example.invalid> 1700000000 +0000'
    head=obj(b'commit',b'tree '+tree.encode()+b'\nauthor '+ident+b'\ncommitter '+ident+b'\n\nfixture\n')
    (repo/'.git/refs/heads/main').write_text(head+'\n')
    f=repo/'tracked'
    f.write_bytes(b'base\n')
    run(git,'add','tracked')
    assert head.encode() in run(host,repo)
    f.write_bytes(b'staged\n');run(git,'add','tracked');f.write_bytes(b'working\n')
    ix=repo/'.git/index'; original=ix.read_bytes(); ref=repo/'.git/refs/stash'
    alias=repo/'alias'; os.link(f,alias); run(host,repo,fail=b'stash create failed'); assert not ref.exists() and ix.read_bytes()==original; alias.unlink()
    f.chmod(0)
    try: run(host,repo,fail=b'stash create failed')
    finally: f.chmod(0o600)
    assert not ref.exists() and ix.read_bytes()==original and f.read_bytes()==b'working\n'
    lock=repo/'.git/refs/stash.lock';lock.write_bytes(b'foreign')
    run(host,repo,fail=b'stash store failed')
    assert lock.read_bytes()==b'foreign' and not ref.exists() and ix.read_bytes()==original
    lock.unlink()

    output=run(host,repo); oid=ref.read_text().strip(); assert oid.encode() in output
    def read(oid):
        return zlib.decompress((repo/'.git/objects'/oid[:2]/oid[2:]).read_bytes()).split(b'\0',1)[1]
    def content(commit):
        tid=read(commit).splitlines()[0].split()[1].decode()
        return read(read(tid).split(b'\0',1)[1].hex())
    assert content(oid)==b'working\n' and content(read(oid).splitlines()[2].split()[1].decode())==b'staged\n'
    assert ix.read_bytes()==original and f.read_bytes()==b'working\n'
    staged_id=read(oid).splitlines()[2].split()[1].decode()
    staged=read(staged_id).splitlines()[0].split()[1].decode()
    work=read(oid).splitlines()[0].split()[1].decode()
    foreign=repo/'.git/index.lock';foreign.write_bytes(b'foreign')
    def inventory():
        return [(p.relative_to(repo),hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None)
                for p in sorted(repo.rglob('*'))]
    before=inventory()
    assert run(git,'stash','inspect-checkpoint',oid).decode().splitlines()==[
        'checkpoint '+oid,'base '+head,'staged-tree '+staged,'worktree-tree '+work]
    assert inventory()==before
    keep=repo/('.git/refs/mrml-checkpoint-'+oid);keep.write_text(head+'\n')
    before=inventory()
    r=sp.run([git,'stash','inspect-checkpoint',oid],cwd=repo,env=env,capture_output=True)
    assert r.returncode and not r.stdout and inventory()==before
    keep.write_text(oid+'\n')
    tree_path=repo/'.git/objects'/work[:2]/work[2:];image=tree_path.read_bytes();tree_path.unlink()
    before=inventory()
    r=sp.run([git,'stash','inspect-checkpoint',oid],cwd=repo,env=env,capture_output=True)
    assert r.returncode and not r.stdout and inventory()==before
    tree_path.write_bytes(image);foreign.unlink()
    f.unlink(); output=run(host,repo); oid=ref.read_text().strip(); assert oid.encode() in output
    assert read(read(oid).splitlines()[0].split()[1].decode())==b'' and ix.read_bytes()==original
    print('PASS',fmt,'clean/dirty/mode-000/lock/deletion/index and snapshot bytes')