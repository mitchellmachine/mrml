const fs=require('node:fs'), os=require('node:os'), path=require('node:path');
const {spawnSync}=require('node:child_process');
const assert=require('node:assert/strict'), crypto=require('node:crypto'), zlib=require('node:zlib');
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'MRML host checkpoint '));
const lib=path.resolve('target/mrml-native/windows/release'), native=path.join(lib,'mrml-git.exe');
const git=process.env.MRML_FIXTURE_GIT || 'C:\\Program Files\\Git\\cmd\\git.exe';
const fixtureEnv={SystemRoot:process.env.SystemRoot,PATH:path.join(process.env.SystemRoot,'System32'),HOME:tmp,USERPROFILE:tmp,TEMP:tmp,TMP:tmp,GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'NUL',GIT_OPTIONAL_LOCKS:'0'};
function invoke(bin,args,cwd,env){return spawnSync(bin,args,{cwd,env,encoding:'utf8',windowsHide:true});}
function ok(bin,args,cwd=tmp,env=fixtureEnv){const r=invoke(bin,args,cwd,env);assert.equal(r.status,0,r.stderr);return r.stdout.trim();}
const host=path.join(tmp,'host.exe'), shim=path.join(tmp,'git.exe');
fs.writeFileSync(path.join(tmp,'host.rs'),'use mrml_tools::{Tool,block_on,git::GitCheckpointTool}; fn main(){let root=std::env::args().nth(1).unwrap(); use std::os::windows::fs::OpenOptionsExt; let _held=std::env::args().nth(2).map(|p| std::fs::OpenOptions::new().read(true).share_mode(0).open(p).unwrap()); match block_on(GitCheckpointTool.execute(&root,serde_json::Value::Null)){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("{e}");std::process::exit(1)}}}');
ok('rustc',['--edition','2024','-C','panic=abort','-L','dependency='+lib,'--extern','mrml_tools='+path.join(lib,'libmrml_tools.rlib'),'--extern','serde_json='+path.join(lib,'libmrml_json.rlib'),path.join(tmp,'host.rs'),'-o',host],tmp,process.env);
fs.writeFileSync(path.join(tmp,'double.rs'),[
'use std::{env,fs,process::{Command,exit}};',
'fn main(){let a:Vec<_>=env::args().skip(1).collect(); let mode=env::var("FIXTURE_FAILURE").unwrap_or_default();',
'let op=a.get(1).map(String::as_str).unwrap_or("");',
'if op=="store" {fs::write(env::var("FIXTURE_STORE_MARK").unwrap(),b"invoked").unwrap();}',
'match (mode.as_str(),op){',
'("create-error","create")|("head-error","HEAD")|("store-error","store")=>exit(12),',
'("head-error"|"bad-head","create")=>return,',
'("bad-head","HEAD")|("invalid","create")=>{println!("bad-id");return},',
'("blob","create")=>{println!("{}",env::var("FIXTURE_BLOB").unwrap());return},',
'("absent","create")=>{println!("{}","a".repeat(40));return}, _=>{}}',
'exit(Command::new(env::var("FIXTURE_MRML").unwrap()).args(a).status().unwrap().code().unwrap_or(1));}'].join('\n'));
ok('rustc',['--edition','2024',path.join(tmp,'double.rs'),'-o',shim],tmp,process.env);
for (const fmt of ['sha1','sha256']){
 const repo=path.join(tmp,fmt);ok(native,['init','--object-format='+fmt,repo]);
 const file=path.join(repo,'tracked.txt'), index=path.join(repo,'.git/index');
 function object(kind,body){body=Buffer.from(body);const data=Buffer.concat([Buffer.from(kind+' '+body.length+'\0'),body]);const id=crypto.createHash(fmt).update(data).digest('hex');const dir=path.join(repo,'.git/objects',id.slice(0,2));fs.mkdirSync(dir,{recursive:true});fs.writeFileSync(path.join(dir,id.slice(2)),zlib.deflateSync(data));return id;}
 const blob=object('blob','base\n'), tree=object('tree',Buffer.concat([Buffer.from('100644 tracked.txt\0'),Buffer.from(blob,'hex')]));
 const who='Fixture <fixture@example.invalid> 1700000000 +0000';
 const head=object('commit','tree '+tree+'\nauthor '+who+'\ncommitter '+who+'\n\nsynthetic fixture base\n');
 fs.writeFileSync(path.join(repo,'.git/refs/heads/main'),head+'\n');fs.writeFileSync(file,'base\n');
 ok(native,['-C',repo,'add','tracked.txt']);
 const mark=path.join(tmp,'store-'+fmt);
 const env={...fixtureEnv,FIXTURE_MRML:native,FIXTURE_STORE_MARK:mark,FIXTURE_BLOB:blob};
 assert(ok(host,[repo],tmp,env).includes(head));
 fs.writeFileSync(file,'index\n');ok(native,['-C',repo,'add','tracked.txt']);fs.writeFileSync(file,'work\n');
 const original=fs.readFileSync(index);
 for(const failure of ['create-error','head-error','bad-head','invalid','absent','blob','store-error']){
   fs.rmSync(mark,{force:true});const r=invoke(host,[repo],tmp,{...env,FIXTURE_FAILURE:failure});
   assert.equal(r.status,1,failure+' '+r.stdout+' '+r.stderr);
   assert.equal(r.stdout,'');assert.equal(fs.existsSync(mark),failure==='store-error');
   assert.deepEqual(fs.readFileSync(index),original);assert.equal(fs.readFileSync(file,'utf8'),'work\n');
   assert(!fs.existsSync(path.join(repo,'.git/refs/stash')));
 }
 const alias=path.join(repo,'fixture-alias');fs.linkSync(file,alias);
 const aliased=invoke(host,[repo],tmp,env);
 assert.equal(aliased.status,1);assert(aliased.stderr.includes('stash create failed'));
 assert(!fs.existsSync(path.join(repo,'.git/refs/stash')));assert.deepEqual(fs.readFileSync(index),original);
 assert.equal(fs.readFileSync(alias,'utf8'),'work\n');fs.unlinkSync(alias);
 const held=invoke(host,[repo,file],tmp,env);
 assert.equal(held.status,1,JSON.stringify([held.stdout,held.stderr]));assert(held.stderr.includes('stash create'),held.stderr);
 assert.equal(held.stdout.trim(),'');assert(!fs.existsSync(path.join(repo,'.git/refs/stash')));
 assert.deepEqual(fs.readFileSync(index),original);assert.equal(fs.readFileSync(file,'utf8'),'work\n');
 const lock=path.join(repo,'.git/refs/stash.lock');fs.writeFileSync(lock,'foreign lock');
 const refused=invoke(host,[repo],tmp,env);assert.equal(refused.status,1);assert.equal(refused.stdout,'');
 assert.equal(fs.readFileSync(lock,'utf8'),'foreign lock');assert.deepEqual(fs.readFileSync(index),original);assert.equal(fs.readFileSync(file,'utf8'),'work\n');
 fs.unlinkSync(lock);
 const message=ok(host,[repo],tmp,env), id=ok(git,['-C',repo,'rev-parse','refs/stash']);
 assert(message.includes(id));assert.equal(ok(git,['-C',repo,'show',id+':tracked.txt']),'work');
 assert.equal(ok(git,['-C',repo,'show',id+'^2:tracked.txt']),'index');
 assert.equal(ok(git,['-C',repo,'rev-parse',id+'^1']),head);
 assert.deepEqual(fs.readFileSync(index),original);assert.equal(fs.readFileSync(file,'utf8'),'work\n');
 const inspect=['-C',repo,'stash','inspect-checkpoint'];
 const indexLock=path.join(repo,'.git/index.lock'), keep=path.join(repo,'.git/refs/mrml-checkpoint-'+id);
 fs.writeFileSync(indexLock,'foreign');
 const stagedTree=ok(git,['-C',repo,'rev-parse',id+'^2^{tree}']);
 const workingTree=ok(git,['-C',repo,'rev-parse',id+'^{tree}']);
 function inventory(dir) {
   return fs.readdirSync(dir).sort().map(name=>{
     const p=path.join(dir,name);
     return [name,fs.statSync(p).isDirectory()?inventory(p):crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex')];
   });
 }
 const beforeInspect=inventory(repo);
 assert.equal(ok(native,[...inspect,id]),['checkpoint '+id,'base '+head,'staged-tree '+stagedTree,'worktree-tree '+workingTree].join('\n'));
 assert.deepEqual(inventory(repo),beforeInspect);
 fs.writeFileSync(keep,head+'\n');
 const beforeRefusal=inventory(repo);
 const invalid=invoke(native,[...inspect,id],tmp,fixtureEnv);assert.notEqual(invalid.status,0);assert.equal(invalid.stdout,'');
 assert.deepEqual(inventory(repo),beforeRefusal);
 fs.writeFileSync(keep,id+'\n');
 const treePath=path.join(repo,'.git/objects',workingTree.slice(0,2),workingTree.slice(2));
 const treeImage=fs.readFileSync(treePath);fs.unlinkSync(treePath);
 const missingInventory=inventory(repo), missing=invoke(native,[...inspect,id],tmp,fixtureEnv);
 assert.notEqual(missing.status,0);assert.equal(missing.stdout,'');assert.deepEqual(inventory(repo),missingInventory);
 fs.writeFileSync(treePath,treeImage);fs.unlinkSync(indexLock);
 // Restore the exact snapshot in a separate disposable copy using Git as an interoperability oracle.
 const copy=repo+' restoration';fs.cpSync(repo,copy,{recursive:true});
 ok(git,['-C',copy,'reset','--hard',head]);ok(git,['-C',copy,'stash','apply','--index',id]);
 assert.equal(ok(git,['-C',copy,'show',':tracked.txt']),'index');
 assert.equal(fs.readFileSync(path.join(copy,'tracked.txt'),'utf8'),'work\n');
 fs.writeFileSync(file,'new work\n');
 const again=ok(host,[repo],tmp,env), next=ok(git,['-C',repo,'rev-parse','refs/stash']);
 assert(again.includes(next) && next!==id);
 assert.equal(ok(git,['-C',repo,'rev-parse','refs/mrml-checkpoint-'+id]),id);
 assert.equal(ok(git,['-C',repo,'show',next+':tracked.txt']),'new work');
 fs.unlinkSync(file);const deleted=ok(host,[repo],tmp,env);
 const last=ok(git,['-C',repo,'rev-parse','refs/stash']);assert(deleted.includes(last));
 assert.equal(ok(git,['-C',repo,'ls-tree','--name-only',last]),'');
 assert.equal(ok(git,['-C',repo,'show',last+'^2:tracked.txt']),'index');
 assert.deepEqual(fs.readFileSync(index),original);
 console.log('PASS '+fmt+' actual host clean, seven injected failures, native dirty stash reopened and checked by independent Git');
}
