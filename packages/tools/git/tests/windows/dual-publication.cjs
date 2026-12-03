// Uses a disposable stock Git receive-pack/upload-pack as the independent server.
module.exports = async function check({root, git, run, token, tls, format, fixture}) {
    const fs = require('node:fs'), path = require('node:path'), h2 = require('node:http2');
    const {spawnSync} = require('node:child_process');
    const assert = require('node:assert/strict');
    const chain = path.join(fixture,'repo 2'), src=path.join(root,'first '+format), bare = path.join(root,format+' remote.git');
    const receiver = path.join(root,'fresh dual receiver '+format);
    const [,commit,proof,pair] = fs.readFileSync(path.join(fixture,'reply1-1'),'utf8').trim().split(' ');
    const keys = ['allowed-signers','ml-dsa.pub'].map(n=>path.join(chain,'.git',pair,n));
    const notes = 'refs/notes/mrml-ml-dsa-65-v1', zero='0'.repeat(commit.length);
    function service(args,input,v2) {
        const env={...process.env,GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'NUL',GIT_TERMINAL_PROMPT:'0'};
        delete env.GIT_PROTOCOL;
        if(v2) env.GIT_PROTOCOL='version=2';
        const r=spawnSync(git,args,{cwd:root,input,env,windowsHide:true,maxBuffer:16*1024*1024});
        assert.equal(r.status,0,args[0]+' '+r.stderr.toString());
        return r.stdout;
    }
    function read(repo,...args){return service(['-C',repo,...args]).toString().trim();}
    service(['init','--bare','--object-format='+format,'--initial-branch=main',bare]);
    const nextTip=read(chain,'rev-parse',notes), tip=read(chain,'rev-parse',notes+'^');
    const [,child,childProof,childPair]=fs.readFileSync(path.join(fixture,'reply2-1'),'utf8').trim().split(' ');
    assert.equal(childPair,pair);assert.equal(read(chain,'rev-parse',child+'^'),commit);
    let posts=0, fault='', denyRead=false, deniedReads=0;
    const server=h2.createSecureServer(tls);
    server.on('stream',(s,headers)=>{
        s.on('error',()=>{});
        const m=/^\/fixture\/remote\.git\/(info\/refs\?service=)?git-(receive-pack|upload-pack)$/.exec(headers[':path']);
        if(!m || headers.authorization!=='Bearer '+token){s.respond({':status':401});s.end();return;}
        const discovery=!!m[1], name=m[2], v2=name==='upload-pack';
        if(denyRead && discovery){deniedReads++;s.respond({':status':403});s.end();return;}
        const chunks=[];
        s.on('data',b=>chunks.push(b));
        s.on('end',()=>{
            try{
                assert.equal(headers[':method'],discovery?'GET':'POST');
                if(!v2&&!discovery){
                    posts++;
                    if(fault==='before'||fault==='unreadable'){
                        denyRead=fault==='unreadable';
                        if(denyRead)s.session.destroy();else s.close(h2.constants.NGHTTP2_CANCEL);
                        return;
                    }
                }
                let data=service([name,'--stateless-rpc',...(discovery?['--advertise-refs']:[]),bare],Buffer.concat(chunks),v2);
                if(!discovery&&!v2 && fault==='after'){s.session.destroy();return;}
                if(discovery&&!v2)data=Buffer.concat([Buffer.from('001f# service=git-receive-pack\n0000'),data]);
                s.respond({':status':200,'content-type':'application/x-git-'+name+'-'+(discovery?'advertisement':'result')});
                s.end(data);
            }catch(e){console.error(e.message);s.respond({':status':500});s.end();}
        });
    });
    const refs=()=>read(bare,'for-each-ref','--format=%(refname) %(objectname)');
    try{
        await new Promise((res,rej)=>server.once('error',rej).listen(0,'127.0.0.1',res));
        const url='https://localhost:'+server.address().port+'/fixture/remote.git';
        async function native(args){const r=await run(args,token);assert.equal(r.code,0,r.msg);return r.msg;}
        await native(['init','--object-format='+format,receiver]);
        await native(['init','--object-format='+format,src]);
        fs.cpSync(path.join(chain,'.git/objects'),path.join(src,'.git/objects'),{recursive:true});
        fs.mkdirSync(path.join(src,'.git/refs/notes'),{recursive:true});
        fs.writeFileSync(path.join(src,'.git',notes),tip+'\n',{flag:'wx'});
        for(const repo of [src,chain,receiver]){
            fs.appendFileSync(path.join(repo,'.git','config'),'\n[http]\n credentialProvider = standard-input\n transport = h2\n[remote "fixture"]\n url = '+url+'\n');
        }
        const publish=['-C',src,'publish-dual','fixture','main',commit,zero,zero,...keys];
        async function reject(label,count,credential=token){
            const before=refs(), n=posts, r=await run(publish,credential);
            assert.notEqual(r.code,0);assert.equal(refs(),before);assert.equal(posts-n,count,label+' '+r.msg);
            console.log('PASS',label,'both refs unchanged, receive POST count',count);
        }
        await reject('incorrect credential',0,'a'.repeat(64));
        read(bare,'config','receive.advertiseAtomic','false');
        await reject('missing atomic capability',0);
        read(bare,'config','receive.advertiseAtomic','true');
        read(bare,'fetch','--no-tags',src,notes+':'+notes);
        await reject('stale notes lease',0);
        read(bare,'update-ref','-d',notes,tip);
        const hook=path.join(bare,'hooks','update');
        fs.writeFileSync(hook,'#!/bin/sh\ntest "$1" != "'+notes+'"\n',{mode:0o755});
        await reject('server rejects notes update',1);
        fs.unlinkSync(hook);
        const n=posts;
        await native(publish);assert.equal(posts-n,1);
        assert.equal(read(bare,'rev-parse','refs/heads/main'),commit);
        assert.equal(read(bare,'rev-parse',notes),tip);
        const follow=['-C',chain,'publish-dual','fixture','main',child,commit,tip,...keys];
        const fetch=['-C',receiver,'fetch-dual','fixture','main',...keys];
        let prev=posts;
        fault='unreadable';
        const unknown=await run(follow,token);
        assert.notEqual(unknown.code,0);assert.match(unknown.msg,/outcome unknown/);
        assert.equal(posts-prev,1);assert.equal(deniedReads,1);
        denyRead=false;fault='';
        const baseline=await native(fetch);assert.ok(baseline.includes(commit+' notes '+tip));assert.equal(posts-prev,1);
        prev=posts;fault='before';
        const unchanged=await run(follow,token);assert.notEqual(unchanged.code,0);
        assert.match(unchanged.msg,/both expected old refs/);assert.equal(posts-prev,1);
        prev=posts;fault='after';
        await native(follow);assert.equal(posts-prev,1);fault='';
        assert.equal(read(bare,'rev-parse','refs/heads/main'),child);
        assert.equal(read(bare,'rev-parse',notes),nextTip);
        const result=await native(['-C',receiver,'fetch-dual','fixture','main',...keys]);
        assert.ok(result.includes(child)&&result.includes(nextTip));
        for(const [signed,blob] of [[commit,proof],[child,childProof]]){
        read(receiver,'-c','gpg.ssh.allowedSignersFile='+keys[0],'verify-commit',signed);
        assert.equal(read(receiver,'rev-parse',nextTip+':'+signed),blob);
        const crypto=require('node:crypto');
        const bytes=service(['-C',receiver,'cat-file','commit',signed]);
        const note=service(['-C',receiver,'cat-file','blob',blob]);
        const domain=Buffer.from('mrml.git.ssh-signed-commit.v1');
        const header=Buffer.from('MRML-GIT-ML-DSA-65-V1\n');
        assert.deepEqual(note.subarray(0,header.length),header);
        const size=Buffer.alloc(8);
        size.writeBigUInt64BE(BigInt(bytes.length));
        const digest=crypto.createHash('sha256').update(domain).update(Buffer.from([0])).update(size).update(bytes).digest();
        const publicKey=crypto.createPublicKey({format:'der',type:'spki',key:Buffer.concat([Buffer.from('308207b2300b0609608648016503040312038207a100','hex'),fs.readFileSync(keys[1])])});
        const verify=(context)=>crypto.verify(null,digest,{key:publicKey,context},note.subarray(header.length));
        assert.equal(verify(domain),true);
        assert.equal(verify(Buffer.from('unrelated context')),false);
        }
        read(bare,'fsck','--strict');read(receiver,'fsck','--strict');
        console.log('PASS repeated authenticated publication, interrupted replies and both proofs',format,commit,tip,child,nextTip);
    }finally{server.close();}
};
