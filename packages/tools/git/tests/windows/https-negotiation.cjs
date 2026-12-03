// Run after the native Windows Git release build. All credentials are ephemeral.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const h2 = require('node:http2');
const {spawn, spawnSync} = require('node:child_process');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'MRML HTTPS negotiation '));
const git = process.env.MRML_FIXTURE_GIT || 'C:\\Program Files\\Git\\cmd\\git.exe';
const openssl = process.env.MRML_FIXTURE_OPENSSL || 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
const client = path.resolve('target/mrml-native/windows/release/mrml-git.exe');
const token = crypto.randomBytes(32).toString('hex');
function oracle(bin, args) {
    const r = spawnSync(bin, args, {cwd:root, encoding:'utf8', windowsHide:true});
    if (r.status !== 0) throw Error(bin+' '+args[0]+' failed');
    return r.stdout.trim();
}
function packet(text) {
    const data = Buffer.from(text);
    return Buffer.concat([Buffer.from((data.length+4).toString(16).padStart(4,'0')),data]);
}
function packets(lines) { return Buffer.concat([...lines.map(packet), Buffer.from('0000')]); }
function objects(format) {
    const hash = bytes => crypto.createHash(format).update(bytes).digest();
    const items = [];
    function object(type, name, body) {
        body = Buffer.from(body);
        let len=body.length, first=(type<<4)|(len&15);
        len=Math.floor(len/16);
        const header=[];
        while (len) {header.push(first|128);first=len&127;len=Math.floor(len/128);}
        header.push(first);
        items.push(Buffer.from(header),zlib.deflateSync(body));
        return hash(Buffer.concat([Buffer.from(name+' '+body.length+'\0'),body]));
    }
    const blob=object(3,'blob','fixture\n');
    const tree=object(2,'tree',Buffer.concat([Buffer.from('100644 fixture.txt\0'),blob]));
    const who='Fixture <fixture@example.invalid> 1700000000 +0000';
    const commit=object(1,'commit','tree '+tree.toString('hex')+'\nauthor '+who+'\ncommitter '+who+'\n\nfixture\n');
    const body=Buffer.concat([Buffer.from('5041434b0000000200000003','hex'),...items]);
    return {tip:commit.toString('hex'),pack:Buffer.concat([body,hash(body)])};
}
function run(args, credential) {
    return new Promise((resolve,reject)=>{
        const env={...process.env,PATH:path.join(process.env.SystemRoot,'System32'),MRML_GIT_EXPERIMENTAL_SSH:'1',MRML_CA_BUNDLE:path.join(root,'ca.pem'),MRML_GIT_CREDENTIAL_PROVIDER:'standard-input',MRML_GIT_HTTPS_TRANSPORT:'h2'};
        const p=spawn(client,args,{cwd:root,env,windowsHide:true,stdio:['pipe','pipe','pipe']});
        const timer=setTimeout(()=>{p.kill();reject(Error('native fixture command timed out: '+args.find(arg=>['clone','fetch-dual','publish-dual','init'].includes(arg))));},30000);
        p.once('close',()=>clearTimeout(timer));
        let msg='';
        for (const stream of [p.stdout,p.stderr]) stream.on('data',b=>{msg+=b.toString();});
        p.stdin.on('error',()=>{});
        p.stdin.end(credential+'\n');
        p.once('error',reject);p.once('exit',code=>resolve({code,msg}));
    });
}
async function main(){
    oracle(openssl,['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=MRML disposable root','-keyout','ca.key','-out','ca.pem','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign']);
    oracle(openssl,['req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=localhost','-keyout','server.key','-out','server.csr']);
    fs.writeFileSync(path.join(root,'server.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n');
    oracle(openssl,['x509','-req','-days','1','-in','server.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-extfile','server.ext','-out','server.pem']);
    const server=h2.createSecureServer({key:fs.readFileSync(path.join(root,'server.key')),cert:Buffer.concat([fs.readFileSync(path.join(root,'server.pem')),fs.readFileSync(path.join(root,'ca.pem'))]),minVersion:'TLSv1.3',maxVersion:'TLSv1.3'});
    if (process.argv.includes('--public-discovery')) {
        let gets = 0, posts = 0, invalid = false;
        server.on('stream', (stream, headers) => {
            const chunks = [];
            stream.on('data', chunk => chunks.push(chunk));
            stream.on('end', () => {
                const body = Buffer.concat(chunks).toString('ascii');
                const route = headers[':path'];
                const get = headers[':method'] === 'GET' && /^\/fixture\/(?:a|b)\.git\/info\/refs\?service=git-upload-pack$/.test(route);
                const post = headers[':method'] === 'POST' && /^\/fixture\/(?:a|b)\.git\/git-upload-pack$/.test(route);
                const prefixes = body.match(/ref-prefix /g) || [];
                if (headers.authorization || !(get || post) || (post && (!body.includes('command=ls-refs\n') || body.includes('command=fetch') || prefixes.length !== 2 || !body.includes('ref-prefix refs/heads/main\n') || !body.includes('ref-prefix refs/notes/mrml-ml-dsa-65-v1\n')))) {
                    invalid = true; stream.respond({':status':403}); stream.end(); return;
                }
                if (get) gets++; else posts++;
                stream.respond({':status':200,'content-type':'application/x-git-upload-pack-'+(get?'advertisement':'result')});
                stream.end(get ? Buffer.concat([Buffer.from('001e# service=git-upload-pack\n0000'), packets(['version 2\n','ls-refs=unborn\n','fetch=shallow wait-for-done filter\n','object-format=sha1\n'])]) : packets(['a'.repeat(40)+' refs/heads/main\n']));
            });
        });
        try {
            await new Promise((res,rej)=>server.once('error',rej).listen(0,'127.0.0.1',res));
            const url = 'https://localhost:'+server.address().port;
            const r = await run(['verify-mrml','--discover-fixture-public',url+'/fixture/a.git',url+'/fixture/b.git'],'');
            if (invalid || gets !== 2 || posts !== 2 || r.code || !r.msg.includes('advertised main tips agree') || !r.msg.includes('refs/notes/mrml-ml-dsa-65-v1 not advertised') || !r.msg.includes('freshness unknown')) throw Error('discovery fixture failed '+r.msg+' requests '+gets+'/'+posts);
            console.log('anonymous discovery passed on two loopback mirrors, 2 GET and 2 ls-refs');
        } finally { server.close(); }
        return;
    }
    const fixtures={sha1:objects('sha1'),sha256:objects('sha256')};
    const used=new Set(); let unauthorized=0;
    server.on('stream',(stream,headers)=>{
        stream.on('error',()=>{});
        const match=/^\/fixture\/(sha1|sha256)\.git\/(info\/refs\?service=git-upload-pack|git-upload-pack)$/.exec(headers[':path']);
        if(!match || headers.authorization!=='Bearer '+token){unauthorized++;stream.respond({':status':401});stream.end();return;}
        const [,format,route]=match, fixture=fixtures[format];
        const chunks=[];
        stream.on('data',b=>chunks.push(b));
        stream.on('end',()=>{
            let payload,type;
            if(route.startsWith('info/') && headers[':method']==='GET'){
                payload=packets(['version 2\n','ls-refs=unborn\n','fetch=ofs-delta\n','object-format='+format+'\n']);type='advertisement';
            }else{
                const request=Buffer.concat(chunks).toString('ascii');
                if(!request.includes('object-format='+format+'\n')){stream.respond({':status':400});stream.end();return;}
                if(request.includes('command=ls-refs\n')){
                    payload=packets([fixture.tip+' HEAD symref-target:refs/heads/main\n',fixture.tip+' refs/heads/main\n']);used.add(format+'-refs');
                }else if(request.includes('command=fetch\n') && request.includes('want '+fixture.tip+'\n')){
                    payload=packets(['packfile\n',Buffer.concat([Buffer.from([1]),fixture.pack])]);used.add(format+'-pack');
                }else{stream.respond({':status':400});stream.end();return;}
                type='result';
            }
            stream.respond({':status':200,'content-type':'application/x-git-upload-pack-'+type});stream.end(payload);
        });
    });
    try{
        await new Promise((res,rej)=>server.once('error',rej).listen(0,'127.0.0.1',res));
        const url='https://localhost:'+server.address().port+'/fixture/';
        for(const format of ['sha1','sha256']){
            const dest=path.join(root,'receiver '+format);
            const result=await run(['clone',url+format+'.git',dest],token);
            if(result.code!==0) throw Error(format+' native clone failed: '+result.msg);
            if(fs.readFileSync(path.join(dest,'fixture.txt'),'utf8')!=='fixture\n' ||
                oracle(git,['-C',dest,'rev-parse','--show-object-format'])!==format ||
                oracle(git,['-C',dest,'rev-parse','HEAD'])!==fixtures[format].tip ||
                !used.has(format+'-pack') || !used.has(format+'-refs')) throw Error('clone mismatch '+format);
            oracle(git,['-C',dest,'fsck','--strict']);
            console.log('PASS authenticated Windows clone',format,fixtures[format].tip);
        }
        const denied=path.join(root,'denied');
        const bad=await run(['clone',url+'sha1.git',denied],crypto.randomBytes(32).toString('hex'));
        if(bad.code===0 || !unauthorized || fs.existsSync(denied)) throw Error('credential rejection failed');
        console.log('PASS incorrect bearer rejected before repository initialization');
        const mirrors=process.argv.includes('--mirrors');
        if(mirrors || process.argv.includes('--dual')) for(const format of ['sha1','sha256']){
            const setup=spawnSync('pwsh',['-NoProfile','-File',path.join(__dirname,'signing-session.ps1'),mirrors?'-Mailbox':'-PublicationChain','-Format',format],{encoding:'utf8',windowsHide:true});
            if(setup.status!==0) throw Error('Disposable signing setup failed: '+setup.stderr);
            const receipt=setup.stdout.match(/^PUBLICATION_FIXTURE (.+)$/m);
            if(!receipt) throw Error('Missing disposable sender path');
            const tls={key:fs.readFileSync(path.join(root,'server.key')),cert:Buffer.concat([fs.readFileSync(path.join(root,'server.pem')),fs.readFileSync(path.join(root,'ca.pem'))])};
            await require(mirrors?'./verify-mirrors.cjs':'./dual-publication.cjs')({root,git,run,token,fixture:receipt[1].trim(),format,tls});
        }
    }finally{server.close();}
}
main().catch(e=>{console.error(e.message);process.exitCode=1;}).finally(()=>{
    for (const name of ['ca.key','server.key']) fs.rmSync(path.join(root,name),{force:true});
});
