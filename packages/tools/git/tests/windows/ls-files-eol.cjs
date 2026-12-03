// Run from the review checkout after the Windows native release build.
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const {spawnSync} = require('node:child_process');
const native = path.resolve('target/mrml-native/windows/release/mrml-git.exe');
const git = process.env.MRML_FIXTURE_GIT || 'C:\\Program Files\\Git\\cmd\\git.exe';
const base = fs.mkdtempSync(path.join(os.tmpdir(),'MRML eol fixture '));
const env = {SystemRoot:process.env.SystemRoot,PATH:path.join(process.env.SystemRoot,'System32'),
    HOME:base,USERPROFILE:base,TEMP:base,TMP:base,GIT_CONFIG_NOSYSTEM:'1',GIT_ATTR_NOSYSTEM:'1',
    GIT_CONFIG_GLOBAL:'NUL',GIT_OPTIONAL_LOCKS:'0'};
function run(bin,args) {
    const r = spawnSync(bin,args,{cwd:base,env,windowsHide:true,encoding:'utf8'});
    assert.equal(r.status,0,r.stderr);
    return r.stdout;
}
for (const fmt of ['sha1','sha256']) {
    const dir=path.join(base,fmt+' repository');
    run(native,['init','--object-format='+fmt,dir]);
    fs.appendFileSync(path.join(dir,'.git/config'),'\n[core]\n autocrlf = false\n');
    const args=['-C',dir];
    fs.mkdirSync(path.join(dir,'nested space'));
    const files={'.gitattributes':'*.sh text eol=lf\n','nested space/.gitattributes':'win.sh text eol=crlf\n',
        'clean.sh':'a\n','mixed.sh':'a\r\nb\n','binary.sh':Buffer.from([0,13,10]),'no lines.sh':'raw',
        'inverse.sh':'inverse unique\n','gone.sh':'staged\n','nested space/win.sh':'stage\n','empty.sh':'','rest.txt':'x\n'};
    for (const [name,bytes] of Object.entries(files)) fs.writeFileSync(path.join(dir,name),bytes);
    run(native,[...args,'add',...Object.keys(files)]);
    // Model a foreign index containing CRLF without relying on either client's
    // add-time newline policy. Replace just this unique fixture blob and checksum.
    const digest = bytes => require('node:crypto').createHash(fmt).update(bytes).digest();
    const blob = bytes => Buffer.concat([Buffer.from('blob '+bytes.length+'\0'), bytes]);
    const raw = blob(Buffer.from('inverse uniq!\r\n'));
    const id = digest(raw), hex = id.toString('hex');
    const loose = path.join(dir,'.git/objects',hex.slice(0,2));
    fs.mkdirSync(loose,{recursive:true});
    fs.writeFileSync(path.join(loose,hex.slice(2)),require('node:zlib').deflateSync(raw));
    const indexFile=path.join(dir,'.git/index');
    const image=fs.readFileSync(indexFile).subarray(0,-id.length);
    const previous=digest(blob(Buffer.from('inverse unique\n')));
    const at=image.indexOf(previous);
    assert(at>=0 && image.lastIndexOf(previous)===at);
    id.copy(image,at);
    fs.writeFileSync(indexFile,Buffer.concat([image,digest(image)]));
    fs.writeFileSync(path.join(dir,'nested space/win.sh'),'changed\r\n');
    fs.writeFileSync(path.join(dir,'inverse.sh'),'working\n');
    fs.unlinkSync(path.join(dir,'gone.sh'));
    fs.writeFileSync(path.join(dir,'untracked.sh'),'hidden\n');
    const index=path.join(dir,'.git/index'), before=fs.readFileSync(index);
    for(const selection of [[],['--','*.sh']]){
        const cmd=[...args,'ls-files','--eol',...selection];
        const got=run(native,cmd), expected=run(git,cmd);
        assert.equal(got,expected);
        assert(got.includes('nested space/win.sh') && got.includes('w/mixed') && got.includes('i/-text'));
        assert(/i\/crlf\s+w\/lf\s+.*inverse\.sh/.test(got));
        assert(/i\/lf\s+w\/crlf\s+.*win\.sh/.test(got));
        assert(!got.includes('untracked.sh'));
    }
    const nul=[...args,'ls-files','-z','--','*.sh'];
    assert.equal(run(native,nul),run(git,nul));
    assert(run(native,nul).endsWith('\0'));
    assert.deepEqual(fs.readFileSync(index),before);
    console.log('PASS '+fmt+' native EOL columns and path selection, unchanged index');
}
