const {test}=require('node:test')
const assert=require('node:assert/strict')
const fs=require('node:fs')
const path=require('node:path')
const crypto=require('node:crypto')
const {execFileSync}=require('node:child_process')
const root=path.resolve(__dirname,'../../..')
test('profile manifest hashes exact candidate Git blobs, not CRLF checkout bytes',()=>{
  const manifest=JSON.parse(fs.readFileSync(path.join(root,'src/STATIC_proxy/profiles/manifest.json')))
  for(const entry of manifest.profiles){
    const bytes=fs.readFileSync(path.join(root,entry.path))
    assert.ok(!bytes.includes(13),`${entry.path}: LF required`)
    assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),entry.sha256,entry.path)
    const gitId=execFileSync('git',['hash-object','--path',entry.path,'--stdin'],{cwd:root,input:bytes}).toString().trim()
    // Git blob IDs use the repository object format: SHA-1 in the
    // public repo, SHA-256 in SHA-256-format checkouts. Derive the
    // algorithm from the ID git itself returned so this passes in both.
    const algo=gitId.length===64?'sha256':'sha1'
    const rawId=crypto.createHash(algo).update(Buffer.from(`blob ${bytes.length}\0`)).update(bytes).digest('hex')
    assert.equal(gitId,rawId,`${entry.path}: Git clean filters change published bytes`)
  }
})