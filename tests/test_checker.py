import os, json, struct, tempfile, subprocess, pathlib, hashlib
script = pathlib.Path(__file__).resolve().parents[1] / 'check-umber-finch.sh'
def asar(path, tree, data=b''):
    raw=json.dumps({"files":tree},separators=(',',':')).encode()
    pad=b'\0' * (-len(raw)%4)
    header=struct.pack('<II',4+len(raw)+len(pad),len(raw))+raw+pad
    path.write_bytes(struct.pack('<II',4,len(header))+header+data)
def run(path, expect, verify=lambda d: True):
    result=subprocess.run([str(script),'--path',str(path),'--json'],capture_output=True,text=True)
    assert result.returncode == expect, (path, result.returncode, result.stdout, result.stderr)
    d=json.loads(result.stdout)
    assert d['exit_code']==expect and verify(d),d
    print('PASS',path.name,d['status'])
with tempfile.TemporaryDirectory() as temp:
    root=pathlib.Path(temp)
    # Clean archive
    a=root/'clean.asar'; asar(a,{'main.js':{'size':3,'offset':'0'}},b'abc');run(a,0)
    # Embedded payload with exact hash calculation
    a=root/'embedded.asar'; b=b'fake payload for testing'
    asar(a,{'resources':{'files':{'umber-finch.bin':{'size':len(b),'offset':'0'}}}},b)
    run(a,1,lambda d: d['payloads'][0]['sha256']==hashlib.sha256(b).hexdigest())
    # Standalone payload
    a=root/'umber-finch.bin';a.write_bytes(b);run(a,1)
    # Code-only indicator split across read chunk boundary
    a=root/'marker.js';a.write_bytes(b'x'*(1024*1024-5)+b'sendUmberFinch')
    run(a,2,lambda d: 'sendUmberFinch' in d['references'][0]['strong'])
    # Weak API-only indicator
    a=root/'weak.js';a.write_text('device_check_token')
    run(a,2,lambda d: not d['references'][0]['strong'])
    # Unreadable/corrupt, missing or unsupported archives are not clean.
    a=root/'broken.asar';a.write_bytes(b'corrupt');run(a,3)
    run(root/'missing',3)
    a=root/'Claude.AppImage';a.write_bytes(b'x');run(a,3)
    # Truncated payload indexed by name should not count as real payload
    a=root/'truncated.asar';asar(a,{'umber-finch.bin':{'size':999,'offset':'0'}},b'x')
    run(a,2,lambda d: d['scan_incomplete'] and not d['payloads'])
    # ASAR-unpacked named payload
    a=root/'unpacked.asar';asar(a,{'umber-finch.bin':{'size':len(b),'unpacked':True}})
    unpacked=pathlib.Path(str(a)+'.unpacked');unpacked.mkdir();(unpacked/'umber-finch.bin').write_bytes(b)
    run(a,1,lambda d: len(d['payloads'])==1)
    # ASAR-unpacked JS with marker
    a=root/'unpacked-code.asar'; c=b'sendUmberFinch'; asar(a,{'main.js':{'size':len(c),'unpacked':True}})
    unpacked=pathlib.Path(str(a)+'.unpacked');unpacked.mkdir();(unpacked/'main.js').write_bytes(c)
    run(a,2,lambda d: len(d['references'])==1)
    # Missing unpacked code must be inconclusive
    a=root/'missing-code.asar';asar(a,{'main.js':{'size':len(c),'unpacked':True}});run(a,3)
    # Empty directory must not be clean
    a=root/'empty';a.mkdir();run(a,3)
    # Duplicate input and symlink loop
    a=root/'dup';a.mkdir();(a/'resources').mkdir();(a/'resources'/'umber-finch.bin').write_bytes(b)
    (a/'loop').symlink_to(a,target_is_directory=True)
    r=subprocess.run([str(script),'--path',str(a),'--path',str(a/'resources'),'--json'],capture_output=True,text=True)
    assert r.returncode==1 and len(json.loads(r.stdout)['payloads'])==1,r.stdout
    print('PASS duplicate roots / symlink loop')

# Nix discovery with a fake store: no live Nix installation is required.
with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    store = root / 'store'
    store.mkdir()
    cached = store / ('a' * 32 + '-claude-desktop-20.3155.1')
    active = store / ('b' * 32 + '-claude-desktop-20.3155.2')
    resource_output = store / ('c' * 32 + '-application-resources')
    cli = store / ('d' * 32 + '-claude-code-2.1.0')
    for p in (cached, active, resource_output, cli):
        p.mkdir()
    (cached / 'resources').mkdir()
    payload = b'fixture payload'
    asar(cached / 'resources' / 'app.asar',
         {'umber-finch.bin': {'size': len(payload), 'offset': '0'}}, payload)
    asar(resource_output / 'app.asar',
         {'main.js': {'size': 3, 'offset': '0'}}, b'abc')
    (active / 'resources').symlink_to(resource_output, target_is_directory=True)
    (active / 'bin').mkdir()
    launcher = active / 'bin' / 'claude-desktop'
    launcher.write_text('#!/bin/sh\nexit 99\n')
    launcher.chmod(0o755)
    profile = root / 'profile'
    profile.mkdir()
    (profile / 'claude-desktop').symlink_to(launcher)
    (cli / 'fake.js').write_text('sendUmberFinch')
    env = dict(os.environ, PATH=str(profile) + os.pathsep + os.environ.get('PATH', ''))
    cmd = [str(script), '--nix-only', '--nix-store', str(store), '--json']
    result = subprocess.run(cmd, capture_output=True, text=True, env=env)
    d = json.loads(result.stdout)
    assert result.returncode == 1 and len(d['payloads']) == 1, d
    assert d['nix_paths'][str(active)] == 'profile/PATH-linked', d
    assert d['nix_paths'][str(cached)] == 'store-only; may be cached or inactive', d
    assert str(cli) not in d['nix_paths'] and d['archives'] == 2, d
    assert not d['scan_incomplete'], d
    print('PASS Nix store, active launcher, cached payload, linked resources, CLI exclusion')
    # Remove the stale fixture; active clean resources should be found.
    import shutil
    shutil.rmtree(cached)
    result = subprocess.run(cmd, capture_output=True, text=True, env=env)
    d = json.loads(result.stdout)
    assert result.returncode == 0 and d['archives'] == 1, d
    print('PASS Nix profile-linked clean archive')
    # No automatic false-clean result when alternate store is missing.
    result = subprocess.run([str(script), '--nix-only', '--nix-store', str(root/'missing'),
                             '--json'], capture_output=True, text=True, env=env)
    assert result.returncode == 3 and json.loads(result.stdout)['scan_incomplete']
    print('PASS missing Nix store is inconclusive')
