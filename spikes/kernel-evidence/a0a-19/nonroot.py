# Runs every workspace test binary as uid 65534 inside a private mount namespace.
# usage: nonroot.py TREE TARGET_DIR [filter-substring]
import json, os, re, subprocess, sys
S = '/tmp/claude-0/s/679736282002/scratchpad'
tree, target = sys.argv[1], sys.argv[2]
env = dict(os.environ, CARGO_TARGET_DIR=target)
out = subprocess.run(['cargo','test','--workspace','--no-run','--locked','--offline','-j','2',
    '--message-format=json'], cwd=tree, env=env, stdout=subprocess.PIPE, check=True, text=True).stdout
runs = []
for line in out.splitlines():
    m = json.loads(line)
    if m.get('reason') == 'compiler-artifact' and m.get('executable') and m['profile']['test']:
        name = os.path.basename(os.path.dirname(m['manifest_path'])) + ' ' + os.path.relpath(m['target']['src_path'], os.path.dirname(m['manifest_path']))
        runs.append((name, os.path.dirname(m['manifest_path']), m['executable']))
runs.sort()
if len(sys.argv) > 3:
    runs = [r for r in runs if re.search(sys.argv[3], r[0])]
if os.environ.get('AFTER'):
    runs = [r for r in runs if r[0] > os.environ['AFTER']]
script = [
    'set -e',
    'mount -t tmpfs tmpfs /mnt',
    'mkdir /mnt/tree /mnt/target /mnt/node',
    f'mount --bind {tree} /mnt/tree',
    f'mount --bind {target} /mnt/target',
    f'mount --bind {S}/node26 /mnt/node',
    f'mount -t tmpfs -o mode=755 tmpfs /tmp/claude-0',
    f'mkdir -p {tree} {target} {S}/node26 {S}/bin /tmp/claude-0/home',
    f'mount --bind /mnt/tree {tree}',
    f'mount --bind /mnt/target {target}',
    f'mount --bind /mnt/node {S}/node26',
    f'ln -s /usr/bin/python3.12 {S}/bin/python3',
    'chown 65534:65534 /tmp/claude-0/home; chmod 700 /tmp/claude-0/home',
    'set +e',
]
for name, cwd, exe in runs:
    script.append(f'echo "     Running {name}"')
    script.append(f'setpriv --reuid=65534 --regid=65534 --clear-groups env -C {cwd} HOME=/tmp/claude-0/home TMPDIR=/tmp/claude-0/home '
        f'CARGO_MANIFEST_DIR={cwd} PYTHONDONTWRITEBYTECODE=1 PATH={S}/bin:{S}/node26/bin:/usr/bin:/bin {exe} 2>&1 </dev/null')
    script.append('echo "binary exit $?"')
runner = os.path.join(S, 'clean19', 'runner-' + os.path.basename(target) + '.sh')
with open(runner, 'w') as f:
    f.write('\n'.join(script) + '\n')
# The script is read on stdin: its own path disappears under the new tmpfs.
with open(runner) as f:
    subprocess.run(['unshare','-m','--propagation','private','sh'], stdin=f, check=True)
