#!/bin/sh
# Alpine guest only. Public settings are a private JSON file; no application
# credentials or image/container selection belong in this common Docker phase.
# cloud-installer capability: verify-complete-v1
# cloud-installer capability: harp-split-dns-v1
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] \
    && [ -f /etc/alpine-release ] && [ -x /sbin/rc-service ] \
    || fail 'Guest bootstrap requires the selected root Alpine x86_64/OpenRC VM.'
MODE=bootstrap
if [ "$#" -eq 2 ] && [ "$1" = --verify-complete-v1 ]; then
    MODE=verify-complete-v1
    shift
fi
[ "$#" -eq 1 ] || fail 'Supply the protected public guest runtime file, optionally with --verify-complete-v1.'
CONFIG=$1
STATE=/var/lib/cloud-installer/office
EXPECTED=$STATE/daemon.json.expected

# Python belongs to the selected cloud-init image, not an opportunistic pip or
# host dependency. No eval/sourced JSON or Linux package-version lock framework.
decision=$(python3 - "$CONFIG" "$STATE" "$MODE" <<'PY'
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

def refuse():
    raise ValueError('Guest public configuration or ownership is invalid; no package operation performed')

def private(path, directory=False):
    info = path.lstat()
    if ((not stat.S_ISDIR(info.st_mode) if directory else not stat.S_ISREG(info.st_mode))
            or path.resolve(strict=True) != path or info.st_uid != 0 or info.st_mode & 0o077
            or (not directory and (info.st_nlink != 1 or not 0 < info.st_size <= 1048576))):
        refuse()

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: refuse()
        result[key] = value
    return result

try:
    read_only = sys.argv[3] == 'verify-complete-v1'
    if sys.argv[3] not in ('bootstrap', 'verify-complete-v1'): refuse()
    source = Path(sys.argv[1])
    if not source.is_absolute() or source.resolve(strict=True) != source: refuse()
    private(source)
    if source.stat().st_size > 65536: refuse()
    c = json.loads(source.read_text(), object_pairs_hook=unique)
    fields = {'schema_version', 'alpine_branch', 'address', 'docker_network', 'managed_networks'}
    if isinstance(c, dict) and 'package_installation' in c:
        fields.add('package_installation')
        if c['package_installation'] != 'apk': refuse()
    if isinstance(c, dict) and 'harp_split_dns' in c:
        fields.add('harp_split_dns')
    if (not isinstance(c, dict) or set(c) != fields
            or type(c['schema_version']) is not int or c['schema_version'] != 1): refuse()
    native_apk = c.get('package_installation') == 'apk'
    branch = c['alpine_branch']
    if (not isinstance(branch, str) or not re.fullmatch(r'[1-9][0-9]*\.(?:0|[1-9][0-9]*)', branch)
            or not re.fullmatch(re.escape(branch) + r'\.[0-9]+\n?', Path('/etc/alpine-release').read_text())): refuse()
    if not isinstance(c['address'], str) or not isinstance(c['docker_network'], str): refuse()
    address = ipaddress.IPv4Address(c['address'])
    if str(address) != c['address']: refuse()
    ranges = [ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
    if not any(address in n for n in ranges): refuse()
    docker = ipaddress.IPv4Network(c['docker_network'], strict=True)
    if docker.prefixlen != 24 or not any(docker.subnet_of(n) for n in ranges): refuse()
    if (not isinstance(c['managed_networks'], list) or not c['managed_networks']
            or len(c['managed_networks']) > 256 or len(set(c['managed_networks'])) != len(c['managed_networks'])): refuse()
    if any(not isinstance(n, str) for n in c['managed_networks']): refuse()
    networks = [ipaddress.IPv4Network(n, strict=True) for n in c['managed_networks']]
    if any(str(n) != raw for n, raw in zip(networks, c['managed_networks'])): refuse()
    if any(docker.overlaps(n) for n in networks) or not any(address in n for n in networks): refuse()
    live = subprocess.run(['ip', '-4', 'address', 'show'], check=True, capture_output=True, text=True, timeout=10).stdout
    if not re.search(r'\binet ' + re.escape(str(address)) + '/', live): refuse()
    split = 'harp_split_dns' in c
    daemon_config = {'bip': str(docker.network_address + 1) + '/24',
                     'hosts': ['unix:///var/run/docker.sock'], 'log-driver': 'json-file',
                     'log-opts': {'max-size': '10m', 'max-file': '3'}}
    state = Path(sys.argv[2])
    if state != Path('/var/lib/cloud-installer/office'): refuse()
    dns_files = ()
    if split:
        data = c['harp_split_dns']
        if not native_apk or not isinstance(data, dict) or set(data) != {'hostname', 'callback_address', 'upstream'}:
            refuse()
        name = data['hostname']
        if (not isinstance(name, str) or not re.fullmatch(
                r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', name)
                or re.fullmatch(r'[0-9.]+', name)): refuse()
        for key in ('callback_address', 'upstream'):
            ip = ipaddress.IPv4Address(data[key])
            if (str(ip) != data[key] or ip == address or ip in docker or ip.is_unspecified or ip.is_loopback
                    or ip.is_link_local or ip.is_multicast or ip.is_reserved
                    or not any(ip in network for network in networks)): refuse()
        target, upstream = data['callback_address'], data['upstream']
        daemon_config['dns'] = [str(address)]
        # host-record answers A for just this name. Suppress upstream AAAA and
        # other records at that name; the longer *.name rule forwards descendants.
        dns_files = (
            (state / 'harp-dnsmasq.expected', Path('/etc/cloud-installer-harp-dnsmasq.conf'),
             f'bind-interfaces\nlisten-address={address}\nno-hosts\nno-resolv\n'
             f'server={upstream}\nserver=/*.{name}/{upstream}\nlocal=/{name}/\nhost-record={name},{target}\n'),
            (state / 'harp-dnsmasq-openrc.expected', Path('/etc/conf.d/dnsmasq'),
             'cfgfile="/etc/cloud-installer-harp-dnsmasq.conf"\nrc_before="docker"\n'),
        )
    daemon = json.dumps(daemon_config, sort_keys=True, indent=2) + '\n'
    for directory in (state.parent, state):
        if directory.exists() or directory.is_symlink(): private(directory, directory=True)
        elif read_only: refuse()
        else: directory.mkdir(mode=0o700)
    expected = state / 'daemon.json.expected'
    prior = expected.exists() or expected.is_symlink()
    if prior:
        private(expected)
        if expected.read_text() != daemon: refuse()
    elif Path('/var/run/docker.sock').exists():
        refuse()  # Do not adopt an already-running administrator-managed engine.
    current = Path('/etc/docker/daemon.json')
    if current.parent.exists() or current.parent.is_symlink():
        info = current.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022: refuse()
    if current.exists() or current.is_symlink():
        private(current)
        if current.read_text() != daemon: refuse()
    complete = state / 'bootstrap-complete.json'
    started = state / 'bootstrap-apk-started.json'
    if complete.exists() or complete.is_symlink():
        # Both replay and explicit verification require the original intent and
        # complete receipts. Never recreate missing trust/state in this branch.
        if not prior: refuse()
        private(started)
        intent = json.loads(started.read_text(), object_pairs_hook=unique)
        if (not isinstance(intent, dict) or set(intent) != {'schema_version', 'runtime_sha256'}
                or type(intent['schema_version']) is not int or intent['schema_version'] != 1
                or intent['runtime_sha256'] != hashlib.sha256(source.read_bytes()).hexdigest()): refuse()
        private(complete)
        done = json.loads(complete.read_text(), object_pairs_hook=unique)
        if (not isinstance(done, dict) or set(done) != {'schema_version', 'runtime_sha256', 'packages_sha256', 'daemon_sha256', 'docker_version'}
                or type(done['schema_version']) is not int or done['schema_version'] != 1
                or done['runtime_sha256'] != hashlib.sha256(source.read_bytes()).hexdigest()
                or done['daemon_sha256'] != hashlib.sha256(daemon.encode()).hexdigest()): refuse()
        for file in (state / 'packages.txt', state / 'docker-version.txt', current): private(file)
        for saved, destination, body in dns_files:
            for path in (saved, destination):
                private(path)
                if path.read_text() != body: refuse()
        inventory = (state / 'packages.txt').read_bytes()
        if (hashlib.sha256(inventory).hexdigest() != done['packages_sha256']
                or not isinstance(done['docker_version'], str)
                or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', done['docker_version'])
                or (state / 'docker-version.txt').read_text().strip() != done['docker_version']
                or current.read_text() != daemon): refuse()
        if native_apk:
            # apk info -e checks installed presence, with nonzero status for any
            # missing named package. Saved inventories remain sealed observations.
            packages = ['docker', 'dnsmasq', 'dnsmasq-openrc'] if split else ['docker']
            subprocess.run(['apk', 'info', '-e', *packages], check=True, capture_output=True, text=True, timeout=10)
        else:
            live = subprocess.run(['apk', 'info', '-v'], check=True, capture_output=True, text=True, timeout=10).stdout
            if sorted(live.splitlines()) != sorted(inventory.decode().splitlines()): refuse()
        # A cold daemon may already be starting through OpenRC. Only wait/query;
        # verify cannot start it. Current APK versions are not receipt locks;
        # retained absent-discriminator runtimes still require exact versions.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                result = subprocess.run(['docker', '--host=unix:///var/run/docker.sock', 'version', '--format', '{{.Server.Version}}'],
                                        check=False, capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    observed = result.stdout.strip()
                    if native_apk:
                        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', observed): refuse()
                    elif observed != done['docker_version']: refuse()
                    break
            except (OSError, subprocess.TimeoutExpired):
                pass
            time.sleep(1)
        else:
            sys.exit('Existing guest Docker daemon did not become ready within the bounded wait; no service start performed.')
        print((observed if read_only else 'complete') + (':harp' if split else ''))
        sys.exit(0)
    if read_only: refuse()
    if started.exists() or started.is_symlink():
        sys.exit('Guest APK bootstrap effects are uncertain; inspect retained state before explicit recovery. No APK replay performed.')
    for saved, destination, body in dns_files:
        if destination.exists() or destination.is_symlink(): refuse()
        if saved.exists() or saved.is_symlink():
            private(saved)
            if saved.read_text() != body: refuse()
        else:
            with saved.open('x') as stream:
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
    if not prior:
        with expected.open('x') as stream:
            stream.write(daemon)
            stream.flush()
            os.fsync(stream.fileno())
    with started.open('x') as stream:
        json.dump({'schema_version': 1, 'runtime_sha256': hashlib.sha256(source.read_bytes()).hexdigest()}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(state, os.O_RDONLY)
    try: os.fsync(directory)
    finally: os.close(directory)
    print('initial:harp' if split else 'initial')
except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
    sys.exit('Guest public configuration/identity refused; inspect protected inputs (values not printed)')
PY
) || fail 'Guest bootstrap validation/reconciliation failed; no package replay permitted.'

verify_harp_dns() {
    rc-service dnsmasq status < /dev/null >&2 || return 1
    python3 - "$CONFIG" <<'PY_HARP_DNS'
import ipaddress,json,re,subprocess,sys
from pathlib import Path
try:
    c=json.loads(Path(sys.argv[1]).read_text())
    guest=ipaddress.IPv4Address(c['address'])
    dns=c['harp_split_dns']
    if Path('/etc/runlevels/default/dnsmasq').resolve(strict=True) != Path('/etc/init.d/dnsmasq'):
        raise ValueError
    # Linux's /proc net tables encode IPv4 socket addresses in host byte order.
    address=int.from_bytes(guest.packed,sys.byteorder)
    for proto in ('tcp','udp','tcp6','udp6'):
        path=Path('/proc/net')/proto
        if proto.endswith('6') and not path.exists(): continue
        entries=[line.split() for line in path.read_text().splitlines()[1:]]
        bound=[row[1] for row in entries if row[1].endswith(':0035')
               and (not proto.startswith('tcp') or row[3]=='0A')]
        if bound != ([] if proto.endswith('6') else [f'{address:08X}:0035']): raise ValueError
    result=subprocess.run(['/bin/busybox','nslookup','-type=A',dns['hostname']+'.',str(guest)],
                          check=True, capture_output=True, text=True, timeout=8)
    answer=result.stdout.partition('Name:')[2]
    if re.findall(r'^Address:\s+([0-9.]+)\s*$',answer,re.M) != [dns['callback_address']]: raise ValueError
except (OSError,ValueError,TypeError,KeyError,IndexError,subprocess.SubprocessError):
    sys.exit('HaRP split DNS service, private listener or callback answer differs.')
PY_HARP_DNS
}

HARP_DNS=no
case "$decision" in
    *:harp)
        HARP_DNS=yes
        decision=${decision%:harp}
        if [ "$decision" != initial ]; then
            verify_harp_dns || fail 'Existing HaRP split DNS is not ready; no service start performed.'
        fi
        ;;
esac
if [ "$MODE" = verify-complete-v1 ]; then
    printf '%s\n' "$decision"
    exit 0
fi
if [ "$decision" = complete ]; then
    rc-service docker status < /dev/null
    printf '%s\n' 'Existing guest bootstrap reconciled; no package installation or service start performed.'
    exit 0
fi
[ "$decision" = initial ] || fail 'Invalid guest bootstrap decision.'

# This common phase has public settings only, never application/JWT input. Keep
# its native diagnostics private instead of losing them in captured SSH output.
LOG=$STATE/bootstrap.log
if [ -e "$LOG" ] || [ -L "$LOG" ]; then
    [ -f "$LOG" ] && [ ! -L "$LOG" ] && [ "$(stat -c %u:%a:%h "$LOG")" = 0:600:1 ] \
        || fail 'Guest bootstrap diagnostic log identity differs.'
else
    (set -C; : > "$LOG")
fi
exec >> "$LOG" 2>&1

# Use the verified image's repositories unchanged. Native APK verifies
# repository/package signatures against the image's trust keys.
if [ "$HARP_DNS" = yes ]; then
    env -i PATH="$PATH" apk add --no-cache docker dnsmasq dnsmasq-openrc < /dev/null
    # The conf.d path was absent at admission; replace only the newly installed
    # package stub. Do not select the default resolver file or a bridge variant.
    [ -f /etc/conf.d/dnsmasq ] && [ ! -L /etc/conf.d/dnsmasq ] \
        && [ "$(stat -c %u:%a:%h /etc/conf.d/dnsmasq)" = 0:644:1 ] \
        || fail 'Packaged dnsmasq OpenRC settings missing or unsafe.'
    [ ! -e /etc/cloud-installer-harp-dnsmasq.conf ] && [ ! -L /etc/cloud-installer-harp-dnsmasq.conf ] \
        || fail 'HaRP split DNS configuration already exists.'
    install -m 600 "$STATE/harp-dnsmasq.expected" /etc/cloud-installer-harp-dnsmasq.conf
    install -m 600 "$STATE/harp-dnsmasq-openrc.expected" /etc/conf.d/dnsmasq
    dnsmasq --test --conf-file=/etc/cloud-installer-harp-dnsmasq.conf < /dev/null
    rc-update add dnsmasq default < /dev/null
    rc-service dnsmasq start < /dev/null
    verify_harp_dns
else
    env -i PATH="$PATH" apk add --no-cache docker < /dev/null
fi
dockerd --validate --config-file "$EXPECTED" < /dev/null
install -d -m 700 /etc/docker
if [ ! -f /etc/docker/daemon.json ]; then
    install -m 600 "$EXPECTED" /etc/docker/daemon.json
fi
rc-update add cgroups boot < /dev/null
rc-service cgroups start < /dev/null
rc-update add docker default < /dev/null
rc-service docker start < /dev/null
rc-service docker status < /dev/null
docker_version=$(python3 - <<'PY_DOCKER_READY'
import re,subprocess,sys,time
deadline=time.monotonic()+60
while time.monotonic()<deadline:
    try:
        result=subprocess.run(['docker','--host=unix:///var/run/docker.sock','version','--format','{{.Server.Version}}'],
                              check=False,capture_output=True,text=True,timeout=5)
        version=result.stdout.strip()
        if result.returncode==0 and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',version):
            print(version)
            break
    except (OSError,subprocess.TimeoutExpired):
        pass
    time.sleep(1)
else:
    sys.exit('Guest Docker API did not become ready within the bounded startup wait.')
PY_DOCKER_READY
)
printf '%s\n' "$docker_version" > "$STATE/docker-version.txt"
test -s "$STATE/docker-version.txt" || fail 'Docker did not return a server version.'
apk info -v < /dev/null > "$STATE/packages.txt.new"
test -s "$STATE/packages.txt.new" || fail 'Guest package inventory is empty.'
mv "$STATE/packages.txt.new" "$STATE/packages.txt"
python3 - "$CONFIG" "$STATE" <<'PY_COMPLETE'
import hashlib,json,os,sys,tempfile
from pathlib import Path
source,state=Path(sys.argv[1]),Path(sys.argv[2])
value={'schema_version':1,'runtime_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),
       'packages_sha256':hashlib.sha256((state/'packages.txt').read_bytes()).hexdigest(),
       'daemon_sha256':hashlib.sha256((state/'daemon.json.expected').read_bytes()).hexdigest(),
       'docker_version':(state/'docker-version.txt').read_text().strip()}
fd,pending=tempfile.mkstemp(prefix='.bootstrap-complete-',dir=state)
with os.fdopen(fd,'w') as out:
    os.fchmod(out.fileno(),0o600);json.dump(value,out);out.flush();os.fsync(out.fileno())
os.replace(pending,state/'bootstrap-complete.json')
directory=os.open(state,os.O_RDONLY)
try:os.fsync(directory)
finally:os.close(directory)
PY_COMPLETE
printf '%s\n' 'Guest Docker bootstrap complete; no office container installed.'
