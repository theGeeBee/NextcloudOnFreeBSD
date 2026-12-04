"""Euro-Office and Collabora containers and their Nextcloud integration."""

import base64
import binascii
import hashlib
import json
import re
import uuid
from pathlib import Path, PurePosixPath
from typing import Callable, NamedTuple

from . import vm
from .versions import EURO_ENV_FIELDS, EURO_VOLUME_FIELDS, selected_vm_workload
from .vm import (
    _LOCAL_DOCKER, _guest_json, _guest_python, _key_file_identity, _same_image_reference,
    _stage_native_guest_public,
)


_CODE_ENTRYPOINT=['/usr/bin/coolwsd','--use-env-vars','--o:sys_template_path=/opt/cool/systemplate',
                 '--o:child_root_path=/opt/cool/child-roots','--o:file_server_root_path=/usr/share/coolwsd',
                 '--o:cache_files.path=/opt/cool/cache','--o:logging.color=false','--o:stop_on_config_change=true']


def vm_connector_settings(config, *, jwt_secret=None):
    """Pure selected-connector payload, not an activation/readiness operation.

    Tagged eurooffice11.0.6 README and richdocuments12.0.1 AppConfig /
    ActivateConfig / WOPIMiddleware define these distinct namespaces and URLs.
    public_wopi_url is discovery-derived and must be checked after activation,
    never planted here as an invented working discovery result.
    """
    config.validate()
    if config.backend not in ('eurooffice','collabora'):
        raise ValueError('VM connector settings require a selected VM backend')
    internal='http://'+config.onlyoffice_ip+':8081/'
    if config.backend=='eurooffice':
        if not isinstance(jwt_secret,str) or not re.fullmatch(r'[a-fA-F0-9]{64}',jwt_secret):
            raise ValueError('Euro-Office requires the retained 64-hex per-instance JWT')
        environment=selected_vm_workload('eurooffice')['environment']
        return {'apps':{'eurooffice':{
            'DocumentServerUrl':config.public_url+'eurooffice/',
            'DocumentServerInternalUrl':internal,'StorageUrl':config.storage_url,
            'jwt_secret':jwt_secret,'jwt_header':environment['JWT_HEADER'],'verify_peer_off':'false'}}}
    if jwt_secret is not None:
        raise ValueError('Collabora uses WOPI trust, not a Document Server JWT')
    return {'apps':{'richdocuments':{
        'wopi_url':internal+'collabora/','wopi_callback_url':config.storage_url,
        'wopi_allowlist':config.onlyoffice_ip+'/32'}}}


def vm_apache_proxy(config):
    """Render the retained VM office Apache fragment."""
    from .office_config import apache_code_proxy, apache_document_proxy

    config.validate()
    if config.backend == "collabora":
        return apache_code_proxy(config.public_url, config.onlyoffice_ip)
    if config.backend == "eurooffice":
        return apache_document_proxy(config.backend, config.public_url, config.onlyoffice_ip, 8081)
    raise ValueError("No reviewed VM Apache adapter for this selected backend")


def collabora_configuration(original, config, *, expected_sha256, enforce_isolation=False):
    """Render the native XML interface, preserving unrelated image defaults.

    The checksum binds either historical selected bytes or the freshly extracted
    local image source. It is not a fresh upstream release eligibility lock.
    """
    import xml.etree.ElementTree as ET
    from urllib.parse import urlsplit
    config.validate()
    if (config.backend!='collabora' or not isinstance(original,str) or len(original.encode())>1024**2
            or not isinstance(expected_sha256,str) or not re.fullmatch(r'[a-f0-9]{64}',expected_sha256)
            or hashlib.sha256(original.encode()).hexdigest()!=expected_sha256):
        raise ValueError('CODE requires its selected hash-verified configuration')
    try: root=ET.fromstring(original,parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))
    except ET.ParseError:
        raise ValueError('Invalid selected CODE XML') from None
    if root.tag!='config': raise ValueError('Unexpected CODE configuration root')
    def one(path):
        nodes=root.findall(path)
        if len(nodes)!=1: raise ValueError('CODE configuration layout changed')
        return nodes[0]
    if enforce_isolation:
        for path in ('security/capabilities','security/seccomp'):one(path).text='true'
    for path,value in {'server_name':urlsplit(config.public_url).netloc,'net/service_root':'/collabora',
                       'net/proto':'IPv4','ssl/enable':'false','ssl/termination':'true',
                       'ssl/ssl_verification':'true','storage/ssl/as_scheme':'true','admin_console/enable':'false'}.items():
        one(path).text=value
    # The selected config documents regex matching in WOPI host parts: escape
    # dots rather than admitting hostname lookalikes or other private servers.
    callback=urlsplit(config.storage_url)
    host=callback.scheme+'://'+re.escape(callback.hostname)+':'+str(callback.port or (443 if callback.scheme=='https' else 80))
    groups=one('storage/wopi/alias_groups')
    for child in list(groups): groups.remove(child)
    groups.set('mode','groups')
    group=ET.SubElement(groups,'group')
    ET.SubElement(group,'host',{'allow':'true'}).text=host
    for path in ('net/post_allow','net/lok_allow'):
        allowed=one(path)
        for child in list(allowed): allowed.remove(child)
        if path=='net/post_allow': allowed.set('allow','true')
        ET.SubElement(allowed,'host').text=config.nextcloud_ip+'/32'
    if config.ca_file:
        one('storage/ssl/ca_file_path').text=selected_vm_workload('collabora')['ca_target']
    return ET.tostring(root,encoding='unicode')+'\n'


def _office_container_args(config, identity):
    from .state import config_digest
    address=config.onlyoffice_ip
    ports=f"{address}:{identity['guest_port']}:{identity['frontend_port']}"
    return ['docker','run','--detach','--name',config.instance+'office','--restart','unless-stopped',
            '--label','org.cloud-installer.instance='+config.instance,
            '--label','org.cloud-installer.config-sha256='+config_digest(config),
            '--publish',ports,
            '--log-driver','json-file','--log-opt','max-size=10m','--log-opt','max-file=3']


def _office_port_bindings(address, identity):
    return {f"{identity['frontend_port']}/tcp": [{"HostIp": address, "HostPort": str(identity["guest_port"])}]}


def eurooffice_container_arguments(config, plan):
    """Pure command/volume plan for the selected standalone Euro image.

    Historical plans retain their reviewed entrypoint hash; fresh latest records
    actual source integrity after pulling. Unlike native ONLYOFFICE9.4, this
    standalone container bundles PostgreSQL/RabbitMQ/Redis.
    JWT is provisioned via its native Data/.private/jwt_secret file, never Docker
    command/env/inspect output. Bundled database/runtime paths use named volumes
    so Docker initializes their packaged contents; an empty bind over PostgreSQL
    would hide the image's built cluster. Caller must verify volume labels, every
    bind source and the native entrypoint before execution. No Docker call is made.
    """
    from .resolution import validate_plan
    if config.backend!='eurooffice':
        raise ValueError('Standalone Euro-Office command requires its selected backend')
    validate_plan(config,plan)
    identity=plan['office_runtime']['container']
    latest=plan['office_runtime'].get('selection')=='latest'
    if (identity['frontend_port']!=80 or identity['guest_port']!=8081
            or (identity['reference']!='ghcr.io/euro-office/documentserver:latest' if latest else
                not identity['reference'].startswith('ghcr.io/euro-office/documentserver@sha256:')
                or 'entrypoint_sha256' not in identity)):
        raise ValueError('Euro-Office image/layout is outside the reviewed standalone adapter')
    recipe=selected_vm_workload('eurooffice')
    root='/var/lib/cloud-installer/office'
    volumes={config.instance+'office-'+name:recipe['volume_targets'][name] for name in EURO_VOLUME_FIELDS}
    binds={root+'/volumes/data':recipe['data_target']}
    args=_office_container_args(config,identity)
    for source,target in volumes.items():
        args+=['--mount','type=volume,source='+source+',target='+target]
    for source,target in binds.items():
        args+=['--mount','type=bind,source='+source+',target='+target]
    for key in EURO_ENV_FIELDS:
        value=recipe['environment'][key]
        args+=['--env',key+'='+(str(value).lower() if type(value) is bool else value)]
    if config.tls_mode!='external':
        args+=['--add-host',config.public_hostname+':'+config.nextcloud_ip]
    if config.ca_file:
        ca_target=recipe['ca_target']
        args+=['--mount','type=bind,source='+root+'/nextcloud-ca.pem,target='+ca_target+',readonly',
               '--env','NODE_EXTRA_CA_CERTS='+ca_target]
    args.append(identity['reference'])
    selected={'args':args,'volumes':volumes,'binds':binds,'jwt_file':root+'/volumes/data/.private/jwt_secret',
              'health_path':'/healthcheck'}
    if not latest:selected['entrypoint_sha256']=identity['entrypoint_sha256']
    return selected


def collabora_container_arguments(config, plan):
    """Pure shell-free CODE candidate with private, persistent native proof files.

    Keep the image's nonroot user, seccomp and file-capability isolation defaults.
    Do not bind child-roots onto another filesystem or disable capabilities as a
    shortcut. Authoritative documents remain in NC; unsaved editor state is not a
    durable-data claim. Caller must verify config/proof bytes and image ownership.
    """
    from .resolution import validate_plan
    if config.backend!='collabora':
        raise ValueError('CODE command requires the selected Collabora backend')
    validate_plan(config,plan)
    identity=plan['office_runtime']['container']
    latest=plan['office_runtime'].get('selection')=='latest'
    if (identity['frontend_port']!=9980 or identity['guest_port']!=8081
            or (identity['reference']!='docker.io/collabora/code:latest' if latest else
                not identity['reference'].startswith('docker.io/collabora/code@sha256:')
                or 'configuration_sha256' not in identity or 'product_version' not in identity)):
        raise ValueError('CODE image/layout is outside the reviewed shell-free adapter')
    recipe=selected_vm_workload('collabora')
    root='/var/lib/cloud-installer/office/collabora'
    binds={root+'/coolwsd.xml':recipe['configuration_target'],
           root+'/proof_key':recipe['proof_private_target'],root+'/proof_key.pub':recipe['proof_public_target']}
    args=_office_container_args(config,identity)
    for source,target in binds.items():
        args+=['--mount','type=bind,source='+source+',target='+target+',readonly']
    if config.tls_mode!='external':args+=['--add-host',config.public_hostname+':'+config.nextcloud_ip]
    if config.ca_file:
        binds[root+'/nextcloud-ca.pem']=recipe['ca_target']
        args+=['--mount','type=bind,source='+root+'/nextcloud-ca.pem,target='+recipe['ca_target']+',readonly']
    args.append(identity['reference'])
    selected={'args':args,'binds':binds,'proof_private':root+'/proof_key','proof_public':root+'/proof_key.pub',
              'discovery_path':'/collabora/hosting/discovery','capabilities_path':'/collabora/hosting/capabilities'}
    if not latest:
        selected.update(configuration_sha256=identity['configuration_sha256'],product_version=identity['product_version'])
    return selected


def prepare_collabora_proof(deployment, *, require_existing=False):
    """Persist one native RSA proof pair inside its owned VM; return public hash only.

    Alpine OpenSSH PEM generation/export was exercised on the exact CODE image
    component. Never read/copy the private key into host state, argv or environment.
    Partial/wrong-mode keys are retained and refused, not reset or guessed.
    """
    from .state import atomic_json,private_json,config_digest
    d,c=deployment,deployment.config
    d.registry._require_lock()
    if c.backend!='collabora' or type(require_existing) is not bool:
        raise ValueError('Native proof preparation requires the selected Collabora profile')
    receipt=d.state/'collabora-proof.json'
    exists=receipt.exists() or receipt.is_symlink()
    if require_existing and not exists:
        raise ValueError('Completed CODE proof identity is missing; no regeneration permitted')
    digest=config_digest(c)
    uid,gid=_collabora_owner(d)
    previous=None
    if exists:
        _key_file_identity(receipt,limit=4096)
        previous=private_json(receipt)
        if (not isinstance(previous,dict) or set(previous)!={'schema_version','config_sha256','public_sha256','public_key_sha256'}
                or type(previous['schema_version']) is not int or previous['schema_version']!=2
                or previous['config_sha256']!=digest or any(not isinstance(previous.get(key),str)
                    or not re.fullmatch(r'[a-f0-9]{64}',previous[key]) for key in ('public_sha256','public_key_sha256'))):
            raise ValueError('Retained CODE proof identity changed')
    program=r'''import base64,hashlib,json,os,stat,subprocess,sys,tempfile
from pathlib import Path
os.umask(0o077);cfg=sys.argv[1];existing=sys.argv[2]=='existing';uid=int(sys.argv[3]);gid=int(sys.argv[4])
base=Path('/var/lib/cloud-installer/office');root=base/'collabora'
def directory(p):
 s=p.lstat();assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700 and p.resolve(strict=True)==p
directory(base)
identity={'schema_version':1,'config_sha256':cfg,'kind':'collabora-proof'}
if not root.exists() and not root.is_symlink():
 assert not existing
 root.mkdir(mode=0o700)
 with (root/'identity.json').open('x') as f:json.dump(identity,f);f.flush();os.fsync(f.fileno())
directory(root)
p=root/'identity.json';s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=4096
assert json.loads(p.read_text())==identity
private=root/'proof_key';public=root/'proof_key.pub'
has_private=os.path.lexists(private);has_public=os.path.lexists(public);assert has_private==has_public
new=not has_private
if new:
 assert not existing
 subprocess.run(['/usr/bin/ssh-keygen','-q','-t','rsa','-b','2048','-m','PEM','-N','','-f',str(private)],check=True,timeout=15,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
else:
 for p,mode in ((private,0o600),(public,0o644)):
   s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_gid==gid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<16384
derived=subprocess.run(['/usr/bin/ssh-keygen','-y','-f',str(private)],check=True,capture_output=True,text=True,timeout=10,stdin=subprocess.DEVNULL).stdout
assert derived.startswith('ssh-rsa ')
fingerprint=subprocess.run(['/usr/bin/ssh-keygen','-l','-E','sha256','-f',str(private)],check=True,capture_output=True,text=True,timeout=10,stdin=subprocess.DEVNULL).stdout.split()
assert fingerprint[0]=='2048' and fingerprint[-1]=='(RSA)'
fd,temporary=tempfile.mkstemp(prefix='.public-check-',dir=root)
try:
 with os.fdopen(fd,'w') as f:f.write(derived)
 exported=subprocess.run(['/usr/bin/ssh-keygen','-e','-m','PKCS8','-f',temporary],check=True,capture_output=True,text=True,timeout=10,stdin=subprocess.DEVNULL).stdout
finally:os.unlink(temporary)
assert exported.startswith('-----BEGIN PUBLIC KEY-----') and len(exported)<4096
if new:
 public.write_text(exported);private.chmod(0o600);public.chmod(0o644)
 for p in (private,public):os.chown(p,uid,gid)
else:assert public.read_text()==exported
der=base64.b64decode(''.join(exported.splitlines()[1:-1]),validate=True)
assert der and len(der)<4096
print(json.dumps({'public_sha256':hashlib.sha256(exported.encode()).hexdigest(),'public_key_sha256':hashlib.sha256(der).hexdigest()}))
'''
    result=vm.run_native_guest(d,('python3','-c',_guest_python(program),digest,'existing' if require_existing or exists else 'initial',str(uid),str(gid)),timeout=50)
    try:
        value=json.loads(result.stdout)
        if (not isinstance(value,dict) or set(value)!={'public_sha256','public_key_sha256'}
                or any(not isinstance(value[key],str) or not re.fullmatch(r'[a-f0-9]{64}',value[key]) for key in value)):
            raise ValueError
    except (ValueError,TypeError):
        raise ValueError('Native CODE proof preparation returned no valid public identity') from None
    expected={'schema_version':2,'config_sha256':digest,**value}
    if previous is not None and previous!=expected:
        raise ValueError('CODE proof public identity changed; existing files retained')
    if previous is None:atomic_json(receipt,expected)
    return expected


def _latest_container_receipt(deployment, selected):
    """Read the observed local image, never resolve a moving tag on continuation."""
    from .state import private_json
    path=deployment.state/(deployment.config.backend+'-container.json')
    _key_file_identity(path,limit=65536)
    value=private_json(path)
    if (not isinstance(value,dict) or set(value)!={'selection','image_id','image_config','source_sha256','creation_started'}
            or value['selection']!=selected or not isinstance(value['image_id'],str)
            or not re.fullmatch(r'sha256:[a-f0-9]{64}',value['image_id'])
            or not isinstance(value['image_config'],dict)
            or set(value['image_config'])!={'User','Entrypoint','Cmd'}
            or type(value['creation_started']) is not bool
            or (value['source_sha256'] is not None and (not isinstance(value['source_sha256'],str)
                or not re.fullmatch(r'[a-f0-9]{64}',value['source_sha256'])))):
        raise ValueError('Retained container selection/image identity changed; no replacement permitted')
    return value


def _latest_container_image(deployment, selected, *, require_existing=False, read_only=False):
    """Pull once for fresh intent; bind extraction/create to that observed image ID."""
    from .state import atomic_json
    d=deployment;path=d.state/(d.config.backend+'-container.json')
    exists=path.exists() or path.is_symlink()
    if exists:
        receipt=_latest_container_receipt(d,selected)
        image=_guest_json(d,('docker','image','inspect',receipt['image_id']),read_only=read_only)
    else:
        if require_existing or read_only:
            raise ValueError('Completed container image identity is missing; no reconstruction permitted')
        reference=selected['args'][-1]
        vm.run_native_guest(d,('docker','pull',reference),timeout=900)
        image=_guest_json(d,('docker','image','inspect',reference))
        receipt={'selection':selected,'image_id':image.get('Id'),
                 'image_config':{key:image.get('Config',{}).get(key) for key in ('User','Entrypoint','Cmd')},
                 'source_sha256':None,'creation_started':False}
    identity=image.get('Id');config=image.get('Config',{})
    entrypoint=config.get('Entrypoint');cmd=config.get('Cmd')
    if (not isinstance(identity,str) or not re.fullmatch(r'sha256:[a-f0-9]{64}',identity)
            or identity!=receipt['image_id'] or image.get('Architecture')!='amd64' or image.get('Os')!='linux'
            or {key:config.get(key) for key in ('User','Entrypoint','Cmd')}!=receipt['image_config']
            or not isinstance(entrypoint,list) or not entrypoint
            or any(not isinstance(arg,str) or not arg or re.search(r'[\x00-\x1f\x7f]',arg) for arg in entrypoint)
            or (cmd is not None and (not isinstance(cmd,list) or any(not isinstance(arg,str)
                or re.search(r'[\x00-\x1f\x7f]',arg) for arg in cmd)))):
        raise ValueError('Local container image differs from its saved native image identity')
    if d.config.backend=='collabora':
        _code_owner(config.get('User'))
        if config.get('Volumes') not in (None,{}):
            raise ValueError('CODE image declares unselected persistent mounts')
    elif entrypoint!=['/entrypoint.sh'] or cmd not in (None,[]):
        raise ValueError('Euro-Office image lacks its required native JWT entrypoint interface')
    if not exists:atomic_json(path,receipt)
    return image


def _code_owner(user):
    """Native proof files require explicit nonroot numeric image ownership."""
    if not isinstance(user,str) or not re.fullmatch(r'[1-9][0-9]*(?::[1-9][0-9]*)?',user):
        raise ValueError('CODE requires an explicit nonroot image user/group')
    parts=user.split(':');uid=int(parts[0]);gid=int(parts[-1])
    if max(uid,gid)>2**31-1:raise ValueError('CODE image user/group is out of range')
    return uid,gid


def _collabora_owner(deployment):
    if getattr(deployment,'versions',{}).get('office_runtime',{}).get('selection')!='latest':return 1001,1001
    receipt=_latest_container_receipt(deployment,collabora_container_arguments(deployment.config,deployment.versions))
    return _code_owner(receipt['image_config']['User'])


def _code_image_identity(image, reference):
    identity=image.get('Id')
    digests=image.get('RepoDigests')
    if (not isinstance(identity,str) or not re.fullmatch(r'sha256:[a-f0-9]{64}',identity)
            or not isinstance(digests,list) or any(not isinstance(value,str) for value in digests)
            or not any(_same_image_reference(value,reference) for value in digests) or image.get('Architecture')!='amd64'
            or image.get('Os')!='linux' or image.get('Config',{}).get('User')!='1001'
            or image.get('Config',{}).get('Entrypoint')!=_CODE_ENTRYPOINT
            or image.get('Config',{}).get('Volumes') not in (None,{})):
        raise ValueError('CODE image differs from reviewed shell-free identity')
    return identity


def collabora_default_configuration(deployment, *, require_existing=False):
    """Acquire only the image's hash-bound PUBLIC default XML, not image internals.

    Docker has no direct image-file copy API and this image has no shell. A unique
    stopped source container is created with no network, ports, volumes or process;
    remove only that verified never-started ID after successful extraction. Failure
    retains the source object/private diagnostics for explicit inspection.
    """
    from .state import atomic_json,atomic_write
    d,c=deployment,deployment.config
    d.registry._require_lock()
    selected=collabora_container_arguments(c,d.versions)
    latest=d.versions['office_runtime'].get('selection')=='latest'
    expected=selected.get('configuration_sha256')
    path=d.state/'collabora-default.xml'
    if path.exists() or path.is_symlink():
        if latest:expected=_latest_container_receipt(d,selected)['source_sha256']
        _key_file_identity(path,limit=1024**2)
        value=path.read_text()
        if expected is None or hashlib.sha256(value.encode()).hexdigest()!=expected:
            raise ValueError('Retained CODE default XML changed; never overwritten')
        return value
    if require_existing:
        raise ValueError('Completed CODE default XML cache is missing; no source reconstruction during inspection')
    if (d.state/'collabora-source-failure.json').exists() or (d.state/'collabora-source-failure.json').is_symlink():
        raise ValueError('Retained CODE source failure requires explicit inspection before another extraction')
    reference=d.versions['office_runtime']['container']['reference']
    if latest:
        image=_latest_container_image(d,selected)
        observed=_latest_container_receipt(d,selected)
        expected=observed['source_sha256']
    else:
        image=_guest_json(d,('docker','image','inspect',reference),optional=True)
        if image is None:
            vm.run_native_guest(d,('docker','pull','--quiet',reference),timeout=900)
            image=_guest_json(d,('docker','image','inspect',reference))
    image_id=image['Id'] if latest else _code_image_identity(image,reference)
    source_reference=image_id if latest else reference
    source_label=image_id if latest else expected
    name=c.instance+'-code-source-'+uuid.uuid4().hex[:16]
    label='org.cloud-installer.source='+source_label
    created=vm.run_native_guest(d,('docker','create','--name',name,'--network','none','--read-only',
                                 '--label',label,source_reference),timeout=30)
    identity=created.stdout.strip()
    if not re.fullmatch(r'[a-f0-9]{64}',identity):
        raise ValueError('Docker source creation returned no exact container ID')
    def check_source():
        value=_guest_json(d,('docker','container','inspect',identity))
        if (value.get('Id')!=identity or value.get('Name')!='/'+name or value.get('Image')!=image_id
                or not _same_image_reference(value.get('Config',{}).get('Image'),source_reference)
                or (value.get('Config',{}).get('Labels') or {}).get('org.cloud-installer.source')!=source_label
                or value.get('HostConfig',{}).get('NetworkMode')!='none'
                or value.get('HostConfig',{}).get('ReadonlyRootfs') is not True
                or value.get('HostConfig',{}).get('Privileged') is not False
                or value.get('HostConfig',{}).get('PortBindings') not in (None,{})
                or value.get('Mounts') not in (None,[])
                or value.get('State',{}).get('Status')!='created' or value.get('State',{}).get('Running') is not False):
            raise ValueError('Transient CODE source object identity changed; no cleanup attempted')
    try:
        check_source()
        program=r'''import hashlib,json,os,stat,subprocess,sys,tempfile
from pathlib import Path
root=Path('/var/lib/cloud-installer/office');s=root.lstat()
assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700 and root.resolve(strict=True)==root
fd,pending=tempfile.mkstemp(prefix='code-default-',suffix='.xml',dir=root);os.close(fd)
subprocess.run(__LOCAL_DOCKER__+['cp',sys.argv[1]+__CONFIGURATION_TARGET__,pending],check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
p=Path(pending);s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and 0<s.st_size<=1048576
p.chmod(0o600);body=p.read_bytes();digest=hashlib.sha256(body).hexdigest()
assert not sys.argv[2] or digest==sys.argv[2]
print(json.dumps({'sha256':digest,'xml':body.decode('utf-8')}))
os.unlink(p) # Only this newly created, verified public-source temporary.
'''.replace('__LOCAL_DOCKER__',repr(list(_LOCAL_DOCKER))).replace(
            '__CONFIGURATION_TARGET__',repr(':'+selected_vm_workload('collabora')['configuration_target']))
        extracted=vm.run_native_guest(d,('python3','-c',_guest_python(program),identity,expected or ''),timeout=30)
        try:
            value=json.loads(extracted.stdout)
            if (not isinstance(value,dict) or set(value)!={'sha256','xml'}
                    or (expected is not None and value['sha256']!=expected)
                    or not isinstance(value['xml'],str) or not 0<len(value['xml'].encode())<=1024**2
                    or hashlib.sha256(value['xml'].encode()).hexdigest()!=value['sha256']):raise ValueError
        except (ValueError,TypeError):
            raise ValueError('Pinned CODE public XML extraction mismatch') from None
        check_source()
        vm.run_native_guest(d,('docker','container','rm',identity),timeout=30)
        if latest:
            observed['source_sha256']=value['sha256']
            atomic_json(d.state/'collabora-container.json',observed)
        atomic_write(path,value['xml'])
        return value['xml']
    except BaseException as error:
        try:
            atomic_json(d.state/'collabora-source-failure.json',{'schema_version':1,'container_id':identity,
                        'image':reference,'error_type':type(error).__name__,'source_object_may_be_retained':True})
        except Exception:
            import sys
            print('Could not save CODE source diagnostics; inspect the retained stopped source object.',file=sys.stderr)
        raise


def prepare_collabora_configuration(deployment, *, require_existing=False):
    """Stage only hash-bound public XML/CA next to the retained native proof pair.

    This does not create/start a container or activate a connector. An existing
    receipt makes missing native public files a refusal, not a silent repair.
    """
    from .state import atomic_json,private_json,config_digest
    d,c=deployment,deployment.config
    d.registry._require_lock()
    if type(require_existing) is not bool:
        raise ValueError('Invalid CODE configuration continuation policy')
    selected=collabora_container_arguments(c,d.versions)
    receipt=d.state/'collabora-configuration.json'
    exists=receipt.exists() or receipt.is_symlink()
    if require_existing and not exists:
        raise ValueError('Completed CODE configuration identity is missing; no reconstruction permitted')
    previous=None
    if exists:
        _key_file_identity(receipt,limit=4096)
        previous=private_json(receipt)
        if not isinstance(previous,dict) or type(previous.get('schema_version')) is not int:
            raise ValueError('Invalid retained CODE configuration identity')
    original=collabora_default_configuration(d,require_existing=require_existing or exists)
    source_sha256=(hashlib.sha256(original.encode()).hexdigest() if d.versions['office_runtime'].get('selection')=='latest'
                   else selected['configuration_sha256'])
    xml=collabora_configuration(original,c,expected_sha256=source_sha256,
                               enforce_isolation=d.versions['office_runtime'].get('selection')=='latest')
    ca=Path(c.ca_file).read_text() if c.ca_file else None
    if ca is not None and ('PRIVATE KEY' in ca or not 0<len(ca.encode())<=1024**2):
        raise ValueError('CODE trust input must be a bounded public CA, never a private key')
    expected={'schema_version':1,'config_sha256':config_digest(c),
              'source_sha256':source_sha256,'xml_sha256':hashlib.sha256(xml.encode()).hexdigest(),
              'ca_sha256':hashlib.sha256(ca.encode()).hexdigest() if ca is not None else None}
    if previous is not None and previous!=expected:
        raise ValueError('Retained CODE XML/CA selection changed; never overwritten')
    prepare_collabora_proof(d,require_existing=require_existing or exists)
    program=r'''import hashlib,json,os,stat,sys
from pathlib import Path
os.umask(0o077);existing=sys.argv[2]=='existing'
root=Path('/var/lib/cloud-installer/office/collabora');s=root.lstat()
assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700 and root.resolve(strict=True)==root
p=root/'identity.json';s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=4096
assert json.loads(p.read_text())=={'schema_version':1,'config_sha256':sys.argv[1],'kind':'collabora-proof'}
data=json.load(sys.stdin);assert isinstance(data,dict) and set(data)=={'xml','ca'}
assert isinstance(data['xml'],str) and 0<len(data['xml'].encode())<=1048576
assert data['ca'] is None or isinstance(data['ca'],str) and 0<len(data['ca'].encode())<=1048576
for name,text in (('coolwsd.xml',data['xml']),('nextcloud-ca.pem',data['ca'])):
 if text is None:continue
 assert 'PRIVATE KEY' not in text
 p=root/name
 if p.exists() or p.is_symlink():
  s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o644 and s.st_size<=1048576
  assert p.read_text()==text
 else:
  assert not existing
  with p.open('x') as f:
   os.fchmod(f.fileno(),0o644);f.write(text);f.flush();os.fsync(f.fileno())
print(json.dumps({'xml_sha256':hashlib.sha256(data['xml'].encode()).hexdigest(),
 'ca_sha256':hashlib.sha256(data['ca'].encode()).hexdigest() if data['ca'] is not None else None}))
'''
    result=vm.run_native_guest(d,('python3','-c',_guest_python(program),expected['config_sha256'],
                              'existing' if require_existing or exists else 'initial'),
                            input=json.dumps({'xml':xml,'ca':ca}),timeout=20)
    try:
        actual=json.loads(result.stdout)
        if actual!={key:expected[key] for key in ('xml_sha256','ca_sha256')}:raise ValueError
    except (ValueError,TypeError):
        raise ValueError('CODE native public configuration did not retain selected bytes') from None
    if not exists:atomic_json(receipt,expected)
    return expected


def _check_collabora_container(record, c, selected, image, ports):
    """Inspect only the one nonroot, shell-free CODE runtime; no image edits."""
    from .state import config_digest
    config=record.get('Config',{});host=record.get('HostConfig',{})
    labels=config.get('Labels') or {}
    latest='configuration_sha256' not in selected
    expected_config=image.get('Config',{})
    if (record.get('Name')!='/'+c.instance+'office' or record.get('Image')!=image['Id']
            or not _same_image_reference(config.get('Image'),image['Id'] if latest else selected['args'][-1])
            or config.get('User')!=(expected_config.get('User') if latest else '1001')
            or config.get('Entrypoint')!=(expected_config.get('Entrypoint') if latest else _CODE_ENTRYPOINT)
            or (config.get('Cmd')!=expected_config.get('Cmd') if latest else config.get('Cmd') not in (None,[]))
            or labels.get('org.cloud-installer.instance')!=c.instance
            or labels.get('org.cloud-installer.config-sha256')!=config_digest(c)
            or host.get('Privileged') is not False or host.get('NetworkMode') not in ('default','bridge')
            or host.get('PortBindings')!=_office_port_bindings(c.onlyoffice_ip,ports)
            or host.get('RestartPolicy',{}).get('Name')!='unless-stopped'
            or host.get('LogConfig')!={'Type':'json-file','Config':{'max-size':'10m','max-file':'3'}}
            or host.get('CapAdd') not in (None,[]) or host.get('SecurityOpt') not in (None,[])
            or host.get('PidMode','')!='' or host.get('UTSMode','')!=''
            or host.get('IpcMode','private')!='private' or host.get('Devices') not in (None,[])):
        raise ValueError('CODE container differs from selected ownership/image/isolation')
    env=config.get('Env') or [];expected_env=image.get('Config',{}).get('Env') or []
    if (not isinstance(env,list) or any(not isinstance(value,str) for value in env)
            or len({value.split('=',1)[0] for value in env})!=len(env) or sorted(env)!=sorted(expected_env)):
        raise ValueError('CODE container has unselected environment overrides')
    hosts=[selected['args'][i+1] for i,value in enumerate(selected['args']) if value=='--add-host']
    if (host.get('ExtraHosts') or [])!=hosts:
        raise ValueError('CODE callback hostname routing changed')
    expected={target:source for source,target in selected['binds'].items()};actual={}
    for mount in record.get('Mounts',[]):
        target=mount.get('Destination')
        if target in actual or mount.get('Type')!='bind' or mount.get('RW') is not False:
            raise ValueError('CODE mounts are duplicate, writable or unselected')
        actual[target]=mount.get('Source')
    if actual!=expected:
        raise ValueError('CODE native configuration/proof bindings changed')
    if record.get('State',{}).get('Status') not in ('created','exited','running'):
        raise ValueError('CODE runtime state requires explicit inspection; no forced restart')


def install_collabora_container(deployment, *, require_existing=False):
    """Explicit local CODE startup, not WOPI/connector/editor readiness.

    Only normal Docker commands over the existing verified guest boundary. No
    shell/image mutation, extra capability, source reselector or second service.
    """
    from .state import atomic_json,private_json
    d,c=deployment,deployment.config
    d.registry._require_lock()
    if type(require_existing) is not bool:raise ValueError('Invalid CODE continuation policy')
    selected=collabora_container_arguments(c,d.versions)
    intent=d.state/'collabora-container.json'
    latest=d.versions['office_runtime'].get('selection')=='latest'
    ports=d.versions['office_runtime']['container']
    exists=intent.exists() or intent.is_symlink()
    if require_existing and not exists:
        raise ValueError('Completed CODE container selection is missing; no reconstruction permitted')
    if exists:
        _key_file_identity(intent,limit=65536)
        if not latest and private_json(intent)!=selected:
            raise ValueError('Retained CODE container selection changed; no replacement permitted')
    name=c.instance+'office';reference=selected['args'][-1]
    previous=_guest_json(d,('docker','container','inspect',name),optional=not require_existing)
    if previous is not None and not exists:
        raise ValueError('Existing CODE container has no creation intent; refusing adoption')
    if latest:
        image=_latest_container_image(d,selected,require_existing=require_existing)
        observed=_latest_container_receipt(d,selected)
        if ((previous is None and observed['creation_started'])
                or (previous is not None and not observed['creation_started'])):
            raise ValueError('CODE container creation identity is uncertain; no adoption or recreation permitted')
    else:
        image=_guest_json(d,('docker','image','inspect',reference),optional=not require_existing)
        if image is None:
            vm.run_native_guest(d,('docker','pull','--quiet',reference),timeout=900)
            image=_guest_json(d,('docker','image','inspect',reference))
        _code_image_identity(image,reference)
    if previous is not None:_check_collabora_container(previous,c,selected,image,ports)
    if not exists and not latest:atomic_json(intent,selected)
    prepare_collabora_configuration(d,require_existing=require_existing)
    if previous is None:
        args=selected['args'][3:-1]+[image['Id'] if latest else reference]
        if latest:
            observed=_latest_container_receipt(d,selected)
            observed['creation_started']=True;atomic_json(intent,observed)
        vm.run_native_guest(d,('docker','create',*args),timeout=60)
    record=_guest_json(d,('docker','container','inspect',name))
    _check_collabora_container(record,c,selected,image,ports)
    if record['State']['Status']!='running':vm.run_native_guest(d,('docker','start',name),timeout=30)
    record=_guest_json(d,('docker','container','inspect',name))
    _check_collabora_container(record,c,selected,image,ports)
    if record['State']['Status']!='running':raise RuntimeError('CODE container did not remain running')
    return {'container':name,'image':reference,'state':'running','discovery_verified':False,'editing_verified':False}


def verify_collabora_container(deployment):
    """Read-only local CODE identity/files, not discovery or editor acceptance."""
    from .state import private_json,config_digest
    d,c=deployment,deployment.config
    d.registry._require_lock()
    selected=collabora_container_arguments(c,d.versions)
    latest=d.versions['office_runtime'].get('selection')=='latest'
    intent=d.state/'collabora-container.json';_key_file_identity(intent,limit=65536)
    observed=_latest_container_receipt(d,selected) if latest else None
    if latest and not observed['creation_started']:
        raise ValueError('CODE container creation identity is incomplete; verify never adopts it')
    if not latest and private_json(intent)!=selected:
        raise ValueError('CODE verification requires its original container selection')
    proof_path=d.state/'collabora-proof.json';config_path=d.state/'collabora-configuration.json'
    _key_file_identity(proof_path,limit=4096);_key_file_identity(config_path,limit=4096)
    proof=private_json(proof_path);configuration=private_json(config_path);digest=config_digest(c)
    if (not isinstance(proof,dict) or not isinstance(configuration,dict)
            or proof.get('config_sha256')!=digest or configuration.get('config_sha256')!=digest
            or type(proof.get('schema_version')) is not int or proof['schema_version']!=2
            or type(configuration.get('schema_version')) is not int or configuration['schema_version']!=1
            or configuration.get('source_sha256')!=(observed['source_sha256'] if latest else selected['configuration_sha256'])
            or not isinstance(configuration.get('source_sha256'),str)
            or not re.fullmatch(r'[a-f0-9]{64}',configuration['source_sha256'])
            or not isinstance(proof.get('public_sha256'),str) or not re.fullmatch(r'[a-f0-9]{64}',proof['public_sha256'])
            or not isinstance(proof.get('public_key_sha256'),str) or not re.fullmatch(r'[a-f0-9]{64}',proof['public_key_sha256'])
            or not isinstance(configuration.get('xml_sha256'),str) or not re.fullmatch(r'[a-f0-9]{64}',configuration['xml_sha256'])
            or (bool(c.ca_file)!=(configuration.get('ca_sha256') is not None))
            or (configuration.get('ca_sha256') is not None and (not isinstance(configuration['ca_sha256'],str)
                or not re.fullmatch(r'[a-f0-9]{64}',configuration['ca_sha256'])))):
        raise ValueError('CODE native file identity is missing or changed')
    reference=selected['args'][-1]
    if latest:image=_latest_container_image(d,selected,require_existing=True,read_only=True)
    else:
        image=_guest_json(d,('docker','image','inspect',reference),read_only=True)
        _code_image_identity(image,reference)
    name=c.instance+'office'
    record=_guest_json(d,('docker','container','inspect',name),read_only=True)
    _check_collabora_container(record,c,selected,image,d.versions['office_runtime']['container'])
    if record['State']['Status']!='running':raise ValueError('CODE container stopped; verify never starts it')
    uid,gid=_collabora_owner(d)
    program=r'''import hashlib,json,stat,sys
from pathlib import Path
expected=json.load(sys.stdin);root=Path('/var/lib/cloud-installer/office/collabora');s=root.lstat()
assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700 and root.resolve(strict=True)==root
for name,uid,mode,checksum in (('coolwsd.xml',0,0o644,expected['xml_sha256']),
 ('proof_key',int(sys.argv[1]),0o600,None),('proof_key.pub',int(sys.argv[1]),0o644,expected['public_sha256']),
 ('nextcloud-ca.pem',0,0o644,expected['ca_sha256'])):
 if name=='nextcloud-ca.pem' and checksum is None:continue
 p=root/name;s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=1048576
 if name in ('proof_key','proof_key.pub'):assert s.st_gid==int(sys.argv[2])
 if checksum is not None:assert hashlib.sha256(p.read_bytes()).hexdigest()==checksum
print('verified-public-config-and-native-proof-metadata')
'''
    result=vm.run_native_guest(d,('python3','-c',_guest_python(program),str(uid),str(gid)),input=json.dumps({
        'xml_sha256':configuration['xml_sha256'],'ca_sha256':configuration.get('ca_sha256'),'public_sha256':proof['public_sha256']}),
        timeout=15,read_only=True)
    if result.stdout.strip()!='verified-public-config-and-native-proof-metadata':
        raise ValueError('CODE native file verification did not establish its selected identity')
    return {'container':name,'image':reference,'state':'running','product_version':selected.get('product_version'),
            'native_files_verified':True,'discovery_verified':False,'editing_verified':False}


def _rsa_public_spki(modulus, exponent):
    """Encode public RSA parameters as SPKI DER, not a signature implementation."""
    def tlv(tag,value):
        size=len(value)
        length=bytes([size]) if size<128 else bytes([0x80+(size.bit_length()+7)//8])+size.to_bytes((size.bit_length()+7)//8,'big')
        return bytes([tag])+length+value
    def integer(value):
        raw=value.to_bytes((value.bit_length()+7)//8,'big')
        return tlv(2,(b'\0' if raw[0]&0x80 else b'')+raw)
    rsa=tlv(0x30,integer(modulus)+integer(exponent))
    algorithm=bytes.fromhex('300d06092a864886f70d0101010500')
    return tlv(0x30,algorithm+tlv(3,b'\0'+rsa))


def validate_collabora_endpoints(config, plan, discovery, capabilities, *, expected_proof_sha256=None, expected_public_key_sha256=None):
    """Pure bounded endpoint contract, not a WOPI signature/editor certification."""
    import xml.etree.ElementTree as ET
    from urllib.parse import urlsplit
    selected=collabora_container_arguments(config,plan)
    if expected_proof_sha256 is not None and (not isinstance(expected_proof_sha256,str)
            or not re.fullmatch(r'[a-f0-9]{64}',expected_proof_sha256)):
        raise ValueError('Invalid retained CODE discovery proof identity')
    if expected_public_key_sha256 is not None and (not isinstance(expected_public_key_sha256,str)
            or not re.fullmatch(r'[a-f0-9]{64}',expected_public_key_sha256)):
        raise ValueError('Invalid provisioned CODE public key identity')
    if (not isinstance(discovery,bytes) or not 0<len(discovery)<=1024**2
            or not isinstance(capabilities,bytes) or not 0<len(capabilities)<=65536
            or b'\0' in discovery or b'<!DOCTYPE' in discovery.upper() or b'<!ENTITY' in discovery.upper()):
        raise ValueError('CODE endpoint responses exceed bounds or contain unsupported XML declarations')
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError('Duplicate CODE capabilities key')
            result[key]=value
        return result
    try:
        root=ET.fromstring(discovery.decode('utf-8'))
        caps=json.loads(capabilities.decode('utf-8'),object_pairs_hook=unique)
        if (root.tag!='wopi-discovery' or not isinstance(caps,dict)
                or caps.get('productName')!='Collabora Online Development Edition'
                or not isinstance(caps.get('productVersion'),str) or not 0<len(caps['productVersion'])<=128
                or re.search(r'[\x00-\x1f\x7f]',caps['productVersion'])
                or (plan['office_runtime'].get('selection')!='latest' and caps['productVersion']!=selected['product_version'])):
            raise ValueError('CODE capabilities do not identify the selected stable product')
        actions=root.findall('.//action')
        if not 0<len(actions)<=4096:raise ValueError('CODE discovery has no bounded editor action set')
        public=urlsplit(config.public_url)
        editors=0
        for action in actions:
            value=action.get('urlsrc')
            if not isinstance(value,str) or len(value)>4096 or re.search(r'[\s\\\x00-\x1f\x7f]',value):
                raise ValueError('CODE discovery contains an invalid editor URL')
            url=urlsplit(value)
            getinfo=action.get('name')=='getinfo'
            allowed_path=(url.path=='/collabora/hosting/capabilities' if getinfo
                          else url.path.startswith('/collabora/browser/'))
            if (url.scheme!='https' or url.netloc!=public.netloc or url.username or url.password or url.fragment
                    or not allowed_path or '%' in url.path
                    or '..' in PurePosixPath(url.path).parts):
                raise ValueError('CODE discovery editor authority/path differs from selected public URL')
            if action.get('name') in ('edit','editnew','view','view_comment'):editors+=1
        if not editors:raise ValueError('CODE discovery has no supported editor action')
        proofs=root.findall('proof-key')
        if len(proofs)!=1:raise ValueError('CODE discovery lacks one native proof key')
        proof=proofs[0]
        def decode(name,maximum):
            value=proof.get(name)
            if not isinstance(value,str) or not 0<len(value)<=maximum:raise ValueError('Missing/bounded CODE public proof field')
            raw=base64.b64decode(value,validate=True)
            if not raw or base64.b64encode(raw).decode()!=value:raise ValueError('Noncanonical CODE public proof field')
            return value,raw
        value,blob=decode('value',4096)
        _,modulus=decode('modulus',512)
        _,exponent=decode('exponent',16)
        if len(modulus)!=256 or int.from_bytes(modulus,'big').bit_length()!=2048 or int.from_bytes(exponent,'big')!=65537:
            raise ValueError('CODE discovery proof is not the selected RSA2048 public shape')
        # Microsoft PUBLICKEYBLOB: BLOBHEADER, RSA1 header and little-endian
        # modulus. Require that its public material agrees with the XML fields.
        import struct
        if len(blob)!=276:raise ValueError('Invalid CODE public CSP key encoding')
        kind,version,reserved,algorithm,magic,bits,pubexp=struct.unpack('<BBHIIII',blob[:20])
        if ((kind,version,reserved,magic,bits)!=(6,2,0,0x31415352,2048)
                or algorithm not in (0xA400,0x2400) or pubexp!=int.from_bytes(exponent,'big')
                or blob[20:]!=modulus[::-1]):
            raise ValueError('CODE public CSP key and XML parameters disagree')
        public_key_sha256=hashlib.sha256(_rsa_public_spki(int.from_bytes(modulus,'big'),pubexp)).hexdigest()
        if expected_public_key_sha256 is not None and public_key_sha256!=expected_public_key_sha256:
            raise ValueError('CODE discovery does not use the provisioned public key')
        fingerprint=hashlib.sha256(value.encode()).hexdigest()
        if expected_proof_sha256 is not None and fingerprint!=expected_proof_sha256:
            raise ValueError('CODE discovery proof identity changed; no key rotation inferred')
        return {'product_version':caps['productVersion'],'discovery_actions':len(actions),
                'proof_sha256':fingerprint,'public_key_sha256':public_key_sha256,
                'public_url':config.public_url+'collabora/','editing_verified':False}
    except (ET.ParseError,UnicodeError,binascii.Error,TypeError):
        raise ValueError('Malformed CODE discovery/capabilities response') from None


def _check_euro_container(record, c, plan, selected, image_id, *, image_environment=None):
    """Match native Docker inspect to the owned command and observed image."""
    from .state import config_digest
    labels=record.get('Config',{}).get('Labels') or {}
    host=record.get('HostConfig',{})
    identity=plan['office_runtime']['container']
    if (record.get('Name')!='/'+c.instance+'office' or record.get('Image')!=image_id
            or not isinstance(image_id,str) or not re.fullmatch(r'sha256:[a-f0-9]{64}',image_id)
            or record.get('Config',{}).get('Image')!=(image_id if plan['office_runtime'].get('selection')=='latest' else identity['reference'])
            or labels.get('org.cloud-installer.instance')!=c.instance
            or labels.get('org.cloud-installer.config-sha256')!=config_digest(c)
            or host.get('Privileged') is not False or host.get('NetworkMode') not in ('default','bridge')
            or host.get('PortBindings')!=_office_port_bindings(c.onlyoffice_ip,identity)
            or host.get('RestartPolicy',{}).get('Name')!='unless-stopped'
            or host.get('LogConfig')!={'Type':'json-file','Config':{'max-size':'10m','max-file':'3'}}
            or record.get('Config',{}).get('Entrypoint')!=['/entrypoint.sh']
            or record.get('Config',{}).get('Cmd') not in (None,[])
            or record.get('Config',{}).get('User') not in (None,'','0','root')
            or host.get('CapAdd') not in (None,[]) or host.get('SecurityOpt') not in (None,[])
            or host.get('PidMode','')!='' or host.get('UTSMode','')!=''
            or host.get('IpcMode','private')!='private' or host.get('Devices') not in (None,[])):
        raise ValueError('Existing Euro-Office container differs from selected ownership/image/isolation')
    args=selected['args']
    expected_hosts=[args[i+1] for i,v in enumerate(args) if v=='--add-host']
    if (host.get('ExtraHosts') or [])!=expected_hosts:
        raise ValueError('Euro-Office callback hostname routing differs from selected private peer')
    required={args[i+1] for i,v in enumerate(args) if v=='--env'}
    env=record.get('Config',{}).get('Env')
    if (not isinstance(env,list) or any(not isinstance(value,str) for value in env) or not required.issubset(set(env))
            or any(value.startswith(('JWT_SECRET=','JWT_SECRET_INBOX=','JWT_SECRET_OUTBOX=')) for value in env)):
        raise ValueError('Euro-Office environment differs or exposes unexpected JWT configuration')
    if image_environment is not None:
        def environment(values):
            if not isinstance(values,list) or any(not isinstance(v,str) or '=' not in v for v in values):
                raise ValueError('Malformed image/container environment')
            pairs=[v.split('=',1) for v in values]
            if len({key for key,value in pairs})!=len(pairs):
                raise ValueError('Duplicate container environment keys')
            return dict(pairs)
        expected_env=environment(image_environment)
        expected_env.update(environment(list(required)))
        if environment(env)!=expected_env:
            raise ValueError('Euro-Office environment overrides unselected image defaults')
    expected={dest:('volume',name,True) for name,dest in selected['volumes'].items()}
    expected.update({dest:('bind',source,True) for source,dest in selected['binds'].items()})
    if c.ca_file:
        ca_target=selected_vm_workload('eurooffice')['ca_target']
        expected[ca_target]=('bind','/var/lib/cloud-installer/office/nextcloud-ca.pem',False)
    actual={}
    for mount in record.get('Mounts',[]):
        dest=mount.get('Destination')
        if dest in actual: raise ValueError('Duplicate Euro-Office container mount')
        actual[dest]=(mount.get('Type'),mount.get('Name') if mount.get('Type')=='volume' else mount.get('Source'),mount.get('RW'))
    if actual!=expected:
        raise ValueError('Euro-Office persistent mounts differ from selected owned volumes')
    if record.get('State',{}).get('Status') not in ('created','exited','running'):
        raise ValueError('Euro-Office runtime state requires explicit inspection, not forced restart')


def install_eurooffice_container(deployment, *, require_existing=False):
    """One explicit guest container, no upgrades/replacement or Docker framework.

    Existing host Journal/lock and pinned guest execution own this phase. Failed
    containers/volumes are retained. Running state is not health, connector,
    runtime-version or editor acceptance; the public VM install gate remains shut.
    """
    from .state import atomic_json, private_json, config_digest
    d,c=deployment,deployment.config
    d.registry._require_lock()
    if type(require_existing) is not bool: raise ValueError('Invalid container continuation policy')
    selected=eurooffice_container_arguments(c,d.versions)
    latest=d.versions['office_runtime'].get('selection')=='latest'
    secret=d.secrets.get('jwt_secret')
    if not isinstance(secret,str) or not re.fullmatch(r'[a-fA-F0-9]{64}',secret):
        raise ValueError('Retained Euro-Office JWT is missing or invalid')
    intent=d.state/'eurooffice-container.json'
    existed=intent.exists() or intent.is_symlink()
    if require_existing and not existed:
        raise ValueError('Completed container phase lost its creation intent; no reconstruction permitted')
    observed=_latest_container_receipt(d,selected) if latest and existed else None
    if existed and not latest and private_json(intent)!=selected:
        raise ValueError('Retained Euro-Office container selection changed; no replacement permitted')
    name=c.instance+'office'
    previous=_guest_json(d,('docker','container','inspect',name),optional=not require_existing)
    if previous is not None and not existed:
        raise ValueError('Existing container has no installer creation intent; refusing adoption')
    if previous is not None:
        _check_euro_container(previous,c,d.versions,selected,observed['image_id'] if latest else previous.get('Image'))
    if latest and observed is not None and ((previous is None and observed['creation_started'])
            or (previous is not None and not observed['creation_started'])):
        raise ValueError('Euro-Office container creation identity is uncertain; no adoption or recreation permitted')
    volumes={}
    labels={'org.cloud-installer.instance':c.instance,'org.cloud-installer.config-sha256':config_digest(c)}
    for volume in selected['volumes']:
        value=_guest_json(d,('docker','volume','inspect',volume),optional=not require_existing)
        if value is not None and (not existed or value.get('Name')!=volume or value.get('Driver')!='local'
                                  or value.get('Labels')!=labels or value.get('Options') not in (None,{})):
            raise ValueError('Foreign or changed Euro-Office volume; refusing adoption')
        volumes[volume]=value
    if not existed and not latest: atomic_json(intent,selected)
    _stage_native_guest_public(d,'eurooffice',json.dumps(selected,sort_keys=True,indent=2)+'\n')
    # No JWT in argv, inherited command environments or Docker inspect. The image
    # reads this root-only native file under the retained Data volume on startup.
    prepare=r'''import json,os,re,stat,sys
from pathlib import Path
os.umask(0o077)
existing=len(sys.argv)>1 and sys.argv[1]=='existing'
v=json.load(sys.stdin)
assert isinstance(v,dict) and set(v)=={'jwt_secret'} and isinstance(v['jwt_secret'],str) and re.fullmatch(r'[a-fA-F0-9]{64}',v['jwt_secret'])
base=Path('/var/lib/cloud-installer/office')
for p in (base,base/'volumes',base/'volumes/data',base/'volumes/data/.private'):
 if p.exists() or p.is_symlink():
  s=p.lstat();assert stat.S_ISDIR(s.st_mode) and p.resolve(strict=True)==p
  if p!=base/'volumes/data': assert s.st_uid==0 and s.st_mode & 0o077==0
 else:
  assert not existing
  p.mkdir(mode=0o700)
p=base/'volumes/data/.private/jwt_secret'
if p.exists() or p.is_symlink():
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and s.st_mode & 0o077==0
 assert p.read_text()==v['jwt_secret']
else:
 assert not existing
 with p.open('x') as f:
  f.write(v['jwt_secret']);f.flush();os.fsync(f.fileno())
'''
    vm.run_native_guest(d,('python3','-c',_guest_python(prepare),'existing' if require_existing else 'initial'),input=json.dumps({'jwt_secret':secret}),timeout=15)
    if c.ca_file:
        ca=Path(c.ca_file).read_text()
        if 'PRIVATE KEY' in ca:
            raise ValueError('Guest CA trust input must not contain a private key')
        stage_ca=r'''import os,stat,sys
from pathlib import Path
os.umask(0o077);existing=sys.argv[1]=='existing';data=sys.stdin.read(1048577);assert 0<len(data)<=1048576
p=Path('/var/lib/cloud-installer/office/nextcloud-ca.pem')
if p.exists() or p.is_symlink():
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o644 and p.read_text()==data
else:
 assert not existing
 with p.open('x') as f:
  os.fchmod(f.fileno(),0o644);f.write(data);f.flush();os.fsync(f.fileno())
'''
        vm.run_native_guest(d,('python3','-c',_guest_python(stage_ca),'existing' if require_existing else 'initial'),input=ca,timeout=15)
    reference=d.versions['office_runtime']['container']['reference']
    if latest:
        image=_latest_container_image(d,selected,require_existing=require_existing)
        observed=_latest_container_receipt(d,selected)
    else:
        image=_guest_json(d,('docker','image','inspect',reference),optional=not require_existing)
        if image is None:
            vm.run_native_guest(d,('docker','pull','--quiet',reference),timeout=900)
            image=_guest_json(d,('docker','image','inspect',reference))
    image_id=image.get('Id')
    if (not isinstance(image_id,str) or not re.fullmatch(r'sha256:[a-f0-9]{64}',image_id)
            or (not latest and reference not in image.get('RepoDigests',[])) or image.get('Architecture')!='amd64'
            or image.get('Os')!='linux' or image.get('Config',{}).get('Entrypoint')!=['/entrypoint.sh']):
        raise ValueError('Pulled Euro-Office image does not match the locked standalone image')
    for volume,value in volumes.items():
        if value is None:
            vm.run_native_guest(d,('docker','volume','create','--label','org.cloud-installer.instance='+c.instance,
                               '--label','org.cloud-installer.config-sha256='+config_digest(c),volume),timeout=30)
            created=_guest_json(d,('docker','volume','inspect',volume))
            if (created.get('Name')!=volume or created.get('Driver')!='local'
                    or created.get('Labels')!=labels or created.get('Options') not in (None,{})):
                raise ValueError('Docker volume creation did not preserve selected ownership')
    if previous is None:
        if latest:
            observed['creation_started']=True;atomic_json(intent,observed)
        vm.run_native_guest(d,('docker','create',*selected['args'][3:-1],image_id if latest else reference),timeout=60)
    # Verify the image's actual script before allowing its first start. Retain the
    # copied public script privately as source evidence, not an executed worker.
    hash_script=r'''import hashlib,os,stat,subprocess,sys,tempfile
from pathlib import Path
root=Path('/var/lib/cloud-installer/office')
fd,pending=tempfile.mkstemp(prefix='entrypoint-check-',dir=root);os.close(fd)
subprocess.run(__LOCAL_DOCKER__+['cp',sys.argv[1]+':/entrypoint.sh',pending],check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
p=Path(pending);s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and 0<s.st_size<=65536
p.chmod(0o600);digest=hashlib.sha256(p.read_bytes()).hexdigest()
if not sys.argv[2] or digest==sys.argv[2]:
 proof=root/'eurooffice-image-entrypoint.sh'
 if not os.path.lexists(proof):os.link(p,proof)
 else:
  s=proof.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and s.st_mode & 0o077==0 and hashlib.sha256(proof.read_bytes()).hexdigest()==digest
 os.unlink(p) # Only the new verified temporary copy, never retained data/evidence.
print(digest)
'''.replace('__LOCAL_DOCKER__',repr(list(_LOCAL_DOCKER)))
    expected_sha256=observed['source_sha256'] if latest else selected['entrypoint_sha256']
    if latest and require_existing and expected_sha256 is None:
        raise ValueError('Completed Euro-Office source identity is missing; no reconstruction permitted')
    checked=vm.run_native_guest(d,('python3','-c',_guest_python(hash_script),name,expected_sha256 or ''),timeout=30)
    actual_sha256=checked.stdout.strip()
    if (not re.fullmatch(r'[a-f0-9]{64}',actual_sha256)
            or (expected_sha256 is not None and actual_sha256!=expected_sha256)):
        raise ValueError('Euro-Office entrypoint differs from reviewed source; no start or replacement attempted')
    if latest and expected_sha256 is None:
        observed['source_sha256']=actual_sha256
        atomic_json(intent,observed)
    record=_guest_json(d,('docker','container','inspect',name))
    _check_euro_container(record,c,d.versions,selected,image_id,image_environment=image.get('Config',{}).get('Env',[]))
    if record['State']['Status']!='running':
        vm.run_native_guest(d,('docker','start',name),timeout=30)
    record=_guest_json(d,('docker','container','inspect',name))
    _check_euro_container(record,c,d.versions,selected,image_id,image_environment=image.get('Config',{}).get('Env',[]))
    if record['State']['Status']!='running': raise RuntimeError('Euro-Office container did not remain running')
    return {'container':name,'image':reference,'state':'running','health_verified':False,'editing_verified':False}


def verify_eurooffice_container(deployment):
    """Read-only selected runtime checks: no pull/create/start/config/trust repair."""
    from .state import private_json, config_digest
    d,c=deployment,deployment.config
    d.registry._require_lock()
    selected=eurooffice_container_arguments(c,d.versions)
    latest=d.versions['office_runtime'].get('selection')=='latest'
    intent=d.state/'eurooffice-container.json'
    _key_file_identity(intent,limit=65536)
    observed=_latest_container_receipt(d,selected) if latest else None
    if latest and not observed['creation_started']:
        raise ValueError('Euro-Office container creation identity is incomplete; verify never adopts it')
    if not latest and private_json(intent)!=selected:
        raise ValueError('Euro-Office verification requires the original container selection')
    reference=d.versions['office_runtime']['container']['reference']
    image=(_latest_container_image(d,selected,require_existing=True,read_only=True) if latest
           else _guest_json(d,('docker','image','inspect',reference),read_only=True))
    image_id=image.get('Id')
    if ((not latest and reference not in image.get('RepoDigests',[])) or image.get('Architecture')!='amd64'
            or image.get('Os')!='linux' or image.get('Config',{}).get('Entrypoint')!=['/entrypoint.sh']):
        raise ValueError('Retained Euro-Office image identity differs; verify never pulls/replaces it')
    name=c.instance+'office'
    record=_guest_json(d,('docker','container','inspect',name),read_only=True)
    _check_euro_container(record,c,d.versions,selected,image_id,image_environment=image.get('Config',{}).get('Env',[]))
    if record['State']['Status']!='running':
        raise ValueError('Euro-Office container is not running; verify never starts it')
    for volume in selected['volumes']:
        value=_guest_json(d,('docker','volume','inspect',volume),read_only=True)
        labels={'org.cloud-installer.instance':c.instance,'org.cloud-installer.config-sha256':config_digest(c)}
        if (value.get('Name')!=volume or value.get('Driver')!='local' or value.get('Labels')!=labels
                or value.get('Options') not in (None,{})):
            raise ValueError('Euro-Office volume ownership changed; verification never adopts it')
    result=vm.run_native_guest(d,('docker','exec',name,'sha256sum','/entrypoint.sh'),timeout=15,read_only=True)
    fields=result.stdout.split()
    expected_sha256=observed['source_sha256'] if latest else selected['entrypoint_sha256']
    if expected_sha256 is None or fields!=[expected_sha256,'/entrypoint.sh']:
        raise ValueError('Running Euro-Office entrypoint differs from its selected source')
    return {'container':name,'image':reference,'state':'running','entrypoint_sha256':expected_sha256}


class OfficeContainerHandler(NamedTuple):
    install: Callable
    verify: Callable


def office_container_handler(config):
    """Select the local workload hooks, not Nextcloud or endpoint checks."""
    kind=selected_vm_workload(config.backend)['workload']
    if kind=='eurooffice':
        return OfficeContainerHandler(install_eurooffice_container,verify_eurooffice_container)
    if kind=='collabora':
        return OfficeContainerHandler(install_collabora_container,verify_collabora_container)
    raise ValueError('No office container selected')
