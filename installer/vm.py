"""Shared Alpine VM provisioning, ownership, boot and guest transport.

Evidence: vm-bhyve v1.7.5 sample-templates/config.sample and cloud-init 26.1
cc_ssh, DataSourceNoCloud, and net/network_state.py. Limine describes the image,
not a boot-success guarantee. Rendering never authenticates image bytes.
No import-time probes, image acquisition/disk creation or implicit startup occurs.
Explicit creation/start/stop/datastore withdrawal requires journal-bound storage
identity and the existing global host lock; fresh VM deployment is implemented.
Renderers remain pure. Native key generation/verification is explicit through the
existing Runner, never a private-key parser or an SSH management framework.
Seed files, ISO and cached user-data remain private secrets. Historical
``unaccepted``/``candidate`` function names are retained APIs, not availability
gates. Adapter availability is not native acceptance evidence: dated C8/C11 runs
cover their artifacts, not every later candidate (see docs/fresh-install-profiles.md).
"""

import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import shlex
import stat
import time
import uuid
from pathlib import Path, PurePosixPath

from .config import PRIVATE_RANGES
from .operations import _public_key as _normalize_public_key

VM_RC_CONFIG = Path('/etc/rc.conf.d/vm')
VM_RC_DIRECTORY = Path('/usr/local/etc/rc.d')
VM_COMMAND = ('/usr/bin/env', 'rc_force=YES', '/usr/local/sbin/vm')
VM_BOOT_PHASE = {"office": "Alpine VM boot", "harp": "HaRP VM boot"}
VM_RESTART_PHASE = {"office": "office VM restart persistence", "harp": "HaRP VM restart persistence"}
GUEST_NETWORK_LIMIT = 256  # Immutable bootstrap.sh managed_networks wire.
_LOCAL_DOCKER = ('/usr/bin/env','-i','PATH=/sbin:/bin:/usr/sbin:/usr/bin','HOME=/root',
                 '/usr/bin/docker','--host=unix:///var/run/docker.sock')
def validate_unaccepted_image_candidate(image):
    """Return a detached public identity; checksum authority belongs to later policy.

    Only this firmware/bootstrap variant is understood. Branch, release/revision
    and checksum come from the caller, not module constants. Syntax is neither policy
    approval nor signature verification; no defaults are invented.
    """
    from .versions import validate_guest_image
    return validate_guest_image(image)


def candidate_vm_names(instance):
    """Dedicated office VM and manual-switch names, not resource ownership proof."""
    if not isinstance(instance, str) or not re.fullmatch(r"[a-z][a-z0-9]{0,7}", instance):
        raise ValueError("Invalid VM instance identifier")
    return {"vm": f"{instance}office", "switch": f"{instance}office"}


def _positive_integer(value):
    if type(value) is not int or value <= 0:
        raise ValueError("VM CPU, memory and disk sizes must be explicit positive integers")
    return value


def _mac(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value):
        raise ValueError("Expected a lowercase unicast MAC address")
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
        raise ValueError("Expected a nonzero unicast MAC address")
    return value


def render_unaccepted_vm_config(instance, *, cpus, memory_mb, disk_gib, mac, role="office"):
    """vm-bhyve create-template text; disk0_size is a creation hint, not a resize.

    disk0_dev=file means raw disk0.img, not the acquired qcow2. The switch must
    separately be attached manually to an owned private bridge. No tested sizing
    minimum, boot success, serial output or disk growth is asserted. vm-bhyve1.7.5
    generates a MAC during create even when the template supplies one: finalize
    or inspect the owned VM configuration before binding NoCloud to its actual MAC.
    """
    names = _vm_names(instance, role)
    values = {"loader": "uefi", "cpu": _positive_integer(cpus),
              "memory": f"{_positive_integer(memory_mb)}M", "comports": "com1",
              "disk0_type": "virtio-blk", "disk0_dev": "file", "disk0_name": "disk0.img",
              "disk0_size": f"{_positive_integer(disk_gib)}G", "network0_type": "virtio-net",
              "network0_switch": names["switch"], "network0_mac": _mac(mac)}
    return "".join(f'{key}="{value}"\n' for key, value in values.items())


def _private_ipv4(value):
    try:
        address = ipaddress.IPv4Address(value) if isinstance(value, str) else None
        if address is None or not any(address in network for network in PRIVATE_RANGES):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("Expected an RFC1918 IPv4 address") from None
    return str(address)


def render_unaccepted_network_config(*, address, gateway, dns, mac):
    """NoCloud network-config v1 for Alpine's ENI renderer, one expected MAC."""
    try:
        interface = ipaddress.IPv4Interface(address) if isinstance(address, str) and "/" in address else None
        if interface is None or interface.network.prefixlen > 30:
            raise ValueError
        _private_ipv4(str(interface.ip))
        if not any(interface.network.subnet_of(network) for network in PRIVATE_RANGES):
            raise ValueError
        gateway_ip = ipaddress.IPv4Address(_private_ipv4(gateway))
        if (interface.ip in (interface.network.network_address, interface.network.broadcast_address)
                or gateway_ip not in interface.network or gateway_ip == interface.ip
                or gateway_ip in (interface.network.network_address, interface.network.broadcast_address)):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("Expected distinct private guest and gateway hosts on one IPv4 subnet") from None
    if not isinstance(dns, (tuple, list)) or not dns:
        raise ValueError("Explicit IPv4 DNS resolvers are required")
    try:
        resolvers = []
        for value in dns:
            resolver = ipaddress.IPv4Address(value) if isinstance(value, str) else None
            if resolver is None or resolver.is_multicast or resolver.is_unspecified or resolver.is_loopback or resolver.is_link_local or resolver.is_reserved:
                raise ValueError
            resolvers.append(str(resolver))
    except (ValueError, TypeError):
        raise ValueError("Invalid IPv4 DNS resolver") from None
    return _json({"version": 1, "config": [
        {"type": "physical", "name": "eth0", "mac_address": _mac(mac), "subnets": [
            {"type": "static", "address": str(interface), "gateway": str(gateway_ip)}]},
        {"type": "nameserver", "address": resolvers}]})


def _json(value):
    return json.dumps(value, sort_keys=True, indent=2) + "\n"


def _public_key(value):
    """Reuse public normalization; bound the one ed25519 wire shape we render."""
    try:
        if not isinstance(value, str) or len(value) > 1024 or "\n" in value or "\r" in value:
            raise ValueError
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError
        normalized = _normalize_public_key(value).rstrip("\n")
        fields = normalized.split(" ")
        blob = base64.b64decode(fields[1], validate=True)
        if (fields[0] != "ssh-ed25519" or len(blob) != 51
                or blob[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"):
            raise ValueError
        if base64.b64encode(blob).decode("ascii") != fields[1]:
            raise ValueError
    except (ValueError, TypeError, binascii.Error):
        raise ValueError("Invalid OpenSSH ed25519 public key") from None
    return normalized


def check_candidate_host_private_key_envelope(private_key):
    """Bound a PEM envelope only; NOT a private-key or key-pair validator.

    The caller must previously generate and verify the ed25519 pair using trusted
    native OpenSSH tools. This pure renderer does not parse private key internals,
    check encryption/type, derive public keys, or execute ssh-keygen. Use the
    explicit native helper before rendering rather than relying on this envelope.
    """
    try:
        if not isinstance(private_key, str) or len(private_key) > 4096:
            raise ValueError
        lines = private_key.splitlines()
        if (len(lines) < 3 or lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----"
                or lines[-1] != "-----END OPENSSH PRIVATE KEY-----"):
            raise ValueError
        if not all(re.fullmatch(r"[A-Za-z0-9+/=]{1,128}", line) for line in lines[1:-1]):
            raise ValueError
        if not base64.b64decode("".join(lines[1:-1]), validate=True):
            raise ValueError
    except (ValueError, TypeError, binascii.Error):
        raise ValueError("Invalid OpenSSH private host key envelope") from None


def _hostname(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", value):
        raise ValueError("Expected a lowercase DNS guest hostname")
    if re.fullmatch(r"[0-9.]+", value):
        raise ValueError("Guest hostname must not be an IP address")
    return value


def render_unaccepted_nocloud_seed(instance, *, hostname, timezone, admin_public_key,
                                    host_private_key, host_public_key, address, gateway, dns, mac, role="office"):
    """Return private seed filename/text pairs; no arbitrary overlay or app secrets.

    JSON is YAML-compatible. Only the SSH host private key is secret input. No
    metadata HTTP server, remote seed URL, package install, or startup commands.
    PRECONDITION: the supplied ed25519 host pair was generated and verified using
    trusted native OpenSSH; this function checks only public shape/PEM envelope.
    The datasource restriction is persistent configuration, not proof of which
    datasource the pristine image selected before consuming this first seed.
    """
    names = _vm_names(instance, role)
    hostname = _hostname(hostname)
    # Syntax validation only; availability in the guest's tzdata is a native check.
    if not isinstance(timezone, str) or not re.fullmatch(
            r"(?:UTC|[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z][A-Za-z0-9_+-]*){1,2})", timezone):
        raise ValueError("Expected a timezone identifier")
    admin = _public_key(admin_public_key)
    host = _public_key(host_public_key)
    check_candidate_host_private_key_envelope(host_private_key)
    network = render_unaccepted_network_config(address=address, gateway=gateway, dns=dns, mac=mac)
    config = {"hostname": hostname.split(".")[0], "fqdn": hostname,
              "manage_etc_hosts": True, "timezone": timezone, "disable_root": False,
              # Alpine passwd -l creates a !-locked account, which non-PAM
              # OpenSSH rejects before public-key authentication. '*' is an
              # unusable password hash without that account-lock marker.
              "ssh_pwauth": False, "users": [{"name": "root", "lock_passwd": False,
                                               "hashed_passwd": "*",
                                                "ssh_authorized_keys": [admin]}],
              # Explicit ssh_keys suppresses generation. An empty
              # ssh_genkeytypes array is rejected by cloud-init26.1's schema.
              "ssh_deletekeys": True,
              "ssh_keys": {"ed25519_private": host_private_key, "ed25519_public": host},
              "ssh_publish_hostkeys": {"enabled": False}, "ssh_quiet_keygen": True,
              "ssh": {"emit_keys_to_console": False}, "disable_ec2_metadata": True,
              "write_files": [
                   {"path": f"/etc/cloud/cloud.cfg.d/99-{role}-local.cfg", "owner": "root:root",
                   "permissions": "0600", "content": _json({"datasource_list": ["NoCloud"]})},
                  {"path": "/etc/ssh/sshd_config", "owner": "root:root", "permissions": "0600",
                   "content": "HostKey /etc/ssh/ssh_host_ed25519_key\n"
                   "PermitRootLogin prohibit-password\nPubkeyAuthentication yes\n"
                   "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                   "PermitEmptyPasswords no\nAllowUsers root\nAllowAgentForwarding no\n"
                    "AllowTcpForwarding no\nX11Forwarding no\n"},
                   # The reviewed Alpine image has no resolvconf executor. ENI's
                   # dns-nameservers on loopback alone leaves resolv.conf absent.
                   # Write the same validated resolver selection before APK/TLS.
                   {"path": "/etc/resolv.conf", "owner": "root:root", "permissions": "0644",
                    "content": "".join("nameserver " + str(ipaddress.IPv4Address(value)) + "\n" for value in dns)}]}
    return {"user-data": "#cloud-config\n" + _json(config),
            "meta-data": _json({"instance-id": names["vm"], "local-hostname": hostname,
                                "dsmode": "local"}), "network-config": network}


def render_candidate_known_hosts(address, host_public_key):
    """Pin the supplied host key to the private guest IP, never TOFU/keyscan."""
    address = _private_ipv4(address)
    public = _public_key(host_public_key)
    return f"{address} {public}\n"


def _absolute_path(value):
    if (not isinstance(value, str) or not value.startswith("/")
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or ".." in PurePosixPath(value).parts or value == "/"):
        raise ValueError("SSH trust and identity files require explicit absolute paths")
    return value


def candidate_ssh_arguments(address, *, known_hosts_path, identity_path):
    """SSH argv only (no execution); paths must already have private ownership.

    Isolate user/global SSH configuration and forbid password fallback, host key
    replacement, agent forwarding and inherited forwarding. No public port map.
    """
    address = _private_ipv4(address)
    known_hosts_path = _absolute_path(known_hosts_path)
    identity_path = _absolute_path(identity_path)
    return ["ssh", "-F", "/dev/null", "-i", identity_path, "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", f"UserKnownHostsFile={known_hosts_path}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no", "-o", "ForwardAgent=no",
             "-o", "ClearAllForwardings=yes", f"root@{address}"]


def _key_file_identity(path, *, limit=4096):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_nlink != 1 or not 0 < info.st_size <= limit):
        raise ValueError("Unsafe private VM key file")
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def native_key_pair(runner, directory, role):
    """Generate once in caller-owned private state, or verify an existing pair.

    Caller holds the existing host operation lock and binds this directory to its
    instance/install journal. Partial/changed files are retained and refused, never
    overwritten. Keys and command diagnostics never enter argv or public errors.
    FreeBSD's ssh-keygen -y includes a comment; compare canonical public fields.
    """
    if role not in ("admin", "host"):
        raise ValueError("VM key role must be admin or host")
    directory = Path(_absolute_path(str(directory)))
    try:
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or directory.resolve(strict=True) != directory):
            raise ValueError
        private, public = directory / (role + "_ed25519"), directory / (role + "_ed25519.pub")
        private_exists = private.exists() or private.is_symlink()
        public_exists = public.exists() or public.is_symlink()
        if private_exists != public_exists:
            raise ValueError
        if not private_exists:
            runner.run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private),
                       input="", hide_output=True, timeout=15)
            # OpenSSH writes a public-readable .pub file; the containing state
            # directory was already private. Tighten only this newly created file.
            new = public.lstat()
            if not stat.S_ISREG(new.st_mode) or new.st_uid != os.geteuid() or new.st_nlink != 1:
                raise ValueError
            public.chmod(0o600)
        before = (_key_file_identity(private), _key_file_identity(public))
        expected = _public_key(public.read_text().strip())
        check_candidate_host_private_key_envelope(private.read_text())
        result = runner.run("/usr/bin/ssh-keygen", "-y", "-f", str(private),
                            input="", hide_output=True, timeout=15)
        if result.returncode != 0 or _public_key(result.stdout.strip()) != expected:
            raise ValueError
        if before != (_key_file_identity(private), _key_file_identity(public)):
            raise ValueError
        return {"private_path": str(private), "public_path": str(public), "public_key": expected}
    except (OSError, ValueError, RuntimeError, TypeError, UnicodeError):
        raise ValueError("VM key generation/verification failed; retain private state for inspection") from None


def _vm_names(instance, role):
    if role not in ("office", "harp"):
        raise ValueError("Unsupported private VM role")
    names = candidate_vm_names(instance)
    if role == "harp":
        return {"vm": f"{instance}hp", "switch": f"{instance}hp"}
    return names


def vm_workload_kind(config, *, role="office"):
    """Active integration slot; version policy selects its workload recipe."""
    from .versions import VM_BACKENDS

    if role == "office":
        return config.backend if config.backend in VM_BACKENDS else None
    if role == "harp":
        return role if getattr(config, "has_harp", False) else None
    raise ValueError("Unsupported private VM role")


def selected_vm_roles(config):
    """Physical VM slots in their established provisioning order."""
    return tuple(role for role in ("office", "harp") if vm_workload_kind(config, role=role))


def _require_vm_role(config, role):
    selected = vm_workload_kind(config, role=role)
    if role == "harp":
        if not selected or config.harp_vm != _vm_names(config.instance, role)["vm"]:
            raise ValueError("This profile has no matching HaRP VM")
    elif not selected:
        raise ValueError("This profile has no office VM")
    return selected


def _vm_settings(config, role):
    _require_vm_role(config, role)
    if role == "harp":
        return (config.harp_vcpus, config.harp_memory_mb, config.harp_disk_gib,
                config.harp_ip, config.harp_host_ip, config.harp_bridge)
    return (config.office_vm_cpus, config.office_memory_mb, config.office_vm_disk_gib,
            config.onlyoffice_ip, config.onlyoffice_gateway, config.onlyoffice_bridge)


def _vm_phase_path(deployment, name, role):
    if role not in ("office", "harp"):
        raise ValueError("Unsupported private VM role")
    return deployment.state / (name if role == "office" else "harp-" + name)


def _vm_image(deployment, role):
    return validate_unaccepted_image_candidate(deployment.versions[role + "_runtime"]["guest_image"])


def prepare_guest_image(deployment, *, role="office"):
    """Reconcile sealed creation before acquiring the selected image."""
    from .state import private_json

    d = deployment
    if role == "harp":
        d.registry._require_lock()
    paths = vm_paths(d.config, role=role)
    receipt = d.state / (paths["name"] + ".creating.json")
    if receipt.exists() or receipt.is_symlink():
        if role == "harp":
            _key_file_identity(receipt, limit=65536)
        value = private_json(receipt)
        if isinstance(value, dict) and "vm_config_sha256" in value:
            native_vm_identity(d, role=role)
            return None
    root = Path(paths["root"])
    if root.exists() or root.is_symlink():
        if role == "harp":
            raise ValueError("Uncertain partial HaRP VM creation; inspect retained disk before continuation")
        raise ValueError("Uncertain partial VM creation requires inspection before host mutations")
    return acquire_guest_image(d, role=role)


def vm_paths(config, *, role="office"):
    """Fixed per-instance data and shared manager namespace, never an adoption."""
    config.validate()
    names = _vm_names(config.instance, role)
    _require_vm_role(config, role)
    mount = Path(config.mount_root) / (role + "-vm")
    root = mount / names["vm"]
    return dict(name=names["vm"], datastore=names["vm"], switch=names["switch"],
                dataset=config.dataset_root + "/" + role + "-vm", mountpoint=str(mount),
                root=str(root), disk=str(root / "disk0.img"), config=str(root / (names["vm"] + ".conf")),
                manager_dataset=config.pool + "/cloud-installer/vm",
                manager_root=str(Path(config.bastille_root).parent / "vm"))


def _vm_output(runner, *args, deadline=None):
    timeout = 10 if deadline is None else min(10, deadline - time.monotonic())
    if timeout <= 0:
        raise RuntimeError("Owned VM operation deadline expired")
    command = (*VM_COMMAND, *args[1:]) if args[0] == 'vm' else args
    result = runner.run(*command, hide_output=True, timeout=timeout)
    if result.returncode != 0 or not isinstance(result.stdout, str):
        raise ValueError("VM inspection command did not complete")
    return result.stdout.strip()


def _vm_rc_context(runner, *, deadline=None):
    return tuple(Path(value) for value in
                 _vm_output(runner,'sysrc','-n','local_startup',deadline=deadline).split())


def _vm_rc_text(paths):
    return 'vm_dir="'+paths['manager_root']+'"\n'


def _vm_rc_value(runner, key, *, deadline=None):
    timeout = 10 if deadline is None else min(10, deadline - time.monotonic())
    if timeout <= 0:
        raise RuntimeError("Owned VM operation deadline expired")
    result = runner.run('sysrc', '-s', 'vm', '-n', key, check=False, hide_output=True, timeout=timeout)
    if result.returncode not in (0, 1) or not isinstance(result.stdout, str):
        raise ValueError("Could not inspect effective vm-bhyve service settings")
    return result.stdout.strip() if result.returncode == 0 else ""


def _vm_manager_root(runner, *, deadline=None):
    setting = _vm_rc_value(runner, 'vm_dir', deadline=deadline)
    if not setting:
        return None
    if setting.startswith('zfs:'):
        dataset = setting.removeprefix('zfs:')
        if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_./:%-]*', dataset):
            raise ValueError('Invalid vm-bhyve default ZFS dataset')
        if _vm_output(runner,'zfs','get','-Hp','-o','value','mounted',dataset,deadline=deadline) != 'yes':
            raise ValueError('The vm-bhyve default ZFS dataset is not mounted')
        setting = _vm_output(runner,'zfs','get','-Hp','-o','value','mountpoint',dataset,deadline=deadline)
    return Path(_absolute_path(setting)).resolve(strict=True)


def _require_exclusive_vm_boot(runner, name, *, autostart=False):
    # Refuse a competing selection even if vm_enable is currently off. This
    # list belongs to the administrator and can outlive that service setting.
    if autostart or name in _vm_rc_value(runner, 'vm_list').split():
        raise ValueError(f'vm-bhyve autostart selects {name}; remove it from the administrator vm_list')


def _check_vm_manager_files(manager):
    # Ordinary vm commands otherwise mkdir/touch or migrate missing files.
    # Leave an incomplete administrator manager for its administrator to initialize.
    from .operations import _directories
    owners = {0, os.geteuid()}
    for name in ('.config', '.templates', '.iso', '.img'):
        _directories(manager / name, owners=owners)
    for name in ('null.iso', 'system.conf'):
        path = manager / '.config' / name
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in owners
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise ValueError('Unsafe vm-bhyve manager file: ' + str(path))


def _check_vm_manager_setup(runner):
    manager = _vm_manager_root(runner)
    if manager is not None:
        _check_vm_manager_files(manager)
    elif (VM_RC_CONFIG.exists() or VM_RC_CONFIG.is_symlink()
          or _vm_rc_value(runner, 'vm_enable').upper() in ('YES', 'TRUE', 'ON', '1')):
        raise ValueError('Set a valid vm_dir in the existing vm-bhyve service configuration')
    return manager


def _vm_list(text, *, name=None, datastore=None):
    lines = text.splitlines()
    if not lines or lines[0].split() != ["NAME", "DATASTORE", "LOADER", "CPU", "MEMORY", "VNC", "AUTO", "STATE"]:
        raise ValueError("Unsupported vm-bhyve list format")
    result = {}
    for line in lines[1:]:
        fields = line.split()
        # Unrelated guest states (and even duplicate foreign names) do not
        # affect resolution of our name or exclusive use of our datastore.
        if name is not None and len(fields) >= 2 and fields[0] != name and fields[1] != datastore:
            continue
        if len(fields) < 8 or fields[0] in result:
            raise ValueError("Ambiguous VM manager inventory")
        index = 7
        if fields[6] == "Yes":
            if not re.fullmatch(r"\[[1-9][0-9]*\]", fields[7]):
                raise ValueError("Unsupported VM autostart inventory")
            index = 8
        elif fields[6] != "No":
            raise ValueError("Unsupported VM autostart inventory")
        state = " ".join(fields[index:])
        if not re.fullmatch(r"Stopped|Suspended|(?:Running|Bootloader) \([1-9][0-9]*\)|Locked \([^()]+\)", state):
            raise ValueError("Unsupported VM runtime state")
        result[fields[0]] = dict(datastore=fields[1], loader=fields[2], cpu=fields[3],
                                 memory=fields[4], vnc=fields[5], state=state, autostart=fields[6] == "Yes")
    return result


def _vm_datastores(text):
    lines = text.splitlines()
    if not lines or lines[0].split() != ["NAME", "TYPE", "PATH", "ZFS", "DATASET"]:
        raise ValueError("Unsupported VM datastore inventory")
    result = {}
    for line in lines[1:]:
        fields = line.split(None, 2)
        if len(fields) != 3 or fields[0] in result:
            raise ValueError("Ambiguous VM datastore inventory")
        directory, _, dataset = fields[2].rpartition(" ")
        result[fields[0]] = (fields[1], directory.rstrip(), dataset)
    return result


def _vm_seed_digest(directory):
    digest = hashlib.sha256()
    for name in ('meta-data','user-data','network-config'):
        path = directory/name
        before = _key_file_identity(path,limit=65536)
        data = path.read_bytes()
        if before != _key_file_identity(path,limit=65536):
            raise ValueError('Private VM seed changed during inspection')
        digest.update(name.encode()+b'\0'+data+b'\0')
    return digest.hexdigest()


def _require_vm_dataset_properties(runner, dataset, mountpoint, instance, *, deadline=None):
    for prop, expected in (("type", "filesystem"), ("mountpoint", mountpoint), ("mounted", "yes"),
                           ("org.cloud-installer:owner", "cloud-installer"),
                           ("org.cloud-installer:instance", instance)):
        if _vm_output(runner, "zfs", "get", "-H", "-o", "value", prop, dataset, deadline=deadline) != expected:
            raise ValueError("VM dataset ownership or mount properties changed")


def _vm_storage(deployment, deadline=None, *, role="office"):
    """Match an existing journal-bound creation reservation to actual storage."""
    from .state import config_digest, private_json
    d, c = deployment, deployment.config
    paths = vm_paths(c, role=role)
    cpus, _, disk_gib, *_ = _vm_settings(c, role)
    if cpus < 1 or disk_gib < 1:
        raise ValueError("VM operations require explicit CPU and disk selection")
    reservation = d.state / (paths["name"] + ".creating.json")
    _key_file_identity(reservation, limit=65536)
    record = private_json(reservation)
    fields = {"schema_version", "name", "root", "config_sha256", "versions_sha256", "uuid",
              "dataset_guid", "disk_inode", "vm_config_sha256", "seed_sha256", "seed_iso_sha256"}
    lock = d.registry.evidence_path(c.instance, "versions.json")
    lock_before = _key_file_identity(lock, limit=16 * 1024**2)
    lock_digest = hashlib.sha256(lock.read_bytes()).hexdigest()
    if lock_before != _key_file_identity(lock, limit=16 * 1024**2):
        raise ValueError("VM version lock changed during inspection")
    if (not isinstance(record, dict) or set(record) != fields or type(record["schema_version"]) is not int
            or record["schema_version"] != 1 or record["name"] != paths["name"] or record["root"] != paths["root"]
            or record["config_sha256"] != config_digest(c)
            or record["versions_sha256"] != lock_digest
            or not isinstance(record["vm_config_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", record["vm_config_sha256"])
            or type(record["disk_inode"]) is not int or record["disk_inode"] < 1
            or not isinstance(record["dataset_guid"], str) or not record["dataset_guid"].isdigit()
            or not 0 < len(record["dataset_guid"]) <= 20 or int(record["dataset_guid"]) < 1
            or not isinstance(record["uuid"], str) or str(uuid.UUID(record["uuid"])) != record["uuid"]
            or uuid.UUID(record["uuid"]).int == 0):
        raise ValueError("VM creation reservation/configuration binding changed")
    def out(*args): return _vm_output(d.runner, *args, deadline=deadline)
    _require_vm_dataset_properties(d.runner, paths["manager_dataset"], paths["manager_root"], "shared", deadline=deadline)
    _require_vm_dataset_properties(d.runner, paths["dataset"], paths["mountpoint"], c.instance, deadline=deadline)
    if out("zfs", "get", "-Hp", "-o", "value", "guid", paths["dataset"]) != record["dataset_guid"]:
        raise ValueError("VM dataset GUID changed")
    mounts = [row.split() for row in out("mount", "-p").splitlines()]
    for name in ("manager_root", "mountpoint", "root"):
        path = Path(paths[name])
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or path.resolve(strict=True) != path):
            raise ValueError("VM paths are not private owned directories")
    for key, dataset in (("manager_root", paths["manager_dataset"]), ("mountpoint", paths["dataset"]),
                         ("root", paths["dataset"]), ("disk", paths["dataset"]), ("config", paths["dataset"])):
        covering = [row for row in mounts if len(row) == 6 and Path(paths[key]).is_relative_to(row[1])]
        if not covering or max(covering, key=lambda row: len(Path(row[1]).parts))[0] != dataset:
            raise ValueError("VM covering mount differs from its owned dataset")
    disk = Path(paths["disk"])
    info = disk.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or info.st_nlink != 1 or info.st_ino != record["disk_inode"]
            or info.st_size != disk_gib * 1024**3):
            raise ValueError("VM disk identity/capacity changed")
    disk_mount = out("df", "-P", paths["disk"]).splitlines()
    if (len(disk_mount) != 2 or len(disk_mount[1].split()) != 6
            or disk_mount[1].split()[0] != paths["dataset"]
            or disk_mount[1].split()[-1] != paths["mountpoint"]):
        raise ValueError("VM disk is not on its actual owned covering mount")
    cfg = Path(paths["config"])
    before = _key_file_identity(cfg)
    if hashlib.sha256(cfg.read_bytes()).hexdigest() != record["vm_config_sha256"]:
        raise ValueError("VM configuration changed after finalization")
    if out("sysrc", "-nqf", str(cfg), "uuid") != record["uuid"] or before != _key_file_identity(cfg):
        raise ValueError("VM configuration UUID/identity changed")
    if (_vm_seed_digest(Path(paths['root'])/'.cloud-init') != record['seed_sha256']
             or _vm_seed_digest(_vm_phase_path(d,'vm-seed',role)) != record['seed_sha256']):
        raise ValueError('Private VM seed does not match its creation reservation')
    iso = Path(paths['root'])/'seed.iso'
    before = _key_file_identity(iso,limit=16*1024**2)
    if (hashlib.sha256(iso.read_bytes()).hexdigest() != record['seed_iso_sha256']
            or before != _key_file_identity(iso,limit=16*1024**2)):
        raise ValueError('Private VM seed ISO identity changed')
    return paths, record


def _vm_manager_package_identity(deployment, *, deadline=None):
    """Current root identity only; retained artifacts keep their exact pkg lock."""
    from .package_policy import repository_current
    d = deployment
    selected = d.versions
    name = selected["roles"]["vm_manager"]
    if repository_current(selected):
        from .service_runtime import inspect_package_requirements
        if not hasattr(d, "pkg"):
            # Host bridge inspection supplies a read-only context, not a full
            # Deployment. Reuse its native command wrapper without reading keys,
            # initializing state or creating a second package-query contract.
            from .deploy import Deployment
            inspection = Deployment(d.config, {}, d.runner, registry=d.registry)
            inspection._versions = selected
        else:
            inspection = d
        inspection_deadline = time.monotonic() + 10
        if deadline is not None:
            inspection_deadline = min(inspection_deadline, deadline)
        inspect_package_requirements(inspection, "host", names=[name], deadline=inspection_deadline)
    else:
        package = selected["packages"]["host"][name]
        if _vm_output(d.runner, "pkg", "query", "%v|%o", package["name"], deadline=deadline) != package["version"] + "|" + package["origin"]:
            raise ValueError("VM manager differs from selected package lock")


def _vm_manager_identity(deployment, paths, *, deadline=None):
    _vm_manager_package_identity(deployment, deadline=deadline)
    manager = _vm_manager_root(deployment.runner, deadline=deadline)
    if manager is None:
        raise ValueError('No effective vm-bhyve manager is configured')
    _check_vm_manager_files(manager)
    return manager


def _manager_datastores(runner, manager, *, deadline=None):
    stores = _vm_datastores(_vm_output(runner, 'vm', 'datastore', 'list', deadline=deadline))
    if 'default' not in stores or Path(stores['default'][1]).resolve() != manager:
        raise ValueError('vm-bhyve resolved a different default manager directory')
    return stores


def _vm_manager_setting(runner, manager, key):
    result = runner.run('sysrc', '-nqf', str(manager / '.config/system.conf'), key,
                        check=False, hide_output=True, timeout=10)
    if result.returncode not in (0, 1) or not isinstance(result.stdout, str):
        raise ValueError('Could not inspect vm-bhyve manager setting: ' + key)
    return result.stdout.strip() if result.returncode == 0 else ""


def _check_vm_store_paths(stores, paths):
    mount = Path(paths['mountpoint'])
    for name, (_, directory, _) in stores.items():
        if not directory:
            continue  # Unmounted foreign ZFS datastore cannot resolve a live path.
        path = Path(_absolute_path(directory)).resolve()
        if name != paths['datastore'] and (path == mount or mount in path.parents):
            raise ValueError('Another VM datastore overlaps the selected VM storage')


def _vm_runtime_pids(runner, name, *, deadline=None):
    # The exact bhyve process title is also the selector used by upstream stop.
    timeout = 10 if deadline is None else min(10, deadline - time.monotonic())
    if timeout <= 0:
        raise RuntimeError('Owned VM operation deadline expired')
    result = runner.run('/usr/bin/pgrep', '-fx', 'bhyve: ' + name, check=False,
                        hide_output=True, timeout=timeout)
    if result.returncode not in (0, 1):
        raise ValueError('Could not inspect the selected bhyve runtime')
    return result.stdout.split() if result.returncode == 0 else []


def _vm_runtime_exists(runner, name, *, deadline=None):
    return bool(_vm_runtime_pids(runner, name, deadline=deadline) or Path('/dev/vmm', name).exists())


def native_vm_identity(deployment, *, deadline=None, role="office"):
    """Read-only exact datastore/config/disk identity; never prefix-match a VM."""
    paths, record = _vm_storage(deployment, deadline, role=role)
    d, c = deployment, deployment.config
    cpus, memory, *_ = _vm_settings(c, role)
    def out(*args): return _vm_output(d.runner, *args, deadline=deadline)
    manager = _vm_manager_identity(d,paths,deadline=deadline)
    datastores = _manager_datastores(d.runner, manager, deadline=deadline)
    _check_vm_store_paths(datastores, paths)
    if datastores.get(paths["datastore"]) != ("directory", paths["mountpoint"], "-"):
        raise ValueError("VM datastore is missing, foreign or reallocated")
    inventory = _vm_list(out("vm", "list"), name=paths['name'], datastore=paths['datastore'])
    row = inventory.get(paths["name"])
    if (row is None or row["datastore"] != paths["datastore"] or row["loader"] != "uefi"
             or row["cpu"] != str(cpus) or row["memory"] != str(memory) + "M"
            or row["vnc"] != "-" or any(name != paths["name"] and r["datastore"] == paths["datastore"]
                                        for name, r in inventory.items())):
        raise ValueError("Exact owned VM inventory identity changed")
    if row['state'] == 'Stopped' and _vm_runtime_exists(d.runner, paths['name'], deadline=deadline):
        raise ValueError('The selected VM name has an untracked bhyve runtime')
    return {**paths, "manager": manager, "state": row["state"], "uuid": record["uuid"],
            "datastores": datastores, "autostart": row["autostart"]}


def stop_native_vm(deployment, *, timeout=60, role="office"):
    """Stop only the checked owned VM; normal vm-bhyve stop is asynchronous."""
    deployment.registry._require_lock()
    if type(timeout) not in (int, float) or not 0 < timeout <= 120:
        raise ValueError("Invalid bounded VM stop timeout")
    deadline = time.monotonic() + timeout
    target = native_vm_identity(deployment, deadline=deadline, role=role)
    if target["state"] != "Stopped":
        running = re.fullmatch(r'Running \(([1-9][0-9]*)\)', target['state'])
        if not running:
            raise ValueError("VM state requires manual recovery; no stop attempted")
        lock = Path(target['root']) / 'run.lock'
        try:
            info = lock.lstat()
        except FileNotFoundError:
            raise ValueError('The live bhyve process has no owned VM run lock') from None
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022
                or info.st_nlink != 1 or info.st_size > 1024
                or lock.read_text().strip() != _vm_output(deployment.runner, 'hostname', deadline=deadline)
                or _vm_runtime_pids(deployment.runner, target['name'], deadline=deadline) != [running[1]]):
            raise ValueError('The live bhyve process is not bound to the owned VM run lock')
        _vm_output(deployment.runner, "vm", "stop", target["name"], deadline=deadline)
    while True:
        current = native_vm_identity(deployment, deadline=deadline, role=role)
        if (current["state"] == "Stopped" and not Path("/dev/vmm", target["name"]).exists()
                and not (Path(target["root"]) / "run.lock").exists()):
            return current
        if time.monotonic() >= deadline:
            raise RuntimeError("Owned VM stop could not be confirmed; retain data and inspect privately")
        time.sleep(min(.2, max(0, deadline-time.monotonic())))


def _require_vm_switch_absent(deployment, paths, manager, role):
    if _check_vm_switch(deployment, paths, manager, removing=True, role=role):
        raise ValueError("Selected VM switch is still registered")


def require_native_vm_detached(deployment, *, role="office", unallocated=False):
    """Prove sealed storage remains and the exact VM no longer has a runtime.

    Read-only postcondition for network withdrawal and later retained-data
    purge. A different instance may already have reused the old bridge name.
    An unsealed or partially destroyed guest is not a valid detached target.
    """
    d = deployment
    d.registry._require_lock()
    if unallocated:
        # The caller has proved that the creation reservation, storage contents
        # and runtime never appeared. Check any configured manager as well.
        paths = vm_paths(d.config, role=role)
        manager = _check_vm_manager_setup(d.runner)
        if manager is None:
            return
    else:
        paths, _ = _vm_storage(d, role=role)
        manager = _vm_manager_identity(d, paths)
    stores = _manager_datastores(d.runner, manager)
    _check_vm_store_paths(stores, paths)
    datastore = paths["datastore"]
    if (datastore in stores
            or datastore in _vm_manager_setting(d.runner, manager, "datastore_list").split()
            or _vm_manager_setting(d.runner, manager, "path_" + datastore)):
        raise ValueError("Selected VM datastore is still registered or retains unresolved settings")
    name = paths["name"]
    inventory = _vm_list(_vm_output(d.runner, "vm", "list"), name=name, datastore=datastore)
    lock = Path(paths["root"]) / "run.lock"
    if (inventory or _vm_runtime_exists(d.runner, name) or Path("/dev/vmm", name).is_symlink()
            or lock.exists() or lock.is_symlink()):
        raise ValueError("Detached VM still has an inventory entry or a runtime")
    _require_vm_switch_absent(d, paths, manager, role)
    return {"stopped": True, "datastore_detached": True, "persistent_disk_retained": paths["disk"]}


def detach_native_vm_datastore(deployment, *, role="office"):
    """Normal removal unregisters ONLY this datastore; never use vm destroy."""
    deployment.registry._require_lock()
    paths,record = _vm_storage(deployment, role=role)
    manager = _vm_manager_identity(deployment,paths)
    def detach_switch():
        if not _check_vm_switch(deployment, paths, manager, removing=True, role=role):
            return
        # vm-bhyve manual switch destruction unregisters the switch; it does not
        # destroy the host bridge. Existing owner-aware network removal does that.
        _vm_output(deployment.runner,'vm','switch','destroy',paths['switch'])
    stores = _manager_datastores(deployment.runner, manager)
    _check_vm_store_paths(stores, paths)
    if paths['datastore'] not in stores:
        # A crash may follow the successful native unregister but precede the
        # enclosing removal checkpoint. Retained, sealed storage plus no runtime
        # permits this read-only reconciliation, never guessed disk destruction.
        inventory = _vm_list(_vm_output(deployment.runner,'vm','list'), name=paths['name'])
        if (paths['name'] in inventory or _vm_runtime_exists(deployment.runner, paths['name'])
                or (Path(paths['root'])/'run.lock').exists()):
            raise ValueError('Unregistered VM still has a runtime or conflicting manager identity')
        detach_switch()
        return {'stopped':True,'datastore_detached':True,'persistent_disk_retained':paths['disk']}
    target = stop_native_vm(deployment, role=role)
    detach_switch()
    before = target["datastores"]
    _vm_output(deployment.runner, "vm", "datastore", "remove", target["datastore"])
    after = _vm_datastores(_vm_output(deployment.runner, "vm", "datastore", "list"))
    if after != {name: values for name, values in before.items() if name != target["datastore"]}:
        raise RuntimeError("VM datastore withdrawal differs from the owned selection")
    _vm_storage(deployment, role=role)  # Persistent disk/config remain, still on owned storage.
    return {"stopped": True, "datastore_detached": True, "persistent_disk_retained": target["disk"]}


def _owned_vm_dataset(runner, dataset, mountpoint, instance):
    _require_vm_dataset_properties(runner, dataset, mountpoint, instance)
    path = Path(mountpoint)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or path.resolve(strict=True) != path):
        raise ValueError('VM dataset mount is not a private canonical directory')
    rows = _vm_output(runner,'df','-P',mountpoint).splitlines()
    if len(rows) != 2 or len(rows[1].split()) != 6 or rows[1].split()[0] != dataset or rows[1].split()[-1] != mountpoint:
        raise ValueError('VM dataset is not the actual covering filesystem')
    guid = _vm_output(runner,'zfs','get','-Hp','-o','value','guid',dataset)
    if not re.fullmatch(r'[1-9][0-9]{0,19}',guid):
        raise ValueError('VM dataset GUID is unavailable')
    return guid


def initialize_native_vm_manager(deployment, *, role="office"):
    """Reuse an initialized manager, or configure a project default without rc enablement."""
    from .host import verify_managed_network, write_private
    from .operations import _directories
    from .state import private_json
    d, c = deployment, deployment.config
    d.registry._require_lock()
    from .firewall import pending_transactions
    paths = vm_paths(c, role=role)
    if pending_transactions(d.registry.root):
        raise ValueError('Unresolved network transaction blocks VM manager setup')
    if role == 'harp':
        from .harp import validate_runtime
        from .package_policy import repository_current
        if not repository_current(d.versions) or "harp_runtime" not in d.versions:
            raise ValueError("HaRP VM manager setup requires its fresh guest resolution")
        validate_runtime(d.versions["harp_runtime"])
    elif d.versions.get('schema_version') != 3 or d.versions.get('office_backend') != c.backend:
        raise ValueError('VM manager setup requires the retained backend resolution')
    active = verify_managed_network(d.registry,d.runner)
    if c.instance not in private_json(active/'firewall-transition.json')['instances']:
        raise ValueError('VM instance network has not been confirmed')
    if VM_RC_DIRECTORY not in _vm_rc_context(d.runner):
        raise ValueError('VM rc startup directory is not enabled on this host')
    _vm_manager_package_identity(d)
    manager = _check_vm_manager_setup(d.runner)
    _owned_vm_dataset(d.runner,paths['manager_dataset'],paths['manager_root'],'shared')
    if manager is not None:
        return manager
    manager = Path(paths['manager_root'])
    for name in ('.config', '.templates', '.iso', '.img'):
        (manager / name).mkdir(mode=0o700, exist_ok=True)
        _directories(manager / name, owners={0, os.geteuid()})
    for name in ('null.iso', 'system.conf'):
        path = manager / '.config' / name
        if not path.exists():
            write_private(path, '')
    _check_vm_manager_files(manager)
    _directories(VM_RC_CONFIG.parent.parent, owners={0, os.geteuid()})
    VM_RC_CONFIG.parent.mkdir(exist_ok=True)
    _directories(VM_RC_CONFIG.parent, owners={0, os.geteuid()})
    write_private(VM_RC_CONFIG, _vm_rc_text(paths))
    if _vm_manager_root(d.runner) != manager:
        raise ValueError('New vm_dir is not the effective vm-bhyve manager setting')
    return manager


def create_native_vm(deployment, image_path, *, role="office"):
    """Create once from locked bytes, pin NIC/seed, then seal the reservation.

    Caller journal owns sequencing. A partial guest directory without the sealed
    reservation is uncertain and refused; no disk replacement, seed replay or
    guessed completion. A sealed creation may be reconciled after a journal crash.
    """
    from .state import atomic_json, atomic_write, config_digest, private_json
    d, c = deployment, deployment.config
    d.registry._require_lock()
    paths = vm_paths(c, role=role)
    cpus, memory, disk_gib, address, gateway, _ = _vm_settings(c, role)
    if cpus < 1 or disk_gib < 1:
        raise ValueError('Explicit VM CPU/disk allocation is required before creation')
    reservation = d.state/(paths['name']+'.creating.json')
    if reservation.exists() or reservation.is_symlink():
        saved = private_json(reservation)
        if isinstance(saved,dict) and 'vm_config_sha256' in saved:
            # The guest disk is live data, not the acquisition cache. Completed
            # creation reconciliation must not require a fresh source download.
            return native_vm_identity(d, role=role)
    if Path(paths['root']).exists() or Path(paths['root']).is_symlink():
        raise ValueError('Partial or foreign VM disk/config retained; uncertain creation replay requires inspection')
    image = _vm_image(d, role)
    source = Path(_absolute_path(str(image_path)))
    from .operations import _directories
    _directories(source.parent,owners={0,os.geteuid()})
    before = _key_file_identity(source,limit=2*1024**3)
    with source.open('rb') as stream:
        checksum = hashlib.file_digest(stream,'sha512').hexdigest()
    if checksum != image['sha512'] or before != _key_file_identity(source,limit=2*1024**3):
        raise ValueError('Locked guest image checksum/identity changed')
    info = json.loads(_vm_output(d.runner,'qemu-img','info','--output=json','-f','qcow2',str(source)))
    if (info.get('format') != 'qcow2' or info.get('backing-filename') or info.get('dirty-flag') is True
            or info.get('format-specific',{}).get('data',{}).get('corrupt') is True
            or info.get('format-specific',{}).get('data',{}).get('data-file')
            or type(info.get('virtual-size')) is not int or not 0 < info['virtual-size'] <= disk_gib*1024**3):
        raise ValueError('Locked guest image is not a supported standalone disk')
    if before != _key_file_identity(source,limit=2*1024**3):
        raise ValueError('Locked guest image changed during disk inspection')
    lock = d.registry.evidence_path(c.instance,'versions.json')
    _key_file_identity(lock,limit=16*1024**2)
    intent = dict(schema_version=1,name=paths['name'],root=paths['root'],
                  config_sha256=config_digest(c),versions_sha256=hashlib.sha256(lock.read_bytes()).hexdigest())
    existing_intent = reservation.exists() or reservation.is_symlink()
    if existing_intent:
        saved = private_json(reservation)
        if saved != {**intent,'state':'creating','image_sha512':checksum}:
            raise ValueError('VM creation intent changed')
    from .host import check_vm_disk_capacity
    check_vm_disk_capacity(c, d.runner, role=role)
    _require_exclusive_vm_boot(d.runner, paths['name'])
    guid = _owned_vm_dataset(d.runner,paths['dataset'],paths['mountpoint'],c.instance)
    manager = initialize_native_vm_manager(d, role=role)
    stores = _manager_datastores(d.runner, manager)
    _check_vm_store_paths(stores, paths)
    if paths['datastore'] in stores:
        if not existing_intent or stores[paths['datastore']] != ('directory',paths['mountpoint'],'-'):
            raise ValueError('Foreign VM datastore name collision')
    elif (paths['datastore'] in _vm_manager_setting(d.runner, manager, 'datastore_list').split()
          or _vm_manager_setting(d.runner, manager, 'path_' + paths['datastore'])):
        raise ValueError('Incomplete settings occupy the selected VM datastore name')
    if (paths['name'] in _vm_list(_vm_output(d.runner,'vm','list'), name=paths['name'])
            or _vm_runtime_exists(d.runner, paths['name'])):
        raise ValueError('VM name is already registered or running')
    if _check_vm_switch(d, paths, manager, role=role):
        raise ValueError('VM switch name already exists before creation')
    mac_digest = hashlib.sha256((c.instance if role == 'office' else paths['name']).encode()).hexdigest()
    mac = '02:' + ':'.join(mac_digest[i:i+2] for i in range(0,10,2))
    template = manager/'.templates'/(paths['name']+'.conf')
    template_text = render_unaccepted_vm_config(c.instance,cpus=cpus,memory_mb=memory,
                                                disk_gib=disk_gib,mac=mac,role=role)
    if template.exists() or template.is_symlink():
        if not existing_intent:
            raise ValueError('Foreign VM creation template exists without an intent')
        _key_file_identity(template)
        if template.read_text() != template_text:
            raise ValueError('VM creation template changed')
    if not existing_intent:
        atomic_json(reservation,{**intent,'state':'creating','image_sha512':checksum})
    if paths['datastore'] not in stores:
        _vm_output(d.runner,'vm','datastore','add',paths['datastore'],paths['mountpoint'])
    keys = _vm_phase_path(d,'vm-keys',role)
    from .state import private_directory
    private_directory(keys)
    host, admin = native_key_pair(d.runner,keys,'host'), native_key_pair(d.runner,keys,'admin')
    # Use a selected, stable local MAC; vm-bhyve replaces it at create, so pin and
    # read it back before producing the first seed ISO or starting the VM.
    seed = render_unaccepted_nocloud_seed(c.instance,hostname=paths['name'],timezone=c.timezone,
        admin_public_key=admin['public_key'],host_private_key=Path(host['private_path']).read_text(),
        host_public_key=host['public_key'],address=address+'/30',gateway=gateway,
        dns=[c.dns_server],mac=mac,role=role)
    seed_dir = _vm_phase_path(d,'vm-seed',role)
    private_directory(seed_dir)
    for name,text in seed.items():
        target = seed_dir/name
        if target.exists() and target.read_text() != text:
            raise ValueError('Retained private VM seed changed')
        atomic_write(target,text)
    if not template.exists():
        from .host import write_private
        write_private(template, template_text)
    template_identity = _key_file_identity(template)
    # Disk conversion can exceed a metadata-query timeout. The existing progress
    # runner owns/reaps this command group on cancellation rather than leaving an
    # orphan qemu-img writer behind an uncertain creation intent.
    d.runner.run(*VM_COMMAND,'create','-d',paths['datastore'],'-t',paths['name'],'-s',str(disk_gib)+'G',
                 '-i',str(source),'-C','-u',str(seed_dir/'user-data'),paths['name'],
                 hide_output=True,timeout=600,progress_label='Alpine VM disk import')
    if _key_file_identity(template) != template_identity or template.read_text() != template_text:
        raise ValueError('VM creation template changed during import; refusing to remove it')
    template.unlink()
    root = Path(paths['root'])
    if (root/'seed.iso').exists() or (root/'seed.iso').is_symlink():
        raise ValueError('VM seed was already consumed; refusing seed replacement')
    root.chmod(0o700)
    cfg = Path(paths['config'])
    _vm_output(d.runner,'sysrc','-f',str(cfg),'network0_mac='+mac)
    if _vm_output(d.runner,'sysrc','-nqf',str(cfg),'network0_mac') != mac:
        raise ValueError('VM NIC did not retain its selected MAC')
    cfg.chmod(0o600)
    seed_root = root/'.cloud-init'
    info = seed_root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError('New VM seed directory ownership changed')
    seed_root.chmod(0o700)
    private_directory(seed_root)
    for name,text in seed.items(): atomic_write(root/'.cloud-init'/name,text)
    # Build the protected NoCloud ISO before sealing creation. vm-bhyve otherwise
    # makes it at start with its own umask. Existing ISOs are never regenerated.
    d.runner.run('/usr/sbin/makefs','-t','cd9660','-o','R,L=cidata',str(root/'seed.iso'),str(root/'.cloud-init'),
                 hide_output=True,timeout=30,progress_label='Private NoCloud seed')
    iso = root/'seed.iso'
    iso.chmod(0o600)
    disk = Path(paths['disk'])
    disk.chmod(0o600)
    vm_uuid = _vm_output(d.runner,'sysrc','-nqf',str(cfg),'uuid')
    if str(uuid.UUID(vm_uuid)) != vm_uuid:
        raise ValueError('Created VM UUID is invalid')
    atomic_json(reservation,{**intent,'uuid':vm_uuid,'dataset_guid':guid,'disk_inode':disk.stat().st_ino,
                            'vm_config_sha256':hashlib.sha256(cfg.read_bytes()).hexdigest(),
                            'seed_sha256':_vm_seed_digest(root/'.cloud-init'),
                            'seed_iso_sha256':hashlib.sha256(iso.read_bytes()).hexdigest()})
    return native_vm_identity(d, role=role)


def _check_vm_switch(deployment, paths, manager, *, role="office", removing=False):
    bridge = _vm_settings(deployment.config, role)[-1]
    def query(key):
        return _vm_manager_setting(deployment.runner, manager, key)
    switches = query('switch_list').split()
    selected = paths['switch']
    kind, configured_bridge = query('type_' + selected), query('bridge_' + selected)
    if removing and selected not in switches:
        # vm-bhyve v1.7.5 removes the switch registration and type but leaves
        # bridge_<switch>. The old bridge may now belong to another instance.
        if kind or configured_bridge not in ("", bridge):
            raise ValueError("Detached VM switch retains a foreign bridge or type setting")
        return False
    if any(query('bridge_' + name) == bridge for name in switches if name != selected):
        raise ValueError('Another VM switch uses the selected private bridge')
    if selected not in switches:
        if kind or configured_bridge:
            raise ValueError('Unregistered settings occupy the selected VM switch name')
        return False
    if switches.count(selected) != 1 or kind != 'manual' or configured_bridge != bridge:
        raise ValueError('Refusing a foreign or NAT-managed VM switch')
    return True


def _vm_network_ready(deployment, target, *, role="office"):
    """Check the committed policy and exact private bridge before guest startup."""
    from .firewall import pending_transactions
    from .host import verify_managed_network
    from .state import private_json
    d, c = deployment, deployment.config
    gateway, bridge = _vm_settings(c, role)[-2:]
    if pending_transactions(d.registry.root):
        raise ValueError('Unresolved network transaction blocks VM startup')
    active = verify_managed_network(d.registry,d.runner)
    if c.instance not in private_json(active/'firewall-transition.json')['instances']:
        raise ValueError('VM network is not in the confirmed instance policy')
    text = _vm_output(d.runner,'ifconfig',bridge)
    rows = [line.split() for line in text.splitlines() if line.split()]
    if (not rows or rows[0][0] != bridge+':'
            or [r[1] for r in rows if len(r)>1 and r[0]=='inet'] != [gateway]):
        raise ValueError('VM private bridge address/identity changed')
    members = [r[1] for r in rows if len(r)>1 and r[0]=='member:']
    inet = [r for r in rows if r[0]=='inet']
    if len(inet)!=1 or len(inet[0])<4 or inet[0][2:4] != ['netmask','0xfffffffc']:
        raise ValueError('VM private bridge subnet differs from the selected /30')
    if target['state'] == 'Stopped' and members:
        raise ValueError('Stopped VM bridge has foreign members')
    for member in members:
        if not re.fullmatch(r'tap[0-9]+',member):
            raise ValueError('VM private bridge contains a foreign interface')
        nic = _vm_output(d.runner,'ifconfig',member)
        description = [line.strip() for line in nic.splitlines() if line.strip().startswith('description:')]
        if description != ['description: vmnet/'+target['name']+'/0/'+target['switch']]:
            raise ValueError('VM tap is not bound to the selected guest/switch')
    if len(members)>1:
        raise ValueError('Only one private VM NIC is supported')
    if target['state'].startswith('Running (') and len(members)!=1:
        raise ValueError('Running VM has no verified private NIC')


def start_native_vm(deployment, *, timeout=90, install_continuation=False, role="office"):
    """Explicit install start, never permission for an incomplete guest to autostart.

    Host Journal must be executing the selected boot phase, or a completed ready
    instance must have its separate bound permission marker. No force/recreate.
    """
    from .state import private_json, config_digest
    d = deployment
    if role not in ("office", "harp"):
        raise ValueError("Unsupported private VM role")
    d.registry._require_lock()
    from .firewall import pending_transactions
    if pending_transactions(d.registry.root):
        raise ValueError('Unresolved network transaction blocks VM startup')
    if type(timeout) not in (int,float) or not 0 < timeout <= 180 or type(install_continuation) is not bool:
        raise ValueError('Invalid bounded VM startup timeout')
    if not (d.state/'deployment.json').is_file():
        raise ValueError('VM startup requires its bound installation journal')
    journal = private_json(d.state/'deployment.json')
    if (not isinstance(journal,dict) or type(journal.get('schema_version')) is not int
            or journal['schema_version'] != d.config.schema_version or not isinstance(journal.get('steps'),dict)):
        raise ValueError('Unsupported VM startup journal/schema')
    bound = journal.get('config_sha256') == config_digest(d.config)
    boot=journal['steps'].get(VM_BOOT_PHASE[role])
    boot_state=boot.get('state') if isinstance(boot,dict) else None
    install=bound and boot_state=='running' and d.registry.status(d.config.instance).get('state')=='installing'
    if install_continuation:
        if not bound or boot_state not in ('running','complete') or d.registry.status(d.config.instance).get('state')!='installing':
            raise ValueError('Explicit VM install continuation requires its bound installing journal')
        d.require_original_artifact()
        install=True
    if not install:
        marker = _vm_phase_path(d,'allow-vm-start',role)
        if not marker.exists() and not marker.is_symlink():
            raise ValueError('VM has no completed-install startup permission')
        _key_file_identity(marker)
        if (not bound or not (d.state/'complete').is_file()
                or d.registry.status(d.config.instance).get('state') != 'ready'
                or marker.read_text() != config_digest(d.config)+'\n'):
            raise ValueError('VM has no completed-install startup permission')
    deadline = time.monotonic()+timeout
    target = native_vm_identity(d,deadline=deadline,role=role)
    _vm_network_ready(d,target,role=role)
    if target['state'].startswith('Running ('):
        return target
    if target['state'] != 'Stopped':
        raise ValueError('VM startup state is uncertain; explicit recovery required')
    if not _check_vm_switch(d, target, target['manager'],role=role):
        _vm_output(d.runner,'vm','switch','create','-t','manual','-b',_vm_settings(d.config,role)[-1],target['switch'])
    for module in ('nmdm', 'if_tuntap'):
        if d.runner.run('kldstat', '-qm', module, check=False, hide_output=True, timeout=10).returncode:
            _vm_output(d.runner, 'kldload', module)
    d.runner.run(*VM_COMMAND,'start',target['name'],hide_output=True,timeout=20,progress_label='Alpine VM startup')
    while time.monotonic()<deadline:
        current = native_vm_identity(d,deadline=deadline,role=role)
        if current['state'].startswith('Running ('):
            _vm_network_ready(d,current,role=role)
            return current  # Boot process running, not yet SSH/cloud-init/Docker readiness.
        if current['state'].startswith(('Locked (','Suspended')):
            raise ValueError('VM startup entered an uncertain state')
        time.sleep(min(.2,max(0,deadline-time.monotonic())))
    raise RuntimeError('Owned VM did not reach running state; retain disk and inspect private logs')


def acquire_guest_image(deployment, *, role="office"):
    """Acquire exact locked bytes before provisioning; reuse only a verified cache.

    Small per-install acquisition cache, not an image repository/lifecycle layer.
    Failed partial files are private evidence, never accepted as complete or used
    to overwrite a running guest disk. TLS, byte and elapsed bounds remain enabled.
    """
    import urllib.request
    from .discovery import _HTTPSOnly
    from .state import private_directory
    d = deployment
    d.registry._require_lock()
    vm_paths(d.config, role=role)
    image = _vm_image(d, role)
    directory = private_directory(_vm_phase_path(d,'vm-acquisition',role))
    target = directory/'image.qcow2'
    if target.exists() or target.is_symlink():
        before = _key_file_identity(target,limit=2*1024**3)
        with target.open('rb') as stream: digest = hashlib.file_digest(stream,'sha512').hexdigest()
        if digest != image['sha512'] or before != _key_file_identity(target,limit=2*1024**3):
            raise ValueError('Retained guest image cache is changed; no replacement selected')
        return target
    pending = directory/('image-'+uuid.uuid4().hex+'.partial')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),_HTTPSOnly())
    digest, size = hashlib.sha512(), 0
    deadline = time.monotonic()+300
    try:
        with opener.open(image['url'],timeout=30) as response, pending.open('xb') as stream:
            os.fchmod(stream.fileno(),0o600)
            if response.status != 200:
                raise ValueError('Pinned guest image is unavailable')
            length = response.headers.get('Content-Length')
            if length is not None and (not length.isdigit() or not 0<int(length)<=2*1024**3):
                raise ValueError('Guest image declared size is outside the acquisition limit')
            while True:
                if time.monotonic()>deadline:
                    raise ValueError('Pinned image acquisition elapsed limit exceeded')
                chunk = response.read(1024*1024)
                if not chunk: break
                size += len(chunk)
                if size>2*1024**3:
                    raise ValueError('Pinned image exceeds acquisition limit')
                stream.write(chunk)
                digest.update(chunk)
            stream.flush()
            os.fsync(stream.fileno())
        if not size or digest.hexdigest()!=image['sha512']:
            raise ValueError('Pinned guest image SHA512 mismatch')
        os.replace(pending,target)
        descriptor = os.open(directory,os.O_RDONLY)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)
    except (OSError,ValueError):
        raise ValueError('Locked image acquisition failed; private partial evidence retained, no fallback') from None
    return target


def run_native_guest(deployment, args, *, input=None, timeout=60, check=True, read_only=False, role="office"):
    """One phase command through pinned private SSH, with VM identity on both sides.

    Mirrors the existing checked-jexec boundary, not a remote agent/library.
    Arguments are public operational data only; phase secrets use private stdin.
    read_only requires already-pinned host trust; it does not restrict guest argv.
    """
    from .host import write_private
    d = deployment
    d.registry._require_lock()
    if (not isinstance(args,(tuple,list)) or not args or any(not isinstance(arg,str)
            or len(arg)>4096 or any(ord(c)<32 or ord(c)==127 for c in arg) for arg in args)
            or type(timeout) not in (int,float) or not 0<timeout<=900 or type(read_only) is not bool):
        raise ValueError('Invalid bounded private guest command')
    target = native_vm_identity(d, role=role)
    if not target['state'].startswith('Running ('):
        raise ValueError('Selected VM is not running')
    _vm_network_ready(d,target,role=role)
    keys = _vm_phase_path(d,'vm-keys',role)
    for key_role in ('host','admin'):
        if not (keys/(key_role+'_ed25519')).is_file() or not (keys/(key_role+'_ed25519.pub')).is_file():
            raise ValueError('Original VM provisioning keys are missing; no replacements generated')
    host = native_key_pair(d.runner,keys,'host')
    admin = native_key_pair(d.runner,keys,'admin')
    # Seed identity is sealed by native_vm_identity; never learn a new key by scan.
    seed = json.loads((_vm_phase_path(d,'vm-seed',role)/'user-data').read_text().split('\n',1)[1])
    if _public_key(seed['ssh_keys']['ed25519_public']) != host['public_key']:
        raise ValueError('VM host key differs from its sealed provisioning seed')
    known = keys/'known_hosts'
    address = _vm_settings(d.config,role)[-3]
    expected = render_candidate_known_hosts(address,host['public_key'])
    if known.exists() or known.is_symlink():
        _key_file_identity(known)
        if known.read_text()!=expected:
            raise ValueError('Pinned VM host trust changed')
    else:
        if read_only:
            raise ValueError('Read-only guest inspection requires the original pinned trust file')
        write_private(known,expected)
    ssh = candidate_ssh_arguments(address,known_hosts_path=str(known),identity_path=admin['private_path'])
    try:
        command=(*_LOCAL_DOCKER,*args[1:]) if args[0]=='docker' else args
        result = d.runner.run(*ssh,shlex.join(command),input=input,hide_output=True,check=False,
                              timeout=timeout,progress_label=f'Private {role} guest phase')
    finally:
        after = native_vm_identity(d, role=role)
        if after['uuid']!=target['uuid'] or after['state']!=target['state']:
            raise ValueError('VM identity/runtime changed during private guest execution') from None
    if result.returncode==255 and any(text in (getattr(result,'stderr','') or '') for text in ('Host key verification failed','REMOTE HOST IDENTIFICATION HAS CHANGED')):
        raise ValueError('Pinned VM host-key verification failed; do not replace trust')
    if check and result.returncode:
        raise RuntimeError('Private guest phase failed; retain protected guest diagnostics')
    return result


# APK 3 can load .list files and CLI config in addition to /etc/apk/repositories.
# Check the live branch just before each command without rewriting guest config.
_APK_SAME_BRANCH = r"""import os, re, sys
from pathlib import Path
from urllib.parse import urlsplit
try:
    release = re.fullmatch(r'([1-9][0-9]*\.(?:0|[1-9][0-9]*))\.[0-9]+', Path('/etc/alpine-release').read_text().strip())
    if not release:
        raise ValueError
    def entries(path):
        lines = (line.strip(' \t\r') for line in path.read_bytes().decode().split('\n'))
        return [line for line in lines if line and not line.startswith('#')]
    suffixes = (f'/v{release[1]}/main', f'/v{release[1]}/community')
    def same_branch(value):
        # Plain URLs only, not apk directives, tags, or variable expansions.
        if re.search(r'[\s\x00-\x1f\x7f?#\\$]', value):
            return False
        url = urlsplit(value)
        port = url.port
        return (url.scheme in ('https', 'http') and url.hostname
                and url.username is None and url.password is None
                and (port is None or port > 0) and url.path.endswith(suffixes))
    for path in map(Path, ('/etc/apk/config', '/lib/apk/config')):
        if path.exists() and entries(path):
            raise ValueError
    repos = entries(Path('/etc/apk/repositories'))
    for directory in map(Path, ('/etc/apk/repositories.d', '/lib/apk/repositories.d')):
        for path in directory.glob('*.list'):
            repos.extend(entries(path))
    if not repos or not all(same_branch(entry) for entry in repos):
        raise ValueError
except (OSError, ValueError):
    sys.exit('Cannot establish the standard signed repositories for the live Alpine branch; no apk action was run.')
os.execvpe('apk', ['apk', *sys.argv[1:]], {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
"""


def update_vm_packages(deployment, ui):
    """Attended approval of guest packages, without changing images or VM configuration."""
    from .management import installed_guard

    d, c = deployment, deployment.config
    d.registry._require_lock()
    if vm_workload_kind(c) is None:
        raise ValueError("This instance has no supported Alpine office VM")
    if d.registry.status(c.instance)["state"] != "ready" or installed_guard(d.registry, c) is None:
        raise ValueError("VM package updates require a completed, ready v1.1 instance")
    d.require_control_resolution()
    command = ("/usr/bin/python3", "-I", "-B", "-c", _guest_python(_APK_SAME_BRANCH))
    report = {"instance": c.instance, "state": "completed"}
    for stage, args, timeout in (("Repository refresh", ("update",), 120),
                                 ("Proposed package changes", ("--simulate", "upgrade"), 120),
                                 ("Alpine package upgrade", ("upgrade",), 900)):
        if args == ("upgrade",) and not ui.confirm(
                "Apply apk upgrades in the office VM now? The preview is informative, not a locked transaction. "
                "Packages and hooks may affect Docker or other services; save and close office documents first."):
            report["state"] = "cancelled"
            ui.message("Cancelled. No VM package upgrade was started.")
            return report
        # Require the original pinned trust file even during guest mutations.
        result = run_native_guest(d, (*command, *args), timeout=timeout, check=False, read_only=True)
        output = "\n".join(text.strip() for text in (result.stdout, result.stderr) if text and text.strip())
        ui.details(stage, output or "apk returned no output.")
        if result.returncode:
            report.update(state="failed", stage=stage, exit_code=result.returncode)
            ui.message(f"{stage} failed (exit {result.returncode}). Inspect apk output; no automatic retry.")
            return report
    ui.message("apk completed. Review its output and check guest services; a manual Docker restart or VM reboot "
               "may be needed. The installer did not restart the VM or containers.")
    return report


def wait_native_guest(deployment, *, timeout=180, role="office"):
    """Require pinned SSH, cloud-init completion and non-degraded status."""
    if type(timeout) not in (int,float) or not 0<timeout<=600:
        raise ValueError('Invalid guest readiness timeout')
    deadline = time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            result = run_native_guest(deployment,('/bin/sh','-c','test -f /var/lib/cloud/instance/boot-finished && cloud-init status --format json'),
                                      timeout=min(10,max(1,deadline-time.monotonic())),check=False,role=role)
        except RuntimeError:
            time.sleep(min(1,max(0,deadline-time.monotonic())))
            continue
        if result.returncode==0:
            try: status=json.loads(result.stdout)
            except (ValueError,TypeError):
                raise ValueError('Guest cloud-init status is not valid JSON') from None
            if (not isinstance(status,dict) or status.get('status')!='done' or status.get('extended_status')!='done'
                    or status.get('datasource')!='nocloud' or status.get('errors')!=[] or status.get('recoverable_errors')!={}):
                raise ValueError('Guest cloud-init is not cleanly complete')
            return status
        if result.returncode==2 and result.stdout.lstrip().startswith('{'):
            raise ValueError('Guest cloud-init reported degraded status; no readiness claimed')
        time.sleep(min(1,max(0,deadline-time.monotonic())))
    raise RuntimeError('Pinned guest SSH/cloud-init readiness deadline expired')


def select_docker_network(networks):
    """One deterministic private /24 disjoint from every supplied managed route."""
    occupied = [ipaddress.IPv4Network(value, strict=True) for value in networks]
    preferred=('172.31.250.0/24','10.254.250.0/24','192.168.250.0/24')
    for text in preferred:
        candidate=ipaddress.IPv4Network(text)
        if not any(candidate.overlaps(n) for n in occupied): return str(candidate)
    for block in PRIVATE_RANGES:
        if any(block.subnet_of(n) for n in occupied): continue
        for candidate in block.subnets(new_prefix=24):
            if not any(candidate.overlaps(n) for n in occupied): return str(candidate)
    raise ValueError('No non-overlapping Docker private network is available')


def _image_reference_spellings(reference):
    """Docker may omit its default registry; never remap repository or digest."""
    if (isinstance(reference,str) and re.fullmatch(
            r'docker\.io/[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)+@sha256:[a-f0-9]{64}',reference)):
        return (reference,reference.removeprefix('docker.io/'))
    return (reference,)


def _same_image_reference(actual, expected):
    return isinstance(actual,str) and actual in _image_reference_spellings(expected)


# The frozen payload contains only the staged source tree. install.sh is not
# imported, and its content belongs to the separate, historical executor hash.
_BOOT_SOURCE_CHECK = r'''import hashlib,os,stat,sys,time
from pathlib import Path
try:
 root=Path(sys.argv[1]);assert root.is_absolute() and root.resolve(strict=True)==root
 for parent in reversed((root,*root.parents)):
  s=parent.lstat();assert stat.S_ISDIR(s.st_mode) and s.st_uid in (0,os.geteuid())
  assert not s.st_mode & 0o022 or (s.st_uid==0 and s.st_mode & stat.S_ISVTX)
 s=root.lstat();assert stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700
 branding=[root/'assets/branding/nextcloud'/name for name in ('logo.png','logoheader.png','favicon.png','background.jpg')]
 top={'installer','resources','assets','install.sh'}
 seen_top=set();pending=[root];dirs=set();names=[];count=0;total=0
 while pending:
  parent=pending.pop()
  with os.scandir(parent) as entries:
   for entry in entries:
    p=Path(entry.path);s=p.lstat();count+=1;assert count<=4096
    assert p.name!='__pycache__' and p.suffix!='.pyc'
    if parent==root:
     assert p.name in top
     seen_top.add(p.name)
     assert stat.S_ISREG(s.st_mode) if p.name=='install.sh' else stat.S_ISDIR(s.st_mode)
    assert s.st_uid==os.geteuid() and not s.st_mode & 0o7022
    if stat.S_ISDIR(s.st_mode):
     dirs.add(p);pending.append(p)
    else:
     assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=16*1024**2
     if p==root/'install.sh':continue
     assert p.relative_to(root).parts[0] in ('installer','resources') or p in branding
     total+=s.st_size;assert total<=128*1024**2;names.append(p)
 assert seen_top==top and set(branding)<=set(names)
 assert dirs=={root/parent for p in names for parent in p.relative_to(root).parents if parent.parts}
 h=hashlib.sha256();actual_total=0;deadline=time.monotonic()+30
 for part in ('installer','resources','assets'):
  for p in (branding if part=='assets' else sorted(p for p in names if p.relative_to(root).parts[0]==part)):
   h.update(p.relative_to(root).as_posix().encode()+b'\0')
   fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
   with os.fdopen(fd,'rb') as f:
    before=os.fstat(f.fileno());size=0
    assert stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid() and before.st_nlink==1 and not before.st_mode & 0o7022
    while True:
     chunk=f.read(65536)
     if not chunk:break
     size+=len(chunk);actual_total+=len(chunk)
     assert size<=16*1024**2 and actual_total<=128*1024**2 and time.monotonic()<deadline
     h.update(chunk)
    after=os.fstat(f.fileno());current=p.lstat()
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_mode,s.st_nlink)
    assert identity(before)==identity(after)==identity(current) and size==before.st_size
 assert h.hexdigest()==sys.argv[2]
except (AssertionError,OSError,ValueError):
 sys.exit('Office VM boot code identity refused; retain state and inspect with install.sh.')
'''


def render_vm_boot_service(config, artifact_root, *, source_sha256, role="office"):
    """Pure rc renderer: boot through the original verified installer worker.

    This function does not install the service; publish_vm_boot_service publishes
    it only after the required integration/restart/readiness checks.
    Use an explicit per-VM rc command, after the project's jail/network service.
    Moving/removing/changing the artifact fails closed; boot does not reselect.
    """
    vm_paths(config, role=role)
    root=_absolute_path(str(artifact_root))
    if not isinstance(source_sha256,str) or not re.fullmatch(r'[a-f0-9]{64}',source_sha256):
        raise ValueError('VM rc worker requires its frozen public source identity')
    rcname=f'cloud_{config.instance}_{role}'
    clean='/usr/bin/env -i PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin '
    precheck=clean+shlex.join(['/usr/local/bin/python3','-I','-S','-B','-c',_BOOT_SOURCE_CHECK,root,source_sha256])
    command=clean+'/usr/local/bin/python3 -S -B -m installer.vm_boot'
    worker_args = config.instance + (' harp' if role == 'harp' else '')
    return (f'#!/bin/sh\n# PROVIDE: {rcname}\n# REQUIRE: cloud_{config.instance}_jails\n# KEYWORD: shutdown\n'
            '. /etc/rc.subr\n'
            f'name="{rcname}"\nrcvar="{rcname}_enable"\n'
            f'load_rc_config "$name"\n: ${{{rcname}_enable:=NO}}\n'
            f'start_cmd="{rcname}_start"\nstop_cmd="{rcname}_stop"\n'
            f'{rcname}_start() {{ ({precheck} && cd {shlex.quote(root)} && exec {command} start {worker_args}); }}\n'
            f'{rcname}_stop() {{ ({precheck} && cd {shlex.quote(root)} && exec {command} stop {worker_args}); }}\n'
            'run_rc_command "$1"\n')


def _require_vm_boot_journal(deployment, digest, *, role, starting=False):
    """Share publication prerequisites; rc start also requires full completion."""
    from .state import private_json

    journal = private_json(deployment.state / 'deployment.json')
    required = (VM_RESTART_PHASE[role], 'jail restart persistence', 'readiness checks')
    if role == 'harp':
        required += ('HaRP AppAPI registration',)
    steps = journal.get('steps') if isinstance(journal, dict) else None
    if (not isinstance(steps, dict) or type(journal.get('schema_version')) is not int
            or journal['schema_version'] != deployment.config.schema_version
            or journal.get('config_sha256') != digest
            or not {*required, 'boot activation'} <= steps.keys()):
        raise ValueError('VM boot requires the bound installation journal and completed integration/restart checks')

    def phase(name):
        return steps[name].get('state') if isinstance(steps[name], dict) else None

    if starting:
        if any(phase(name) != 'complete' for name in steps):
            raise ValueError('VM boot refuses an incomplete installation journal')
    elif phase('boot activation') not in ('running', 'complete') or any(phase(name) != 'complete' for name in required):
        raise ValueError('VM boot publication requires completed integration/restart checks')


def publish_vm_boot_service(deployment, *, role="office"):
    """Publish a frozen public rc payload only after checked install/restart.

    Reuse only the bounded public-source allowlist/hash/copy primitives, not the
    maintenance package cache, generation graph, upgrade or export contracts.
    Publication still requires completed integration/restart/readiness phases;
    availability of the fresh-install adapter is not native acceptance evidence.
    """
    import tempfile
    from .deploy import ROOT
    from .host import read_private, write_private
    from .operations import _directories
    from .state import atomic_json, atomic_write, private_directory, private_json, config_digest
    from .maintenance_staging import _source, _stream
    d,c=deployment,deployment.config
    d.registry._require_lock()
    paths=vm_paths(c, role=role)
    d.require_original_artifact()
    d.require_running_jail(c.nextcloud_jail)
    digest=config_digest(c)
    _require_vm_boot_journal(d, digest, role=role)
    target=native_vm_identity(d, role=role)
    if not target['state'].startswith('Running ('):
        raise ValueError('VM boot publication requires the verified running VM')
    _require_exclusive_vm_boot(d.runner, paths['name'], autostart=target['autostart'])
    _vm_network_ready(d,target, role=role)
    runtime=Path(paths['manager_root'])/'.boot'/(c.instance + ('-harp' if role == 'harp' else ''))
    service=VM_RC_DIRECTORY/f'cloud_{c.instance}_{role}'
    _directories(VM_RC_DIRECTORY,owners={0,os.geteuid()})
    if VM_RC_DIRECTORY not in _vm_rc_context(d.runner):
        raise ValueError('The owned VM rc directory is not enabled by local_startup')
    specs,source_hash,_=_source(ROOT,include_branding=True)
    saved=read_private(d.registry.evidence_path(c.instance,'source.sha256'))
    if saved!=source_hash+'\n':
        raise ValueError('Public boot payload differs from the original installer identity')
    script=render_vm_boot_service(c,runtime,source_sha256=source_hash, role=role)
    receipt=_vm_phase_path(d,'vm-boot-service.json',role)
    marker=_vm_phase_path(d,'allow-vm-start',role)
    expected=dict(schema_version=1,config_sha256=digest,source_sha256=source_hash,
                  runtime_root=str(runtime),service_path=str(service),service_sha256=hashlib.sha256(script.encode()).hexdigest())
    prior=receipt.exists() or receipt.is_symlink()
    if prior:
        _key_file_identity(receipt,limit=65536)
        if private_json(receipt)!=expected:
            raise ValueError('Owned VM boot publication identity changed')
    elif (runtime.exists() or runtime.is_symlink() or service.exists() or service.is_symlink()
           or marker.exists() or marker.is_symlink()):
        raise ValueError('Unreserved boot payload/service/permission exists; refusing adoption')
    if not prior:
        atomic_json(receipt,expected)
    private_directory(runtime.parent)
    private_directory(runtime)
    names={item['path'].removeprefix('source/'):item for item in specs}
    allowed_dirs={str(parent) for name in names for parent in Path(name).parents if str(parent)!='.'}
    # Refuse orphan temporaries/unknown files before filling missing members.
    for parent,dirs,files in os.walk(runtime,followlinks=False):
        for name in dirs:
            path=Path(parent)/name
            if path.relative_to(runtime).as_posix() not in allowed_dirs:
                raise ValueError('Unexpected directory in retained VM boot payload')
            private_directory(path)
        for name in files:
            path=Path(parent)/name
            relative=path.relative_to(runtime).as_posix()
            if relative not in names:
                raise ValueError('Unexpected/orphan file in retained VM boot payload')
            item=names[relative]
            if _stream(path,item['size'],private=True)!=(item['sha256'],item['size']):
                raise ValueError('Retained public VM boot source changed; never overwritten')
    for relative,item in sorted(names.items()):
        destination=runtime/relative
        for parent in reversed(destination.parent.relative_to(runtime).parents):
            if str(parent)!='.': private_directory(runtime/parent)
        if destination.parent!=runtime: private_directory(destination.parent)
        if destination.exists(): continue
        fd,pending=tempfile.mkstemp(prefix='.pending-boot-',dir=destination.parent)
        try:
            with os.fdopen(fd,'wb') as output:
                os.fchmod(output.fileno(),0o600)
                actual=_stream(ROOT/relative,item['size'],output=output)
                output.flush();os.fsync(output.fileno())
            if actual!=(item['sha256'],item['size']):
                raise ValueError('Installer source changed while freezing VM boot payload')
            os.link(pending,destination) # No replacement of a retained member.
        finally:
            if os.path.exists(pending):os.unlink(pending)
    _,copied_hash,_=_source(runtime,include_branding=True)
    if copied_hash!=source_hash:
        raise ValueError('Frozen VM boot payload identity is incomplete or changed')
    if service.exists() or service.is_symlink():
        info=service.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o755 or service.read_text()!=script):
            raise ValueError('Retained VM rc service changed; never overwritten')
    else:
        write_private(service,script,mode=0o755)
    if marker.exists() or marker.is_symlink():
        if read_private(marker)!=digest+'\n':
            raise ValueError('Retained VM boot permission changed')
    else: atomic_write(marker,digest+'\n')
    d.runner.run('sysrc',f'cloud_{c.instance}_{role}_enable=YES')
    return expected


def disable_vm_boot_service(deployment, *, role="office"):
    """Withdrawal never removes the frozen runtime, source evidence or rc file."""
    from .state import private_json, config_digest
    d,c=deployment,deployment.config
    d.registry._require_lock()
    path=_vm_phase_path(d,'vm-boot-service.json',role)
    if not path.exists() and not path.is_symlink(): return
    value=private_json(path)
    service=VM_RC_DIRECTORY/f'cloud_{c.instance}_{role}'
    if (not isinstance(value,dict) or value.get('schema_version')!=1 or value.get('config_sha256')!=config_digest(c)
            or value.get('service_path')!=str(service)
            or not re.fullmatch('[0-9a-f]{64}',str(value.get('service_sha256','')))):
        raise ValueError('VM boot-service removal identity changed')
    from .lifecycle import _owned_file
    current=_owned_file(service,digest=value.get('service_sha256'),mode=0o755)
    if current is None:
        cleanup=d.state/'removal-config.json'
        data=private_json(cleanup) if cleanup.exists() or cleanup.is_symlink() else {}
        prior=data.get('files',{}).get('harp_vm_service' if role == 'harp' else 'vm_service',{})
        if (data.get('config_sha256')!=config_digest(c) or prior.get('path')!=str(service)
                or prior.get('sha256')!=value.get('service_sha256')
                or prior.get('state') not in ('authorized','removed')):
            raise ValueError('Owned VM boot service is missing without authorized cleanup')
        return
    d.runner.run('sysrc',f'cloud_{c.instance}_{role}_enable=NO')


def cleanup_vm_boot_service(deployment, *, journal=None, role="office"):
    """Remove only the receipted rc hook/enable key; retain frozen code and audit."""
    from .lifecycle import _owned_file, _remove_owned_file
    from .state import Journal, private_json, config_digest
    d,c=deployment,deployment.config
    d.registry._require_lock()
    path=_vm_phase_path(d,'vm-boot-service.json',role)
    if journal is None:
        journal=Journal(d.state/'removal-config.json',c,d.progress)
    service=VM_RC_DIRECTORY/f'cloud_{c.instance}_{role}'
    service_label = 'harp_vm_service' if role == 'harp' else 'vm_service'
    enable_label = 'harp_vm_enable' if role == 'harp' else 'vm_enable'
    if not path.exists() and not path.is_symlink():
        if _owned_file(service) is not None:
            raise ValueError('Unreceipted VM boot service remains; cleanup refused')
        return
    value=private_json(path)
    if (not isinstance(value,dict) or value.get('schema_version')!=1 or value.get('config_sha256')!=config_digest(c)
            or value.get('service_path')!=str(service)
            or not re.fullmatch('[0-9a-f]{64}',str(value.get('service_sha256','')))):
        raise ValueError('VM boot-service cleanup identity changed')
    # Authenticate the hook before touching even its enable key.
    current=_owned_file(service,digest=value['service_sha256'],mode=0o755)
    prior_service=journal.data.get('files',{}).get(service_label)
    if current is not None and prior_service is not None and (
            prior_service.get('state')!='authorized' or prior_service.get('identity')!=current[1]):
        raise ValueError('VM boot service reappeared/was replaced; cleanup refused')
    key=f'cloud_{c.instance}_{role}_enable'
    result=d.runner.run('sysrc','-a',hide_output=True)
    entries=[line.partition(': ')[2] for line in result.stdout.splitlines() if line.startswith(key+': ')]
    if len(entries)>1 or (entries and entries[0] not in ('YES','NO')):
        raise ValueError('Owned VM enable entry changed; cleanup refused')
    prior=journal.data.get(enable_label)
    if prior is not None and (not isinstance(prior,dict) or prior.get('key')!=key
            or prior.get('state') not in ('authorized','removed','absent')):
        raise ValueError('VM enable cleanup checkpoint changed')
    if entries:
        if prior is not None and (prior.get('state')!='authorized' or prior.get('value')!=entries[0]):
            raise ValueError('VM enable entry reappeared/changed; cleanup refused')
        if prior is None:
            journal.data[enable_label]=dict(key=key,state='authorized',value=entries[0])
            journal.save()
        d.runner.run('sysrc','-x',key,hide_output=True)
        result=d.runner.run('sysrc','-a',hide_output=True)
        if any(line.startswith(key+': ') for line in result.stdout.splitlines()):
            raise RuntimeError('VM enable entry removal did not finish')
    journal.data[enable_label]=dict(key=key,state='removed' if entries or prior else 'absent')
    journal.save()
    _remove_owned_file(journal,service_label,service,value['service_sha256'])


def _stage_native_guest_public(deployment, name, contents, *, role="office"):
    """Stage public bootstrap inputs or a named workload's public container plan."""
    targets={'runtime':'/root/cloud-installer/runtime.json',
             'bootstrap':'/root/cloud-installer/resources/vm/bootstrap.sh'}
    if not isinstance(name,str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,62}',name) \
            or not isinstance(contents,str) or len(contents.encode())>1024**2:
        raise ValueError('Unsupported common guest payload')
    workload = vm_workload_kind(deployment.config, role=role)
    if name not in targets and name != workload:
        raise ValueError('Unsupported common guest payload')
    target=targets.get(name,'/root/cloud-installer/'+name+'-container.json')
    digest=hashlib.sha256(contents.encode()).hexdigest()
    script='set -eu; umask 077; '
    script+='for dir in /root/cloud-installer /root/cloud-installer/resources /root/cloud-installer/resources/vm; do '
    script+='[ ! -L "$dir" ]; if [ -e "$dir" ]; then [ -d "$dir" ] && [ "$(stat -c %u:%a "$dir")" = 0:700 ]; else mkdir -m 700 "$dir"; fi; done; '
    script+='temp=$(mktemp /root/cloud-installer/.public.XXXXXX); trap \'rm -f "$temp"\' EXIT; cat > "$temp"; '
    script+='[ "$(sha256sum "$temp" | cut -d " " -f 1)" = '+shlex.quote(digest)+' ]; '
    script+='target='+shlex.quote(target)+'; '
    script+='if [ -e "$target" ] || [ -L "$target" ]; then [ -f "$target" ] && [ ! -L "$target" ] && [ "$(sha256sum "$target" | cut -d " " -f 1)" = '+shlex.quote(digest)+' ]; '
    script+='else mv "$temp" "$target"; fi'
    return run_native_guest(deployment,('/bin/sh','-c',script),input=contents,timeout=30,role=role)


def _recipe_split_dns(config, role):
    """Public callback identity and the sole approved IPv4 forwarding resolver."""
    from .versions import selected_vm_workload

    recipe = selected_vm_workload(_require_vm_role(config, role))
    if not recipe["guest"]["split_dns"]:
        return None
    host = _hostname(config.public_hostname)
    if "." not in host:
        raise ValueError("HaRP callback DNS requires a fully qualified hostname")
    target = ipaddress.IPv4Address(config.frontend_callback_address if config.tls_mode == "external"
                                   else config.nextcloud_ip)
    upstream = ipaddress.IPv4Address(config.dns_server)
    guest = ipaddress.IPv4Address(_vm_settings(config, role)[-3])
    if any(value == guest or value.is_unspecified or value.is_loopback or value.is_link_local
           or value.is_multicast or value.is_reserved for value in (target, upstream)):
        raise ValueError("HaRP DNS requires usable callback and upstream addresses outside its guest")
    return {"hostname": host, "callback_address": str(target), "upstream": str(upstream)}


def _guest_bootstrap_payload(deployment, payload, *, role="office"):
    """Bind the saved guest wire to its explicit package policy, never retrofit."""
    from .package_policy import repository_current
    current = repository_current(deployment.versions)
    split_dns = _recipe_split_dns(deployment.config, role)
    fields = {'schema_version','alpine_branch','address','docker_network','managed_networks'}
    if current:
        fields.add('package_installation')
    if split_dns:
        if not current:
            raise ValueError("HaRP requires the fresh guest package policy")
        fields.add("harp_split_dns")
    if (not isinstance(payload,dict) or set(payload)!=fields
            or type(payload['schema_version']) is not int or payload['schema_version']!=1
            or payload['alpine_branch']!=deployment.versions[role+'_runtime']['guest_image']['alpine_branch']
            or payload['address']!=_vm_settings(deployment.config,role)[-3]
            or (current and payload['package_installation']!='apk')
            or (split_dns and payload["harp_split_dns"] != split_dns)):
        raise ValueError('Retained guest bootstrap identity changed')
    networks = payload['managed_networks']
    if (not isinstance(networks,list) or not 1 <= len(networks) <= GUEST_NETWORK_LIMIT
            or any(not isinstance(network,str) for network in networks) or len(networks)!=len(set(networks))):
        raise ValueError('Retained guest managed-network identity changed')
    pool = ipaddress.IPv4Network(payload['docker_network'], strict=True)
    managed = [ipaddress.IPv4Network(network, strict=True) for network in networks]
    required = [payload['address']]
    if split_dns:
        required.extend((split_dns['callback_address'], split_dns['upstream']))
    if (any(str(network) != raw for network, raw in zip(managed, networks))
            or any(not any(address in network for network in managed)
                   for address in map(ipaddress.IPv4Address, required))):
        raise ValueError('Retained guest managed-network identity changed')
    if (str(pool) != payload['docker_network'] or pool.prefixlen != 24
            or not any(pool.subnet_of(network) for network in PRIVATE_RANGES)
            or any(pool.overlaps(network) for network in managed)):
        raise ValueError('Retained Docker network overlaps managed resources; no reselection')
    return payload


def _docker_allocation_exclusions(deployment, *, role):
    c = deployment.config
    split_dns = _recipe_split_dns(c, role)
    networks = {str(config.network) for config, status in deployment.registry.entries()
                if status['state'] not in ('removed', 'removing')}
    networks.update((str(c.network), str(ipaddress.IPv4Network(c.management_network, strict=False)),
                     c.ingress_address + '/32', c.dns_server + '/32'))
    if split_dns:
        networks.add(split_dns['callback_address'] + '/32')
    return networks


def _read_guest_bootstrap(deployment, path, *, role):
    from .state import private_json
    _key_file_identity(path, limit=65536)
    payload = _guest_bootstrap_payload(deployment, private_json(path), role=role)
    pool = ipaddress.IPv4Network(payload['docker_network'])
    if any(pool.overlaps(ipaddress.IPv4Network(network))
           for network in _docker_allocation_exclusions(deployment, role=role)):
        raise ValueError('Retained Docker network now overlaps host/managed resources; no reselection')
    return payload


def _check_live_docker_bridge(deployment, payload, *, role):
    checked = run_native_guest(deployment, ('docker', 'network', 'inspect', 'bridge', '--format',
                               '{{(index .IPAM.Config 0).Subnet}}'), timeout=15, read_only=True, role=role)
    if checked.stdout.strip() != payload['docker_network']:
        raise ValueError('Running Docker bridge differs from the retained guest allocation')


def verify_native_guest_network(deployment, *, role="office"):
    """Observe allocation and live bridge without running a retained guest worker."""
    path = _vm_phase_path(deployment, 'vm-runtime.json', role)
    payload = _read_guest_bootstrap(deployment, path, role=role)
    _check_live_docker_bridge(deployment, payload, role=role)


def bootstrap_native_guest(deployment, *, role="office"):
    """Shared Alpine/OpenRC/Docker phase, with no connector/container secrets."""
    from .state import atomic_json
    from .paths import RESOURCES
    from .package_policy import repository_current
    d,c=deployment,deployment.config
    d.registry._require_lock()
    path=_vm_phase_path(d,'vm-runtime.json',role)
    wait_native_guest(d, role=role)
    if path.exists() or path.is_symlink():
        payload = _read_guest_bootstrap(d, path, role=role)
    else:
        networks = sorted(_docker_allocation_exclusions(d, role=role))
        if len(networks) > GUEST_NETWORK_LIMIT:
            raise ValueError('Guest bootstrap permits at most 256 distinct managed networks; no exclusions dropped')
        branch = d.versions[role+'_runtime']['guest_image']['alpine_branch']
        payload=dict(schema_version=1,alpine_branch=branch,address=_vm_settings(c,role)[-3],
                     docker_network=select_docker_network(networks),managed_networks=networks)
        if repository_current(d.versions):
            payload['package_installation']='apk'
        if split_dns := _recipe_split_dns(c, role):
            payload["harp_split_dns"] = split_dns
        _guest_bootstrap_payload(d,payload,role=role)
        atomic_json(path,payload)
    worker = (RESOURCES/'vm/bootstrap.sh').read_text()
    if 'harp_split_dns' in payload and '# cloud-installer capability: harp-split-dns-v1\n' not in worker:
        raise ValueError('HaRP guest worker lacks split DNS capability')
    _stage_native_guest_public(d,'runtime',json.dumps(payload,sort_keys=True,indent=2)+'\n',role=role)
    _stage_native_guest_public(d,'bootstrap',worker,role=role)
    run_native_guest(d,('/bin/sh','/root/cloud-installer/resources/vm/bootstrap.sh','/root/cloud-installer/runtime.json'),timeout=600,role=role)
    _check_live_docker_bridge(d, payload, role=role)
    return payload


def verify_native_guest_bootstrap(deployment, *, role="office"):
    """Invoke only the authenticated v1 read-only worker, never an old bootstrap ABI.

    Historical staged workers stay immutable: use their original executor rather
    than passing an unknown mode to a worker that might run its bootstrap path.
    """
    from .paths import RESOURCES
    d=deployment
    path=_vm_phase_path(d,'vm-runtime.json',role)
    payload = _read_guest_bootstrap(d, path, role=role)
    runtime_sha=hashlib.sha256((json.dumps(payload,sort_keys=True,indent=2)+'\n').encode()).hexdigest()
    worker=(RESOURCES/'vm/bootstrap.sh').read_bytes()
    if b'# cloud-installer capability: verify-complete-v1\n' not in worker:
        raise ValueError('Management artifact lacks guest read-only verification capability; use the original installer artifact')
    if "harp_split_dns" in payload and b'# cloud-installer capability: harp-split-dns-v1\n' not in worker:
        raise ValueError('HaRP guest worker lacks split DNS capability')
    worker_sha=hashlib.sha256(worker).hexdigest()
    # This is admission, not another guest validator: no writes or worker execution
    # until private path identities and the exact known-capable bytes match.
    script='set -eu; '
    script+='for dir in /root/cloud-installer /root/cloud-installer/resources /root/cloud-installer/resources/vm; do '
    script+='[ ! -L "$dir" ] && [ -d "$dir" ] && [ "$(stat -c %u:%a "$dir")" = 0:700 ] || exit 65; done; '
    script+='for file in /root/cloud-installer/runtime.json /root/cloud-installer/resources/vm/bootstrap.sh; do '
    script+='[ ! -L "$file" ] && [ -f "$file" ] && [ "$(stat -c %u:%a:%h "$file")" = 0:600:1 ] || exit 65; done; '
    script+='[ "$(sha256sum /root/cloud-installer/resources/vm/bootstrap.sh | cut -d " " -f 1)" = '+shlex.quote(worker_sha)+' ] || exit 65; '
    script+='[ "$(sha256sum /root/cloud-installer/runtime.json | cut -d " " -f 1)" = '+shlex.quote(runtime_sha)+' ] || exit 65; '
    script+='exec /bin/sh /root/cloud-installer/resources/vm/bootstrap.sh --verify-complete-v1 /root/cloud-installer/runtime.json'
    result=run_native_guest(d,('/bin/sh','-c',script),timeout=110,read_only=True,check=False,role=role)
    if result.returncode==65:
        raise ValueError('Guest read-only verification capability/owned payload differs; use the original installer artifact. Staged workers are never replaced.')
    if result.returncode:
        raise RuntimeError('Read-only guest bootstrap verification failed; no package or service changes performed')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',result.stdout.strip()):
        raise ValueError('Guest Docker bootstrap verification returned no stable version')
    _check_live_docker_bridge(d, payload, role=role)
    return result.stdout.strip()


def _guest_json(deployment, args, *, optional=False, read_only=False, role="office"):
    result=run_native_guest(deployment,args,timeout=30,check=False,read_only=read_only,role=role)
    if result.returncode:
        kind=args[1] if len(args)>=4 and args[0]=='docker' and args[2]=='inspect' and args[1] in ('container','volume','image') else None
        names=_image_reference_spellings(args[-1]) if kind=='image' else (args[-1],)
        name='(?:'+'|'.join(re.escape(value) for value in names)+')'
        pattern=(r'(?:(?:Error:|Error response from daemon:) No such '+kind+r': '+name+
                 (r'|Error response from daemon: get '+name+r': no such volume' if kind=='volume' else '')+r')\s*') if kind else r'(?!)'
        missing=re.fullmatch(pattern,getattr(result,'stderr',''))
        if optional and result.returncode==1 and result.stdout.strip() in ('','[]') and missing: return None
        raise RuntimeError('Guest Docker inspection failed; retain private diagnostics')
    try:
        value=json.loads(result.stdout)
        if not isinstance(value,list) or len(value)!=1 or not isinstance(value[0],dict): raise ValueError
        return value[0]
    except (ValueError,TypeError):
        raise ValueError('Guest Docker inspection is malformed or ambiguous') from None


def _guest_python(program):
    """Quote static worker source as one argv scalar; private data stays on stdin.

    Keep run_native_guest's control-character rejection rather than permitting
    arbitrary newlines in remote operational arguments.
    """
    if not isinstance(program,str) or not 0<len(program)<=65536 or '\0' in program:
        raise ValueError('Invalid static guest worker program')
    encoded='exec(compile('+repr(program)+', "<guest-phase>", "exec"))'
    if len(encoded)>4096:
        raise ValueError('Static guest worker exceeds the bounded argument size')
    return encoded
