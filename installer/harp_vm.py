"""Dedicated Alpine HaRP appliance; AppAPI registration and public routing are separate.

Contract reviewed against Nextcloud 35 DeployConfigurations and HaRP v0.4.8
(Dockerfile, start.sh, healthcheck.sh and haproxy_agent.py). The shared socket is
the dedicated guest's local engine; neither FRP nor Docker gets a host listener.
"""

import ipaddress
import json
import re
import time
from pathlib import Path

from . import vm
from .state import atomic_json, config_digest, private_json
from .versions import selected_vm_workload

_ROOT = "/var/lib/cloud-installer/harp"
_SOCKET = "/var/run/docker.sock"
_HEX = re.compile(r"[0-9a-f]{64}")
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


def _run(d, args, **kwargs):
    return vm.run_native_guest(d, args, role="harp", **kwargs)


def _inspect(d, kind, name, *, read_only):
    return vm._guest_json(d, ("docker", kind, "inspect", name), role="harp", read_only=read_only)


def _listed(d, kind, name, *, read_only):
    options = ("--all",) if kind == "container" else ()
    field = "{{.Names}}" if kind == "container" else "{{.Name}}"
    result = _run(d, ("docker", kind, "ls", *options, "--format", field),
                  timeout=15, read_only=read_only)
    count = result.stdout.splitlines().count(name)
    if count > 1:
        raise ValueError("Ambiguous HaRP Docker inventory")
    return count == 1


def _labels(config):
    return {"org.cloud-installer.instance": config.instance,
            "org.cloud-installer.config-sha256": config_digest(config),
            "org.cloud-installer.role": "harp"}


def _label_args(labels):
    return [arg for key, value in labels.items() for arg in ("--label", key + "=" + value)]


def _callback_address(c):
    return str(ipaddress.IPv4Address(c.frontend_callback_address if c.tls_mode == "external"
                                     else c.nextcloud_ip))


def _container_spec(c, image_id, *, recipe=None):
    """Private deployment/control listener; FRP remains on the Docker bridge."""
    recipe = selected_vm_workload("harp") if recipe is None else recipe
    name, port, targets = recipe["name"], recipe["http_port"], recipe["mount_targets"]
    mounts = {targets["docker_socket"]: (_SOCKET, True), targets["certificates"]: (_ROOT + "/certs", True),
              targets["shared_key"]: (_ROOT + "/shared-key", False)}
    env = {"HP_SHARED_KEY_FILE": targets["shared_key"], "NC_INSTANCE_URL": c.public_url,
           "HP_TRUSTED_PROXY_IPS": c.nextcloud_ip + "/32",
           "HP_DOCKER_ENGINE_PORTS": str(recipe["docker_engine_port"]), "HP_EXAPP_BIND_MOUNTS_DISABLED": "true"}
    if c.ca_file:
        mounts[targets["ca"]] = (_ROOT + "/nextcloud-ca.pem", False)
        env["SSL_CERT_FILE"] = targets["ca"]
    extra_host = c.public_hostname + ":" + _callback_address(c)
    args = ["docker", "run", "--detach", "--name", name, "--hostname", name,
            "--network", recipe["network"], "--network-alias", name,
            "--publish", f"{c.harp_ip}:{port}:{port}",
            "--add-host", extra_host, "--restart", "unless-stopped",
            "--log-driver", "json-file", "--log-opt", "max-size=10m", "--log-opt", "max-file=3",
            *_label_args(_labels(c))]
    for dest, (source, writeable) in mounts.items():
        args += ["--mount", f"type=bind,source={source},target={dest}" + ("" if writeable else ",readonly")]
    for key, value in env.items():
        args += ["--env", key + "=" + value]
    return args + [image_id], mounts, env, extra_host


def _reference(deployment, recipe):
    value = deployment.versions["harp_runtime"]["container"]["reference"]
    if value != recipe["container"]["reference"]:
        raise ValueError("HaRP image is not the selected reviewed release")
    return value


def _private_receipt(path):
    vm._key_file_identity(path, limit=65536)
    return private_json(path)


def _network(d, *, require_existing):
    """Seal a separate bridge subnet and refuse uncertain create replay."""
    c = d.config
    network = selected_vm_workload("harp")["network"]
    path = d.state / "harp-docker-network.json"
    present = path.exists() or path.is_symlink()
    bootstrap = vm._guest_bootstrap_payload(
        d, _private_receipt(d.state / "harp-vm-runtime.json"), role="harp")
    occupied = (set(bootstrap["managed_networks"]) | {bootstrap["docker_network"]}
                | vm._docker_allocation_exclusions(d, role="harp"))
    listed = _listed(d, "network", network, read_only=True)
    if present:
        receipt = _private_receipt(path)
        if (not isinstance(receipt, dict) or set(receipt) != {"config_sha256", "subnet", "id"}
                or receipt["config_sha256"] != config_digest(c)
                or (receipt["id"] is not None
                    and (not isinstance(receipt["id"], str) or not _HEX.fullmatch(receipt["id"])))
                or (require_existing and receipt["id"] is None)):
            raise ValueError("Retained HaRP Docker network identity changed")
        subnet = ipaddress.IPv4Network(receipt["subnet"], strict=True)
        if (str(subnet) != receipt["subnet"] or subnet.prefixlen != 24
                or not any(subnet.subnet_of(block) for block in vm.PRIVATE_RANGES)
                or any(subnet.overlaps(ipaddress.IPv4Network(other)) for other in occupied)
                or not listed):
            raise ValueError("Retained HaRP network is missing or overlaps a managed address")
    else:
        if require_existing or listed:
            raise ValueError("HaRP Docker network is missing its original ownership receipt")
        selected = vm.select_docker_network(occupied)
        subnet = ipaddress.IPv4Network(selected)
        receipt = {"config_sha256": config_digest(c), "subnet": selected, "id": None}
        atomic_json(path, receipt)
        result = _run(d, ("docker", "network", "create", "--driver", "bridge", "--subnet", selected,
                          "--gateway", str(subnet.network_address + 1), *_label_args(_labels(c)), network),
                      timeout=30, read_only=True)
        if not _HEX.fullmatch(result.stdout.strip()):
            raise ValueError("HaRP Docker network creation did not return an exact ID")
        receipt["id"] = result.stdout.strip()
    info = _inspect(d, "network", network, read_only=True)
    identity = info.get("Id")
    if (not isinstance(identity, str) or not _HEX.fullmatch(identity)
            or receipt["id"] not in (None, identity) or info.get("Name") != network
            or info.get("Driver") != "bridge" or info.get("Scope") != "local"
            or info.get("Internal") is not False or info.get("EnableIPv6") is not False
            or info.get("Labels") != _labels(c)
            or info.get("IPAM", {}).get("Config") != [
                {"Subnet": str(subnet), "Gateway": str(subnet.network_address + 1)}]):
        raise ValueError("Live HaRP Docker bridge differs from its owned allocation")
    if not require_existing and (not present or receipt["id"] is None):
        atomic_json(path, {**receipt, "id": identity})
    return identity


_GUEST_FILES = r'''
import hmac,json,os,re,stat,sys,tempfile
from pathlib import Path
os.umask(0o077)
base=Path('/var/lib/cloud-installer')
root=base/'harp'
existing=sys.argv[1]=='verify'
try:
    data=json.load(sys.stdin)
    key=data['key']
    if not re.fullmatch(r'[0-9a-f]{64}',key):raise ValueError
    ca=data['ca']
    if ca is not None and (len(ca)>1048576 or 'PRIVATE KEY' in ca or
                           '-----BEGIN CERTIFICATE-----' not in ca):raise ValueError
    def directory(p):
        if not os.path.lexists(p):
            if existing:raise ValueError
            p.mkdir(mode=0o700)
        s=p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=0o700 or p.resolve()!=p:
            raise ValueError
    def exact(p,body):
        if not os.path.lexists(p):
            if existing:raise ValueError
            fd,tmp=tempfile.mkstemp(dir=root,prefix='.harp-')
            try:
                with os.fdopen(fd,'wb') as f:
                    f.write(body);f.flush();os.fsync(f.fileno())
                os.link(tmp,p)
                dirfd=os.open(root,os.O_RDONLY)
                try:os.fsync(dirfd)
                finally:os.close(dirfd)
            finally:os.unlink(tmp)
        s=p.lstat()
        if (not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or
                stat.S_IMODE(s.st_mode)!=0o600 or s.st_size!=len(body) or
                not hmac.compare_digest(p.read_bytes(),body)):raise ValueError
    for p in (base,root,root/'certs'):directory(p)
    exact(root/'identity',sys.argv[2].encode()+b'\n')
    exact(root/'shared-key',key.encode()+b'\n')
    p=root/'nextcloud-ca.pem'
    if ca is not None:
        bundle=Path('/etc/ssl/certs/ca-certificates.crt').read_bytes()
        if not 0<len(bundle)<1048576:raise ValueError
        exact(p,bundle.rstrip()+b'\n'+ca.strip().encode()+b'\n')
    elif os.path.lexists(p):raise ValueError
except (OSError,ValueError,TypeError,KeyError):
    sys.exit('Protected HaRP guest files missing or changed; no replacement performed')
'''


def _configure_files(d, shared_key, *, require_existing):
    if not isinstance(shared_key, str) or not _HEX.fullmatch(shared_key):
        raise ValueError("HaRP requires the original 64-hex shared key")
    ca = None
    if d.config.ca_file:
        with Path(d.config.ca_file).open() as stream:
            ca = stream.read(1024**2 + 1)
        if not 0 < len(ca) <= 1024**2 or "PRIVATE KEY" in ca or "-----BEGIN CERTIFICATE-----" not in ca:
            raise ValueError("HaRP callback trust input is not a bounded public certificate")
    _run(d, ("/usr/bin/python3", "-I", "-B", "-c", vm._guest_python(_GUEST_FILES),
             "verify" if require_existing else "prepare", config_digest(d.config)),
         input=json.dumps({"key": shared_key, "ca": ca}), timeout=30, read_only=True)


def _checked_container(info, c, image_id, network_id, *, recipe=None):
    recipe = selected_vm_workload("harp") if recipe is None else recipe
    _, mounts, env, extra_host = _container_spec(c, image_id, recipe=recipe)
    cfg, host, state = (info.get(key, {}) for key in ("Config", "HostConfig", "State"))
    identity = info.get("Id")
    name, port, network = recipe["name"], recipe["http_port"], recipe["network"]
    live_env = cfg.get("Env") or []
    settings = info.get("NetworkSettings", {})
    networks = settings.get("Networks") or {}
    endpoint = networks.get(network) or {}
    bindings = {f"{port}/tcp": [{"HostIp": c.harp_ip, "HostPort": str(port)}]}
    live_mounts = info.get("Mounts") or []
    actual_mounts = {m.get("Destination"): (m.get("Source"), m.get("RW"))
                     for m in live_mounts if m.get("Type") == "bind"}
    if (not isinstance(identity, str) or not _HEX.fullmatch(identity)
            or info.get("Name") != "/" + name or info.get("Image") != image_id or cfg.get("Image") != image_id
            or cfg.get("Hostname") != name
            or any((cfg.get("Labels") or {}).get(key) != value for key, value in _labels(c).items())
            or any([v for v in live_env if v.startswith(key + "=")] != [key + "=" + value]
                   for key, value in env.items())
            or any(v.startswith("HP_SHARED_KEY=") for v in live_env)
            or host.get("ExtraHosts") != [extra_host] or host.get("NetworkMode") != network
            or host.get("Privileged") is not False or host.get("PidMode") not in ("", None)
            or host.get("CapAdd") not in (None, []) or host.get("PortBindings") != bindings
            or any(value is not None and bindings.get(port) != value
                   for port, value in (settings.get("Ports") or {}).items())
            or host.get("RestartPolicy", {}).get("Name") != "unless-stopped"
            or host.get("LogConfig") != {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "3"}}
            or len(live_mounts) != len(mounts) or actual_mounts != mounts
            or set(networks) != {network} or endpoint.get("NetworkID") != network_id
            or name not in (endpoint.get("Aliases") or [])):
        raise ValueError("HaRP Docker workload differs from its private owned configuration")
    return identity, state


def _check_image(info, expected, container):
    cfg = info.get("Config", {})
    identity = info.get("Id")
    if (not isinstance(identity, str) or not _IMAGE_ID.fullmatch(identity)
            or expected not in (None, identity)
            or info.get("Architecture") != container["architecture"] or info.get("Os") != "linux"
            or container["reference"] not in (info.get("RepoDigests") or [])
            or cfg.get("Entrypoint") != ["start.sh"]
            or cfg.get("Healthcheck", {}).get("Test") not in (
                ["CMD-SHELL", "/healthcheck.sh"], ["CMD", "/healthcheck.sh"])):
        raise ValueError("HaRP image lacks its reviewed Linux amd64 entrypoint/healthcheck")
    return identity


def _container(d, shared_key, *, require_existing):
    d.registry._require_lock()
    if type(require_existing) is not bool or not isinstance(shared_key, str) or not _HEX.fullmatch(shared_key):
        raise ValueError("Invalid HaRP continuation or shared key")
    recipe = selected_vm_workload("harp")
    reference = _reference(d, recipe)
    c = d.config
    name = recipe["name"]
    receipt_path = d.state / "harp-container.json"
    present = receipt_path.exists() or receipt_path.is_symlink()
    expected = {"config_sha256": config_digest(c), "reference": reference}
    if present:
        receipt = _private_receipt(receipt_path)
        if (not isinstance(receipt, dict)
                or set(receipt) != {*expected, "image_id", "creation_started", "container_id"}
                or any(receipt[key] != value for key, value in expected.items())
                or not isinstance(receipt["image_id"], str) or not _IMAGE_ID.fullmatch(receipt["image_id"])
                or type(receipt["creation_started"]) is not bool
                or (receipt["container_id"] is not None and (not receipt["creation_started"]
                    or not isinstance(receipt["container_id"], str) or not _HEX.fullmatch(receipt["container_id"])))
                or (require_existing and receipt["container_id"] is None)):
            raise ValueError("Retained HaRP workload receipt changed")
    elif require_existing:
        raise ValueError("Completed HaRP workload receipt is missing")
    listed = _listed(d, "container", name, read_only=True)
    creation_started = present and receipt["creation_started"]
    if listed != creation_started:
        raise ValueError("HaRP container is unowned or its creation is uncertain; no replay")
    network_id = _network(d, require_existing=require_existing or creation_started)
    _configure_files(d, shared_key, require_existing=require_existing or creation_started)
    if present:
        image_id = receipt["image_id"]
        _check_image(_inspect(d, "image", image_id, read_only=True), image_id, recipe["container"])
    else:
        _run(d, ("docker", "pull", reference), timeout=900, read_only=True)
        image_id = _check_image(_inspect(d, "image", reference, read_only=True), None, recipe["container"])
        receipt = {**expected, "image_id": image_id, "creation_started": False, "container_id": None}
        atomic_json(receipt_path, receipt)
    if not listed:
        atomic_json(receipt_path, {**receipt, "creation_started": True})
        args, _, _, _ = _container_spec(c, image_id, recipe=recipe)
        created = _run(d, args, timeout=60, read_only=True).stdout.strip()
        if not _HEX.fullmatch(created):
            raise ValueError("HaRP container creation did not return an exact ID")
    else:
        created = receipt["container_id"]
    deadline = time.monotonic() + 120
    while True:
        info = _inspect(d, "container", name, read_only=True)
        identity, state = _checked_container(info, c, image_id, network_id, recipe=recipe)
        if created not in (None, identity):
            raise ValueError("HaRP container ID changed")
        if not require_existing and receipt["container_id"] is None:
            atomic_json(receipt_path, {**receipt, "creation_started": True, "container_id": identity})
            receipt.update(creation_started=True, container_id=identity)
        health = state.get("Health", {}).get("Status")
        if state.get("Running") is True and state.get("Status") == "running" and health == "healthy":
            break
        if (state.get("Status") not in ("created", "running", "restarting")
                or health in (None, "unhealthy") or time.monotonic() >= deadline):
            raise RuntimeError("Owned HaRP workload did not report healthy; no restart or replacement attempted")
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    result = _run(d, ("docker", "exec", identity, "curl", "--noproxy", "*", "--fail", "--silent",
                      "--max-time", "8", f"http://127.0.0.1:{recipe['docker_engine_port']}/_ping"),
                  timeout=15, read_only=True)
    if result.stdout.strip() != "OK":
        raise ValueError("HaRP's local Docker engine tunnel did not answer its readiness probe")
    return {"container_id": identity, "image_id": image_id, "health": "healthy"}


def install_harp_container(deployment, *, shared_key, require_existing=False):
    """Create once on the owned guest; future runs reconcile without pull/recreate."""
    return _container(deployment, shared_key, require_existing=require_existing)


def verify_harp_container(deployment, *, shared_key):
    """Read-only guest/container verification, distinct from AppAPI and Test Deploy."""
    return _container(deployment, shared_key, require_existing=True)


def verify_harp_callback(deployment):
    """Strict HTTPS from the owned healthy HaRP container to the Nextcloud route."""
    deployment.registry._require_lock()
    c = deployment.config
    recipe = selected_vm_workload("harp")
    receipt = _private_receipt(deployment.state / "harp-container.json")
    if not isinstance(receipt, dict) or receipt.get("config_sha256") != config_digest(c):
        raise ValueError("HaRP callback requires its original workload receipt")
    identity, image_id = receipt.get("container_id"), receipt.get("image_id")
    if (not isinstance(identity, str) or not _HEX.fullmatch(identity)
            or not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id)):
        raise ValueError("HaRP callback requires its original container identity")
    network_id = _network(deployment, require_existing=True)
    info = _inspect(deployment, "container", identity, read_only=True)
    current, state = _checked_container(info, c, image_id, network_id, recipe=recipe)
    if current != identity or state.get("Running") is not True:
        raise ValueError("HaRP callback requires its original running workload")
    args = ["docker", "exec", identity, "curl", "--disable", "--noproxy", "*", "--fail", "--silent",
            "--max-time", "12", "--write-out", r"\n%{remote_ip}\n"]
    if c.ca_file:
        args.extend(("--cacert", recipe["mount_targets"]["ca"]))
    args.append(c.public_url + "status.php")
    result = _run(deployment, args, timeout=20, read_only=True)
    try:
        body, _, peer = result.stdout.rstrip().rpartition("\n")
        status = json.loads(body)
        if (peer != _callback_address(c) or status["installed"] is not True
                or status["maintenance"] is not False or status["needsDbUpgrade"] is not False):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ValueError("HaRP's strict HTTPS callback did not return a ready Nextcloud status") from None
    return True
