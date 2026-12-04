"""Fresh AppAPI/HaRP identity and the secret-safe Nextcloud integration."""

import json

from .versions import object_fields, selected_vm_workload, validate_guest_image


def validate_runtime(runtime, *, policy=None):
    object_fields(runtime, ("guest_image", "container"), label="HaRP runtime")
    image = validate_guest_image(runtime["guest_image"])
    recipe = selected_vm_workload("harp", policy)
    if (not image["url"].startswith(recipe["guest_image"]["directory"])
            or runtime["container"] != recipe["container"]):
        raise ValueError("HaRP requires the reviewed official image and Alpine cloud guest selection")
    return runtime


def frp_address(recipe):
    return f"{recipe['name']}:{recipe['frp_port']}"


def http_port():
    return selected_vm_workload("harp")["http_port"]


def appapi(deployment, *, register=False):
    """Run the original AppAPI command or verify its installed config as www."""
    config = deployment.config
    if not config.has_harp or "app_installation" not in deployment.versions:
        raise ValueError("HaRP registration requires the selected fresh AppAPI profile")
    recipe = selected_vm_workload("harp")
    payload = {"ip": config.harp_ip, "net": recipe["network"], "frp": frp_address(recipe),
               "harp_shared_key": deployment.secrets["harp_shared_key"]}
    phase = "harp-register" if register else "harp-verify"
    result = deployment.jail(
        config.nextcloud_jail, "/bin/sh", "-c",
        "ulimit -c 0; exec /usr/bin/mdo -u www /usr/local/bin/php "
        "-d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 "
        f"/usr/local/libexec/cloud-nextcloud-bootstrap.php {phase} 3< /root/cloud-installer/runtime.json",
        input=json.dumps(payload), hide_output=True, check=False, timeout=90,
    )
    if result.returncode != 0:
        raise RuntimeError("HaRP AppAPI registration, readback or connectivity verification failed; "
                           "the managed daemon was not overwritten")
