"""Private rc worker for completed VM instances, not an operator entrypoint.

No enrollment, install/resume, package bootstrap, discovery or recovery is done.
The RC caller pins its retained frozen public payload, not the operator's download
path. A standalone identity check precedes package imports; source drift refuses
startup, and the worker rechecks the saved identity before runtime commands.
Use install.sh for all operator workflows. Publication requires completed
integration/restart/readiness phases; native acceptance is a separate test gate.
"""

import re
import os
import stat
import subprocess
import sys

from .deploy import Deployment, COMPLETE_MESSAGE
from .host import Runner, read_private, require_host
from .vm import _require_vm_boot_journal, start_native_vm, stop_native_vm, vm_workload_kind
from .state import OperationLockBusy, Registry, config_digest


def run(action, instance, *, registry, runner, role="office"):
    if action not in ('start','stop') or not isinstance(instance,str) or not re.fullmatch(r'[a-z][a-z0-9]{0,7}',instance):
        raise ValueError('Invalid private VM boot action/identity')
    if role not in ('office', 'harp'):
        raise ValueError('Invalid private VM boot role')
    require_host(runner)
    for path in (registry.root,registry.instance_path(instance)):
        info=path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode & 0o077
                or path.resolve(strict=True)!=path):
            raise ValueError('Private existing VM instance state is required')
    with registry.locked(create=False):
        config=registry.load(instance)
        if vm_workload_kind(config, role=role) is None:
            raise ValueError(f'This instance has no managed {role} VM')
        # No secrets are loaded by boot/shutdown; Docker retains its private
        # configuration. The existing Deployment verifies the saved version lock.
        deployment=Deployment(config,{},runner,registry=registry)
        deployment.require_original_artifact()
        status=registry.status(instance)
        if action=='stop':
            if status['state'] not in ('ready','removing','installing','failed'):
                raise ValueError('Unallocated/removed instance is not a boot-service shutdown target')
            return stop_native_vm(deployment, role=role)
        digest=config_digest(config)
        marker = 'harp-allow-vm-start' if role == 'harp' else 'allow-vm-start'
        if (status['state']!='ready' or read_private(deployment.state/'complete')!=COMPLETE_MESSAGE
                or read_private(deployment.state/marker)!=digest+'\n'):
            raise ValueError('VM boot requires a completed ready instance and bound permission')
        _require_vm_boot_journal(deployment, digest, role=role, starting=True)
        deployment.require_control_resolution()
        deployment.require_running_jail(config.nextcloud_jail)
        return start_native_vm(deployment, role=role)


def main(argv=None):
    argv=sys.argv[1:] if argv is None else argv
    if len(argv) not in (2, 3) or len(argv) == 3 and argv[2] != 'harp':
        print('Private VM rc worker requires an action and instance; use install.sh for operator workflows.',file=sys.stderr)
        return 1
    try:
        run(argv[0],argv[1],registry=Registry(),runner=Runner(), role=argv[2] if len(argv) == 3 else 'office')
    except OperationLockBusy:
        stage = 'operation-lock-busy'
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError):
        stage = 'worker-failure'
    else:
        return 0
    # Fixed labels only: dependency errors can contain private output or argv.
    print(f'Office VM boot/shutdown refused [{stage}]; retain private instance state and inspect with install.sh.',
          file=sys.stderr)
    return 1


if __name__=='__main__':
    raise SystemExit(main())
