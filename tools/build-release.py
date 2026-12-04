#!/usr/bin/env python3
"""Build a reproducible, allowlisted release payload using only Python stdlib."""

import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import shlex
import tarfile
from urllib.parse import unquote, urlsplit


ROOT_FILES = ("install.sh", "LICENSE", "pyproject.toml", "README.md")
# Documentation and tests stay in the development repository, not the release.

# First-stage transport only. The authenticated payload owns policy checks and
# pkg/Python consent. No downloaded shell script, alternate installer or Python
# interpreter is needed before this has retained/extracted the trusted artifact.
RELEASE_COMMAND = r'''set +x
set +v
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH
unset SSL_NO_VERIFY_PEER SSL_NO_VERIFY_HOSTNAME SSL_ALLOW_SSL3 TAR_OPTIONS TAR_READER_OPTIONS TAR_WRITER_OPTIONS
fail() { printf "Error: %s\n" "$*" >&2; exit 1; }
trap "exit 129" HUP
trap "exit 130" INT
trap "exit 143" TERM
[ "$(id -u)" = 0 ] || fail "Run as root on the destination FreeBSD host"
[ "$(uname -s)" = FreeBSD ] || fail "FreeBSD is required"
[ "$(sysctl -n security.jail.jailed)" = 0 ] || fail "Run outside a jail"
[ -t 0 ] && [ -t 1 ] || fail "An interactive terminal is required"
for path in /var/db/cloud-installer/lifecycle /var/db/cloud-installer/maintenance/pending.json; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || fail "Use the retained manager for lifecycle/recovery state"
done
check_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] || fail "Unsafe directory: $1"
    metadata=$(stat -f %u:%Lp "$1") || fail "Cannot inspect directory: $1"
    case "$metadata" in 0:*) ;; *) fail "Directory must be root-owned: $1" ;; esac
    mode=${metadata#0:}
    case "$mode" in ""|*[!0-7]*) fail "Invalid directory mode" ;; esac
    [ "$((0$mode & 022))" = 0 ] || fail "Directory is group/other writable: $1"
    [ "$2" != private ] || [ "$mode" = 700 ] || fail "Directory must be mode 0700: $1"
}
umask 077
for path in / /var /var/db; do check_dir "$path" ancestor; done
for path in /var/db/cloud-installer /var/db/cloud-installer/downloads; do
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then mkdir -m 700 "$path" || fail "Cannot create private cache"; fi
    check_dir "$path" private
done
stage=$(mktemp -d "/var/db/cloud-installer/downloads/$2.XXXXXXXX") || fail "Cannot create release directory"
check_dir "$stage" private
archive=$stage/release.tar.gz
printf "Retaining release at: %s\n" "$stage" >&2
(ulimit -f 131072 || exit 1; exec fetch -T 60 -o "$archive" "$1") || fail "Download failed; retained directory: $stage"
actual=$(sha256 -q "$archive") || fail "Cannot hash downloaded archive"
[ "$actual" = "$2" ] || fail "SHA256 mismatch; nothing extracted or executed"
tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$stage" || fail "Extraction failed; retained directory: $stage"
payload=$stage/cloud-installer
check_dir "$payload" private
for path in install.sh installer/main.py resources/versions.json; do
    [ -f "$payload/$path" ] && [ ! -L "$payload/$path" ] || fail "Incomplete release payload"
done
printf "Verified release ready: %s\n" "$payload" >&2
exec /bin/sh "$payload/install.sh" install'''


def validate_release_url(value):
    if not isinstance(value, str) or not value.isascii() or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Use a pinned HTTPS release archive URL without whitespace or controls")
    try:
        url = urlsplit(value)
        # Accessing port also rejects malformed bracket/port syntax.
        port = url.port
    except ValueError:
        raise ValueError("Invalid HTTPS release URL") from None
    path = unquote(url.path).lower()
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.query or url.fragment or not path.endswith(".tar.gz")
            or (port is not None and not 1 <= port <= 65535)
            or re.search(r"(?:^|[/_.-])(?:latest|main|master|head|trunk)(?:$|[/_.-])", path)
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
            or "/refs/heads/" in path or any(part in (".", "..") for part in path.split("/"))):
        raise ValueError("Use a versioned HTTPS release archive URL, not credentials/query/fragment or a mutable branch/latest URL")
    return value


def install_command(url, digest):
    validate_release_url(url)
    if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        raise ValueError("SHA256 must contain exactly 64 hexadecimal digits")
    return "/bin/sh -c " + shlex.quote(RELEASE_COMMAND) + " cloud-installer-release " + shlex.quote(url) + " " + shlex.quote(digest.lower())
NEXTCLOUD_TEMPLATES = (
    "certbot-cron", "certbot-deploy", "challenge.conf", "cloud_php_dirs", "httpd.conf",
    "https.conf", "external.conf", "my.cnf", "mysql-flush-logs", "newsyslog.conf", "packages.txt",
    "php-fpm.conf", "php.ini", "redis.conf", "www-crontab", "www.conf",
    "www-none.conf", "https-none.conf", "external-none.conf",
    "client-push.rc",
    "nginx.conf", "nginx-challenge.conf", "nginx-https.conf", "nginx-external.conf",
    "nginx-app.conf", "nginx-certbot-deploy", "nginx-newsyslog.conf",
)
ONLYOFFICE_TEMPLATES = (
    "nginx.conf", "proxy.conf", "supervisord.conf",
)
TALK_TEMPLATES = (
    "events.jcfg", "janus.jcfg", "nats.conf", "signaling.conf",
    "turnserver.conf", "videoroom.jcfg", "websockets.jcfg",
    "cloud_talk_runtime.rc", "cloud-talk-log-reopen.sh",
)

# The current build inventory is both the selection and the requirement. The
# pre-import archive verifier deliberately has a different, historical minimum.
PAYLOAD = (
    *ROOT_FILES, "tools/build-release.py",
    *("installer/" + name + ".py" for name in """
        __init__ bastille bounded_process client_push compatibility config dashboard deploy discovery
        enrollment enrollment_start firewall generations harp harp_routes harp_vm host initialization iocage
        jail_updates legacy_remove lifecycle main maintenance maintenance_admission maintenance_cancellation
        maintenance_candidate maintenance_execution maintenance_fence maintenance_generations maintenance_inspection
        maintenance_journal maintenance_native maintenance_opening maintenance_operations maintenance_pkg_layout
        maintenance_preflight maintenance_publication maintenance_staging maintenance_state maintenance_update
        maintenance_validation management network nextcloud_update nginx_routes office office_config office_vm operations
        package_policy package_security paths plugins recovery_export recovery_sets region_ui regions resolution
        runtime_inventory security_assessment security_reports self_update service_deadlines service_execution
        service_runtime services state talk talk_proxy ui updates upgrade upgrade_backup upgrade_native upgrade_nextcloud
        upgrade_packages version_runtime versions vm vm_boot wizard
    """.split()),
    *("resources/jails/" + name for name in (
        "maintenance.php", "nextcloud-bootstrap.php", "nextcloud-cron-fence.php", "nextcloud-uninstall-metadata.php",
        "nextcloud.sh", "onlyoffice.sh", "runtime-inventory.php", "ssh.sh", "talk-runtime.py", "talk.sh", "versions.sh",
    )),
    *("resources/templates/nextcloud/" + name for name in NEXTCLOUD_TEMPLATES),
    *("resources/templates/onlyoffice/" + name for name in ONLYOFFICE_TEMPLATES),
    *("resources/templates/talk/" + name for name in TALK_TEMPLATES),
    "resources/versions.json", "resources/tested-versions.json", "resources/countries.json", "resources/timezones.json",
    "resources/native-services.json", "resources/plugins/onlyoffice.json", "resources/packages/fonts.txt",
    "resources/ui/brand.theme", "resources/vm/bootstrap.sh",
    *("assets/branding/nextcloud/" + name for name in ("logo.png", "logoheader.png", "favicon.png", "background.jpg")),
    *("examples/" + name for name in (
        "config.json", "external-proxy.json", "nextcloud-only.json", "eurooffice.json", "collabora.json",
    )),
)


def payload_files(root):
    """Return all required files, without reading unrelated checkout entries."""
    files = sorted({root / name for name in PAYLOAD})
    for path in files:
        relative = path.relative_to(root)
        if path.is_symlink() or any(parent.is_symlink() for parent in path.parents if parent != root):
            raise ValueError(f"Release payload must not contain symlinks: {relative}")
        if not path.exists():
            raise ValueError(f"Required release files or resources are missing: {relative}")
        if not path.is_file():
            raise ValueError(f"Release payload must contain regular files: {relative}")
    return files


def build_release(root, output):
    root, output = Path(root).resolve(), Path(output)
    if output.suffixes[-2:] != [".tar", ".gz"]:
        raise ValueError("Choose an output filename ending in .tar.gz")
    if output.exists() or output.is_symlink():
        raise ValueError("Output already exists; choose a new archive path")
    files = payload_files(root)
    directories = {"cloud-installer"}
    for path in files:
        relative = Path("cloud-installer") / path.relative_to(root)
        directories.update(parent.as_posix() for parent in relative.parents if parent != Path("."))
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as raw:
        try:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                    for name in sorted(directories):
                        info = tarfile.TarInfo(name)
                        info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
                        archive.addfile(info)
                    for path in files:
                        data = path.read_bytes()
                        info = tarfile.TarInfo("cloud-installer/" + path.relative_to(root).as_posix())
                        info.size, info.mtime = len(data), 0
                        info.mode = 0o755 if data.startswith(b"#!") else 0o644
                        archive.addfile(info, io.BytesIO(data))
        except BaseException:
            output.unlink()
            raise
    with output.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path,
                        help="Explicit archive path, for example dist/cloud-installer.tar.gz (must not exist)")
    parser.add_argument("--url", help="Publisher-reviewed pinned HTTPS URL for these exact bytes; print the base-only installation command")
    args = parser.parse_args(argv)
    try:
        if args.url is not None:
            validate_release_url(args.url)
        digest = build_release(Path(__file__).resolve().parents[1], args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Release build failed: {error}\n")
    print(f"{digest}  {args.output}")
    if args.url is not None:
        print("\nPublish the exact archive and this command through a trusted channel; URL availability is not verified:\n")
        print(install_command(args.url, digest))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
