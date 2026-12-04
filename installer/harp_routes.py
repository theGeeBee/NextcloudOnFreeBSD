"""Public HaRP data-plane fragments; AppAPI controls the VM directly."""

import ipaddress
import os
from pathlib import Path
import stat
from urllib.parse import urlsplit

from .client_push import apache_forwarded_for
from .harp import http_port
from .office_config import public_base_url
from .state import atomic_write


PREFIX = "/exapps/"
DENY_MARKER = "Nextcloud HaRP public route boundary"
# HaRP v0.4.8 uses the same listener for ExApps and the reserved app_api
# control namespace. Require a literal app ID in both the raw and normalized
# paths, excluding that namespace regardless of case. The suffix belongs to
# the ExApp: do not impose an installer method or subroute allowlist.
PUBLIC_APP = rf"{PREFIX}(?!(?i:app_api)(?![A-Za-z0-9_-]))[A-Za-z0-9_-]+"
# The public side never carries the Docker Engine selector. AppAPI does send
# its authenticated lifecycle requests through ordinary ExApp URLs; HaRP checks
# the shared key on those requests and removes it before forwarding upstream.
# These headers must not be stripped on the allowed ExApp path. The reserved
# app_api control path is denied both before and after URL normalization.
CONTROL_HEADERS = ("Docker-Engine-Port",)
# AppAPI 35 ExAppService::getExAppFreePort allocates 23000–23999;
# HarpService::getExAppHost returns 127.0.0.1 for the managed FRP topology.
# Do not let an authenticated app-path request choose a Docker or agent port.
FRP_APP_PORT = r"23[0-9]{3}"
PAYLOAD_NAMES = {"apache": "apache-harp.conf", "nginx": "nginx-harp.conf"}


def proxy_settings(config):
    """Validate and share only public, configuration-safe interpolation values."""
    config.validate()
    authority = urlsplit(public_base_url(config.public_url)).netloc
    upstream = f"http://{ipaddress.IPv4Address(config.harp_ip)}:{http_port()}"
    return upstream, authority, config.trusted_proxy_networks


def render_apache(config):
    """Apache application VirtualHost only; no control URL or key is proxied."""
    if not getattr(config, "has_harp", False):
        return ""
    upstream, authority, networks = proxy_settings(config)
    authorization = (
        f"%{{REQUEST_URI}} =~ m#^{PUBLIC_APP}(?:/|$)# && "
        rf"%{{THE_REQUEST}} =~ m#^[^ \t]+ {PUBLIC_APP}"
        r"(?:/[^? \t]*)?(?:[?][^ \t]*)? HTTP/[0-9.]+$#"
    )
    source = '    RequestHeader set X-Forwarded-For "expr=%{CONN_REMOTE_ADDR}"\n'
    if networks:
        peers = " || ".join(f"%{{CONN_REMOTE_ADDR}} -ipmatch '{n}'" for n in networks)
        authorization += f" && ({peers}) && {apache_forwarded_for()}"
        source = ""
    stripped = CONTROL_HEADERS + (
        "Forwarded", "X-Real-IP", "X-Client-IP", "Client-IP", "True-Client-IP", "CF-Connecting-IP",
        "X-Forwarded-Port", "X-Forwarded-Prefix", "CloudFront-Forwarded-Proto", "X-Forwarded-Server",
    )
    frp = f"req('Ex-App-Host') == '127.0.0.1' && req('Ex-App-Port') =~ m#^{FRP_APP_PORT}$#"
    return (
        "# Nextcloud application VirtualHost only; Docker control stays private.\n"
        '<LocationMatch "^/exapps(?:/|$)">\n'
        f'    Require expr "{authorization}"\n'
        '    ProxyPreserveHost On\n'
        '    ProxyAddHeaders Off\n'
        + "".join(f"    RequestHeader unset {header}\n" for header in stripped)
        + f'    RequestHeader unset Harp-Shared-Key "expr=!({frp})"\n'
        + f'    RequestHeader unset Ex-App-Port "expr=!({frp})"\n'
        + f'    RequestHeader unset Ex-App-Host "expr=!({frp})"\n'
        + f'    RequestHeader set Ex-App-Port "expr=%{{req:Ex-App-Port}}" "expr={frp}"\n'
        + f'    RequestHeader set Ex-App-Host "127.0.0.1" "expr={frp}"\n'
        + source
        + f'    RequestHeader set Host "{authority}"\n'
        + f'    RequestHeader set X-Forwarded-Host "{authority}"\n'
        + '    RequestHeader set X-Forwarded-Proto "https"\n'
        + '</LocationMatch>\n'
        # A local rejection, not a ping routed to HaRP (and its ban counters).
        + '<LocationMatch "^/exapps$">\n'
        + '    Require all denied\n'
        + f'    ErrorDocument 403 "{DENY_MARKER}"\n'
        + '</LocationMatch>\n'
        + f"ProxyPass {PREFIX} {upstream}{PREFIX} upgrade=websocket timeout=1800\n"
        + f"ProxyPassReverse {PREFIX} {upstream}{PREFIX}\n"
    )


def stage_proxy(config, target):
    """Stage only the selected pure fragment; never repair staged drift."""
    target = Path(target)
    selected = None
    if getattr(config, "has_harp", False):
        selected = PAYLOAD_NAMES.get(config.web_server)
        if selected is None:
            raise ValueError("Unknown web server for HaRP")
    for name in PAYLOAD_NAMES.values():
        if name != selected and os.path.lexists(target / name):
            raise ValueError("Unselected HaRP proxy payload exists; explicit inspection required")
    if selected is None:
        return
    if config.web_server == "nginx":
        from .nginx_routes import render_harp
        content = render_harp(config)
    else:
        content = render_apache(config)
    path = target / selected
    if os.path.lexists(path):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size != len(content) or path.read_bytes() != content.encode()):
            raise ValueError("Staged HaRP proxy fragment changed; explicit inspection required")
        return
    atomic_write(path, content)
