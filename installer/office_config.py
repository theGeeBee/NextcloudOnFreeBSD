"""Pure office configuration rendering, including Nextcloud's Apache fragment."""

import copy
import ipaddress
from pathlib import Path
import re
from urllib.parse import urlsplit


OFFICE_PREFIXES = ("onlyoffice", "eurooffice", "collabora")
_CODE_DENY = (
    r"(?:browser/(?:[^/]+/)?admin(?:\.html)?|cool/(?:adminws|convert-to|insertfile|"
    r"getMetrics|extract-document-structure|transform-document-structure|render-search-result))(?:/|$)"
)


def public_base_url(value):
    if not isinstance(value, str) or re.search(r"[\s\\\x00-\x1f\x7f]", value):
        raise ValueError("The public URL must be a root HTTPS URL")
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment
            or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", url.netloc)):
        raise ValueError("The public URL must be a root HTTPS URL without credentials")
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError("Invalid HTTPS port")
    return f"https://{url.netloc}/"


def backend_port(value):
    if not re.fullmatch(r"[0-9]+", str(value)):
        raise ValueError("ONLYOFFICE_NGINX_PORT must be numeric")
    port = int(value)
    if not 1024 <= port <= 65535 or port in (8000, 8125, 8126, 9000):
        raise ValueError("Choose an unprivileged nginx port distinct from DocService/metrics/PHP-FPM")
    return port


def local_config(original, jwt, allow_private):
    config = copy.deepcopy(original)
    coauthoring = config.setdefault("services", {}).setdefault("CoAuthoring", {})
    token = coauthoring.setdefault("token", {})
    token["enable"] = {"browser": True, "request": {"inbox": True, "outbox": True}}
    token.setdefault("browser", {})["secretFromInbox"] = True
    for direction in ("inbox", "outbox"):
        token.setdefault(direction, {}).update({"header": "AuthorizationJWT", "inBody": False})
    secret = coauthoring.setdefault("secret", {})
    for name in ("browser", "inbox", "outbox", "session"):
        secret[name] = {"string": jwt, "file": ""}
    coauthoring.setdefault("requestDefaults", {})["rejectUnauthorized"] = True
    coauthoring.setdefault("request-filtering-agent", {}).update({
        "allowPrivateIPAddress": allow_private, "allowMetaIPAddress": False,
    })
    return config


def nginx_frontend(original, port):
    # Retain the package's static files, secure-link secret and websocket config.
    # Refuse unknown layouts rather than leave an unintended public listener.
    pattern = r"(?m)^\s*listen\s+[^;]+;"
    listeners = re.findall(pattern, original)
    normalized = {" ".join(line.split()) for line in listeners}
    if normalized != {"listen 0.0.0.0:80;", "listen [::]:80 default_server;"} or len(listeners) != 2:
        raise ValueError("Unexpected packaged ds.conf listeners; review the port before proceeding")
    replacement = iter([f"\n  listen 127.0.0.1:{backend_port(port)};", ""])
    return re.sub(pattern, lambda _: next(replacement), original)


def restrict_nginx_internal(original):
    # Apache's loopback address must not grant public users access to /internal
    # or /info. Keep the packaged deny-all directives, including version routes.
    rendered, count = re.subn(r"(?m)^\s*allow\s+127\.0\.0\.1\s*;",
                             "\n  # No localhost exception behind the Apache proxy.", original)
    if count != 2 or len(re.findall(r"\bdeny\s+all\s*;", original)) < 2:
        raise ValueError("Unexpected nginx internal/info restrictions; review the port")
    return rendered


def proxy_config(template, base_url, port):
    authority = urlsplit(public_base_url(base_url)).netloc
    return template.replace("ONLYOFFICE_PUBLIC_AUTHORITY", authority).replace(
        "ONLYOFFICE_NGINX_PORT", str(backend_port(port)))


def apache_document_proxy(backend, base_url, address, port, *, authorization=None):
    """Shared virtual-path adapter; authorization selects fresh rendering.

    Euro-Office uses the same forwarded path contract documented in
    document-server-proxy at 4df50f16ac4e5053552ee749486f76ae4fe1be50.
    """
    template = (Path(__file__).resolve().parents[1] / "resources/templates/onlyoffice/proxy.conf").read_text()
    proxy = proxy_config(template, base_url, port)
    old_backend = f"http://127.0.0.1:{port}/"
    if proxy.count(old_backend) != 2 or (backend == "eurooffice" and proxy.count("/onlyoffice") != 7):
        raise ValueError("Unexpected Apache document-server proxy template")
    proxy = proxy.replace(old_backend, f"http://{address}:{port}/")
    if backend == "eurooffice":
        proxy = proxy.replace("/onlyoffice", "/eurooffice").replace("ONLYOFFICE", "Euro-Office")
    if authorization is not None:
        previous = f"RedirectMatch 308 ^/{backend}$ /{backend}/\n"
        if proxy.count(previous) != 1 or proxy.count("Require all granted") != 1:
            raise ValueError("Unexpected Apache document-server redirect or authorization section")
        proxy = proxy.replace(previous, f"RedirectMatch 308 ^/{backend}$ {public_base_url(base_url)}{backend}/\n")
        proxy = proxy.replace("Require all granted", authorization)
    return proxy


def apache_code_proxy(base_url, address, *, authorization=None):
    # Keep CODE's service_root and its escaped WOPI URL. The later location
    # section denies private endpoints even on an otherwise authorized route.
    base = public_base_url(base_url)
    authority = urlsplit(base).netloc
    backend = f"http://{address}:8081/collabora/"
    redirect = "/collabora/" if authorization is None else base + "collabora/"
    return ('# Included inside the existing NC VirtualHost; CODE service_root=/collabora.\n'
            'AllowEncodedSlashes NoDecode\n'
            f'RedirectMatch 308 ^/collabora$ {redirect}\n'
            f'<Location /collabora/>\n    {authorization or "Require all granted"}\n'
            '    RequestHeader set X-Forwarded-Proto "https"\n'
            f'    RequestHeader set X-Forwarded-Host "{authority}"\n'
            '    RequestHeader unset X-Forwarded-Prefix\n    ProxyAddHeaders Off\n</Location>\n'
            f'ProxyPass /collabora/ {backend} nocanon upgrade=websocket timeout=3600\n'
            f'ProxyPassReverse /collabora/ {backend}\n'
            f'<LocationMatch "(?i)^/collabora/{_CODE_DENY}">\n'
            '    Require all denied\n</LocationMatch>\n')


def apache_office_denials(backend="none"):
    """App-vhost fragment reserving all unselected office namespaces."""
    if backend not in (*OFFICE_PREFIXES, "none"):
        raise ValueError("Unknown office backend")
    unselected = "|".join(name for name in OFFICE_PREFIXES if name != backend)
    return (f'<LocationMatch "^/(?:{unselected})(?:/|$)">\n'
            '    Require all denied\n</LocationMatch>\n')


def render_apache_office(config):
    """Render one fresh app-vhost include for the selected office profile."""
    config.validate()
    backend = config.backend
    closed = apache_office_denials(backend)
    if backend == "none":
        return closed

    address = ipaddress.IPv4Address(config.onlyoffice_ip)
    authorization = "Require all granted"
    if config.tls_mode == "external":
        # The app catch-all also admits private callback peers; office proxy
        # routes must admit only the physical peers of the HTTPS frontend.
        peers = " || ".join(
            f"%{{CONN_REMOTE_ADDR}} -ipmatch '{net}'" for net in config.trusted_proxy_networks)
        authorization = f'Require expr "{peers}"'
    # Fresh adapters use a fixed HTTPS redirect rather than reconstructing
    # the scheme and authority from the possibly HTTP backend request.
    if backend == "collabora":
        return closed + apache_code_proxy(config.public_url, address, authorization=authorization)
    return closed + apache_document_proxy(backend, config.public_url, address, 8081,
                                          authorization=authorization)
