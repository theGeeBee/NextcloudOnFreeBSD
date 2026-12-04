#!/bin/sh
# Nextcloud VNET jail worker (root), consuming the host's immutable version plan.
# Payload: /root/cloud-installer/{runtime.json,installer/,resources/,tls/}.
# runtime.json and the chosen office/Talk proxy includes are PUBLIC but private-mode.
# Host streams ONLY phase-specific secret JSON on stdin (never an argv value):
#   prepare / publish: no input
#   database / checkpoint-ready: {"db_password":...}
#   install: {"admin_password":...,"db_password":...}
#   finish: {"apps":{"onlyoffice":{...including jwt_secret...}}}; none: no input
#   native-v1 finish: {"connector":{jwt_secret?},"talk":{signaling_secret,turn_secret}?}
# The host owns serialization, immutable manifests, mounts and phase checkpoints.
# Interrupted NC table initialization requires explicit coherent checkpoint
# recovery; this worker never removes/restores application data to make a retry fit.
set +x
set +v
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
ulimit -c 0

fail() { printf '%s\n' "Nextcloud worker: $*" >&2; exit 1; }
[ "$#" -eq 1 ] || fail 'Usage: sh resources/jails/nextcloud.sh prepare|database|checkpoint-ready|install|apps|branding|publish|finish|verify_harp_frontend'
mode=$1
case "$mode" in prepare|database|checkpoint-ready|install|publish|apps|branding|finish|verify_harp_frontend) ;; *) fail 'Unknown phase.' ;; esac
[ "$(id -u)" -eq 0 ] || fail 'Run as root inside the Nextcloud jail.'
[ "$(uname -s)" = FreeBSD ] || fail 'The selected FreeBSD target is required.'
[ "$(sysctl -n security.jail.jailed)" = 1 ] || fail 'Refusing to run outside a jail.'
command -v mdo >/dev/null 2>&1 || fail 'The FreeBSD base mdo utility is required.'

PAYLOAD=/root/cloud-installer
RUNTIME=$PAYLOAD/runtime.json
TEMPLATES=$PAYLOAD/resources/templates/nextcloud
BOOTSTRAP=$PAYLOAD/resources/jails/nextcloud-bootstrap.php
PG_HELPER=/usr/local/libexec/cloud-nextcloud-database.php
APP=/usr/local/www/nextcloud
STATE=/var/db/cloud-installer
HELPER=/usr/local/libexec/cloud-nextcloud-bootstrap.php
CRON_HELPER=$PAYLOAD/resources/jails/nextcloud-cron-fence.php
NGINX=/usr/local/etc/nginx/cloud-installer
stage=
cron_fenced=0
antivirus_active=0
push_active=0
control_uncertain=0
# Bound only rc controls, never the package/configuration worker. -f deliberately
# waits for the launcher, not its successful daemon descendants. It does NOT
# prove descendant cleanup: exit70 asks the host to contain this exact jail.
service() {
    [ "$#" -eq 2 ] || exit 70
    case "$1" in cron|clamav_freshclam|clamav_clamd|cloud_notify_push|mysql-server|postgresql|cloud_postgresql_dirs|redis|cloud_php_dirs|apache24|nginx|php_fpm) ;; *) exit 70 ;; esac
    case "$2" in
        status|onestatus) control_seconds=10 ;;
        start|onestart|graceful) control_seconds=60; [ "$1" != postgresql ] || control_seconds=75 ;;
        reload) [ "$1" = nginx ] || exit 70; control_seconds=60 ;;
        stop|onestop) case "$1" in mysql-server|postgresql) control_seconds=180 ;; *) control_seconds=90 ;; esac ;;
        oneinitdb) [ "$1" = postgresql ] || exit 70; control_seconds=180 ;;
        *) control_uncertain=1; exit 70 ;;
    esac
    control_result=0
    # Reserve42 only for an actually completed native stopped status. timeout's
    # own setup/fork/redirection failure1 must never mean absent -> start/write.
    /usr/bin/timeout -f -k 5s "${control_seconds}s" /bin/sh -c '
        case "$1:$2" in
            apache24:onestatus)
                # service(8) also returns 1 on dispatch errors. Only the exact
                # rc.subr stopped report permits replacing the bootstrap files.
                report=$(/usr/sbin/service "$@" < /dev/null 2>&1)
                native_status=$?
                printf "%s\n" "$report"
                case "$native_status:$report" in
                    0:*) exit 0 ;;
                    "1:apache24 is not running.") exit 42 ;;
                    *) exit 70 ;;
                esac ;;
            postgresql:status|postgresql:onestatus)
                # rc.subr collapses pg_ctl status3 (stopped) and other
                # failures to 1; observe the native status directly.
                /usr/bin/mdo -u postgres /usr/local/bin/pg_ctl -D /var/db/postgres/data status < /dev/null ;;
            *) /usr/sbin/service "$@" < /dev/null ;;
        esac
        native_status=$?
        case "$native_status:$1:$2" in
            0:*) exit 0 ;;
            3:postgresql:status|3:postgresql:onestatus) exit 42 ;;
            1:postgresql:status|1:postgresql:onestatus) exit 70 ;;
            1:*:status|1:*:onestatus) exit 42 ;;
            *) exit 70 ;;
        esac
    ' service-control "$@" < /dev/null \
        >> "$STATE/service-control.log" 2>&1 || control_result=$?
    case "$2:$control_result" in
        *:0) return 0 ;;
        status:42|onestatus:42) return 1 ;;
        *) control_uncertain=1; printf '%s\n' 'Service control uncertain; owned-jail containment required.' >&2; exit 70 ;;
    esac
}

restart_fpm() {
    # Explicit 150s nominal policy: stop90 + start60; observations separately10.
    # Do not start a replacement until both rc status and process closure agree.
    service php_fpm onestop
    if service php_fpm onestatus >/dev/null 2>&1; then
        control_uncertain=1; exit 70
    fi
    fpm_closed=0
    /usr/bin/timeout -f -k 5s 10s /usr/bin/pgrep -x php-fpm < /dev/null >/dev/null 2>&1 || fpm_closed=$?
    [ "$fpm_closed" -eq 1 ] || { control_uncertain=1; exit 70; }
    service php_fpm onestart
    service php_fpm onestatus >/dev/null 2>&1 || { control_uncertain=1; exit 70; }
    [ -S /var/run/php-fpm/nextcloud.sock ] || { control_uncertain=1; exit 70; }
    if [ "$version_office_backend" != none ]; then
        [ -S /var/run/php-fpm/office-callback.sock ] || { control_uncertain=1; exit 70; }
    fi
}

cleanup() {
    result=$?
    if [ "$result" -eq 0 ] || [ "$control_uncertain" = 1 ]; then
        # Successful phases already established their intended service state.
        # In particular, prepare leaves cron disabled and stopped by close_cron.
        # Never race another rc action after timeout/cancellation. Host owns the
        # jail boundary; temporary stage cleanup cannot reopen application writes.
        [ -z "$stage" ] || rm -rf "$stage"
        return "$result"
    fi
    if [ "$cron_fenced" = 1 ]; then
        # Never reopen scheduling on failure/cancellation, including a partially
        # successful activation. The host also stops the owned jail on failure.
        sysrc cron_enable=NO < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 || :
        if service cron onestatus < /dev/null >/dev/null 2>&1; then
            service cron onestop < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
        fi
    fi
    if [ "$antivirus_active" = 1 ]; then
        sysrc clamav_clamd_enable=NO clamav_freshclam_enable=NO < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 || :
        for scanner_service in clamav_freshclam clamav_clamd; do
            if service "$scanner_service" onestatus < /dev/null >/dev/null 2>&1; then
                service "$scanner_service" onestop < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
            fi
        done
    fi
    if [ "$push_active" = 1 ]; then
        sysrc cloud_notify_push_enable=NO < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 || :
        if service cloud_notify_push onestatus < /dev/null >/dev/null 2>&1; then
            service cloud_notify_push onestop < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
        fi
    fi
    [ -z "$stage" ] || rm -rf "$stage"
    return "$result"
}
trap cleanup EXIT
trap 'control_uncertain=1; exit 70' HUP INT TERM

private_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || fail 'A required private-mode input is missing or is a symlink.'
    case "$(stat -f '%u:%Lp' "$1")" in 0:600|0:400) ;; *) fail 'Private-mode inputs must be root-owned mode 0600 or 0400.' ;; esac
    [ "$(stat -f '%z' "$1")" -le "${2:-65536}" ] || fail 'Input exceeds the size limit.'
}

private_file "$RUNTIME"
[ -d "$PAYLOAD" ] && [ ! -L "$PAYLOAD" ] || fail 'Missing payload directory.'
[ "$(stat -f '%u:%Lp' "$PAYLOAD")" = 0:700 ] || fail 'The payload directory must be root-owned mode 0700.'
[ -f "$BOOTSTRAP" ] || fail 'Incomplete installer payload.'
[ -f "$PAYLOAD/resources/jails/versions.sh" ] && [ ! -L "$PAYLOAD/resources/jails/versions.sh" ] \
    || fail 'The trusted version helper is missing.'
case "$(stat -f '%u:%Lp' "$PAYLOAD/resources/jails/versions.sh")" in
    0:400|0:444|0:555|0:600|0:644|0:700|0:755) ;;
    *) fail 'The version helper must be root-owned and not writable by other users.' ;;
esac
. "$PAYLOAD/resources/jails/versions.sh"
version_load nextcloud
version_environment
case "$version_database_engine" in
    mariadb) DB_DATA=/var/db/mysql; DB_LOG=/var/log/mysql ;;
    postgresql) DB_DATA=/var/db/postgres/data; DB_LOG=/var/log/postgresql ;;
    *) fail 'Unknown database engine.' ;;
esac
for directory in "$APP" /var/nc-data "$DB_DATA" "$DB_LOG" /var/log /var/nc-tmp; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || fail "Missing persistent directory: $directory"
done

# All ordinary helper/occ/package/service calls explicitly avoid consuming the
# host's secret pipe. Only the dedicated secret-input helpers inherit it.
json() { /usr/local/bin/php -d display_errors=0 -d log_errors=0 "$BOOTSTRAP" "$@" < /dev/null; }
occ() { mdo -u www /usr/local/bin/php "$APP/occ" --no-interaction "$@"; }
render() {
    template=$1
    if [ "$version_office_backend" = none ]; then
        case "$template" in https.conf|external.conf) template=${template%.conf}-none.conf ;; esac
    fi
    json render "$TEMPLATES/$template" > "$stage/$1"
}

select_web_server() {
    web_server=$(json web-server)
    case "$web_server" in
        apache) web_service=apache24 ;;
        nginx) web_service=nginx ;;
        *) fail 'Unknown web server.' ;;
    esac
}

check_harp_proxy() (
    # Keep verification observational. Only finish may install these bytes,
    # under the existing jail worker and host operation locks.
    case "$1" in install|verify) ;; *) fail 'Invalid HaRP proxy action.' ;; esac
    harp_selected=$2
    case "$harp_selected" in yes|no) ;; *) fail 'Invalid HaRP proxy selection.' ;; esac
    for harp_web in apache nginx; do
        harp_source="$PAYLOAD/$harp_web-harp.conf"
        case "$harp_web" in
            apache) harp_target=/usr/local/etc/apache24/cloud-harp.conf ;;
            nginx) harp_target="$NGINX/routes/harp.conf" ;;
        esac
        if [ "$harp_selected" != yes ] || [ "$web_server" != "$harp_web" ]; then
            if [ -e "$harp_source" ] || [ -L "$harp_source" ] \
                || [ -e "$harp_target" ] || [ -L "$harp_target" ]; then
                fail 'Unselected HaRP proxy fragment exists; explicit inspection required.'
            fi
            continue
        fi
        private_file "$harp_source"
        [ -s "$harp_source" ] && [ "$(stat -f '%u:%g:%Lp:%l' "$harp_source")" = 0:0:600:1 ] \
            || fail 'HaRP proxy payload protection differs.'
        if [ "$1" = install ] && [ ! -e "$harp_target" ] && [ ! -L "$harp_target" ]; then
            install -S -o root -g wheel -m 600 "$harp_source" "$harp_target" < /dev/null \
                || fail 'Cannot install HaRP proxy fragment.'
        fi
        private_file "$harp_target"
        [ "$(stat -f '%u:%g:%Lp:%l' "$harp_target")" = 0:0:600:1 ] \
            && cmp -s "$harp_source" "$harp_target" < /dev/null \
            || fail 'Installed HaRP proxy fragment changed; explicit inspection required.'
    done
)
prepare_nginx() {
    for directory in "$NGINX" "$NGINX/routes"; do
        if [ -e "$directory" ] || [ -L "$directory" ]; then
            [ -d "$directory" ] && [ ! -L "$directory" ] \
                && [ "$(stat -f '%u:%g:%Lp' "$directory")" = '0:0:755' ] \
                || fail 'Managed Nginx include directory ownership changed.'
        else
            install -d -o root -g wheel -m 755 "$directory"
        fi
    done
    install -d -o root -g wheel -m 750 /var/log/nginx
    install -d -o www -g www -m 700 /var/nc-tmp/nginx
    for log in /var/log/nginx/cloud-access.log /var/log/nginx/cloud-error.log; do
        [ -e "$log" ] || install -o root -g wheel -m 640 /dev/null "$log"
    done
    install -o root -g wheel -m 644 "$TEMPLATES/nginx-newsyslog.conf" \
        /usr/local/etc/newsyslog.conf.d/cloud-nextcloud-nginx.conf
    sed -i '' '\@^/var/log/httpd-@d' /usr/local/etc/newsyslog.conf.d/cloud-nextcloud.conf
    stage_nginx_candidate
    render nginx-app.conf
    render nginx-challenge.conf
    private_file "$PAYLOAD/nginx-office-closed.conf"
    cp "$stage/nginx-app.conf" "$nginx_candidate/app.conf"
    cp "$stage/nginx-challenge.conf" "$nginx_candidate/vhost.conf"
    cp "$PAYLOAD/nginx-office-closed.conf" "$nginx_candidate/routes.conf"
    : > "$nginx_candidate/servers.conf"
    test_nginx_candidate
    install -S -o root -g wheel -m 644 "$stage/nginx.conf" /usr/local/etc/nginx/nginx.conf
    install -S -o root -g wheel -m 644 "$nginx_candidate/app.conf" "$NGINX/app.conf"
    install -S -o root -g wheel -m 644 "$nginx_candidate/vhost.conf" "$NGINX/vhost.conf"
    install -S -o root -g wheel -m 600 "$nginx_candidate/routes.conf" "$NGINX/routes.conf"
    install -S -o root -g wheel -m 600 "$nginx_candidate/servers.conf" "$NGINX/servers.conf"
}

stage_nginx_candidate() {
    # Relative managed includes resolve from nginx.conf, so the parser can
    # test the same layout in the private stage without editing live files.
    nginx_candidate="$stage/cloud-installer"
    mkdir "$nginx_candidate"
    render nginx.conf
}

test_nginx_candidate() {
    /usr/local/sbin/nginx -t -c "$stage/nginx.conf" < /dev/null
}

stage_nginx_application() {
    stage_nginx_candidate
    cmp -s "$stage/nginx.conf" /usr/local/etc/nginx/nginx.conf \
        || fail 'Managed Nginx main configuration changed before publication.'
    render nginx-app.conf
    cmp -s "$stage/nginx-app.conf" "$NGINX/app.conf" \
        || fail 'Managed Nginx application configuration changed before publication.'
    cp "$stage/nginx-app.conf" "$nginx_candidate/app.conf"
    if [ "$1" = external ]; then vhost=nginx-external.conf; else vhost=nginx-https.conf; fi
    render "$vhost"
    cp "$stage/$vhost" "$nginx_candidate/vhost.conf"
}

publish_nginx() {
    stage_nginx_application "$tls_mode"
    cp "$NGINX/routes.conf" "$NGINX/servers.conf" "$nginx_candidate/"
    test_nginx_candidate
    install -S -o root -g wheel -m 644 "$nginx_candidate/vhost.conf" "$NGINX/vhost.conf"
}

finish_nginx_routes() {
    tls_mode=$(json get tls_mode)
    stage_nginx_application "$tls_mode"
    cmp -s "$nginx_candidate/vhost.conf" "$NGINX/vhost.conf" \
        || fail 'Managed Nginx application vhost changed before integration.'
    {
        cat "$PAYLOAD/$office_proxy"
        if [ "$native_services" = yes ]; then cat "$PAYLOAD/nginx-push.conf"; fi
        if [ "$talk_selected" = yes ]; then
            private_file "$PAYLOAD/nginx-talk.conf"
            cat "$PAYLOAD/nginx-talk.conf"
        fi
        if [ "$harp_selected" = yes ]; then printf 'include %s/routes/harp.conf;\n' "$NGINX"; fi
    } > "$nginx_candidate/routes.conf"
    : > "$nginx_candidate/servers.conf"
    if [ "$native_services" = yes ]; then
        cp "$PAYLOAD/nginx-push-callback.conf" "$nginx_candidate/servers.conf"
    fi
    test_nginx_candidate
    install -S -o root -g wheel -m 600 "$nginx_candidate/routes.conf" "$NGINX/routes.conf"
    install -S -o root -g wheel -m 600 "$nginx_candidate/servers.conf" "$NGINX/servers.conf"
}

stage_apache_application() {
    render httpd.conf
    cmp -s "$stage/httpd.conf" /usr/local/etc/apache24/httpd.conf \
        || fail 'Managed Apache main configuration changed before publication.'
}

test_apache_candidate() {
    awk -v vhost="$1" '
        $0 == "Include /usr/local/etc/apache24/cloud-vhost.conf" { $0 = "Include " vhost; count++ }
        { print }
        END { if (count != 1) exit 1 }
    ' "$stage/httpd.conf" > "$stage/apache-test.conf" \
        || fail 'Cannot stage the managed Apache vhost include.'
    /usr/local/sbin/httpd -t -f "$stage/apache-test.conf" < /dev/null
}

finish_apache_routes() {
    {
        cat "$PAYLOAD/$office_proxy"
        if [ "$native_services" = yes ]; then cat "$stage/push-proxy.conf"; fi
        if [ "$talk_selected" = yes ]; then
            private_file "$PAYLOAD/apache-talk.conf"
            cat "$PAYLOAD/apache-talk.conf"
        fi
        if [ "$harp_selected" = yes ]; then printf 'Include /usr/local/etc/apache24/cloud-harp.conf\n'; fi
    } > "$stage/apache-routes.conf"
    : > "$stage/apache-servers.conf"
    if [ "$native_services" = yes ]; then
        cp "$stage/push-callback.conf" "$stage/apache-servers.conf"
    fi
    tls_mode=$(json get tls_mode)
    if [ "$tls_mode" = external ]; then vhost=external.conf; else vhost=https.conf; fi
    render "$vhost"
    cmp -s "$stage/$vhost" /usr/local/etc/apache24/cloud-vhost.conf \
        || fail 'Managed Apache application vhost changed before integration.'
    sed -e "s|Include /usr/local/etc/apache24/cloud-routes.conf|Include $stage/apache-routes.conf|" \
        -e "s|Include /usr/local/etc/apache24/cloud-servers.conf|Include $stage/apache-servers.conf|" \
        "$stage/$vhost" > "$stage/apache-vhost.conf"
    stage_apache_application
    test_apache_candidate "$stage/apache-vhost.conf"
    install -S -o root -g wheel -m 600 "$stage/apache-routes.conf" /usr/local/etc/apache24/cloud-routes.conf
    install -S -o root -g wheel -m 600 "$stage/apache-servers.conf" /usr/local/etc/apache24/cloud-servers.conf
}

require_phase() { [ -f "$STATE/nextcloud-$1" ] || fail "Complete the $1 phase before $mode."; }
installed_check() {
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" installed-check 3< "$RUNTIME" < /dev/null >> "$STATE/nextcloud-install.log" 2>&1 \
        || fail "Nextcloud is not a complete matching instance; inspect $STATE/nextcloud-install.log (root-only)."
}

optional_app_state() {
    occ app:list --output=json < /dev/null > "$stage/apps.json" 2>> "$STATE/nextcloud-finish.log" \
        || fail 'Native app inventory failed; inspect the private finish log.'
    occ config:app:get "$1" installed_version --default-value= < /dev/null > "$stage/installed-version" 2>> "$STATE/nextcloud-finish.log" \
        || fail 'Native app installation status failed; inspect the private finish log.'
    json app-state "$1" "$stage/apps.json" "$stage/installed-version"
}

app_progress() {
    # Persist intent before occ can mutate the database. A failed/uncertain app
    # migration must not turn into an automatic retry after host/process loss.
    /usr/local/bin/python3 -c '
import os, pathlib, sys
path = pathlib.Path(sys.argv[1])
directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    fd = os.open(path.name + ".new", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        stream.write((sys.argv[2] + "\n").encode("ascii"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(path.name + ".new", path.name, src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)
finally:
    os.close(directory)
' "$@" < /dev/null
}

install_optional_apps() {
    external_storage=no
    for app_id in $selected_apps; do
        if [ "$app_id" = files_external ]; then
            external_storage=$(json external-storage)
            if [ "$external_storage" = yes ]; then
                json external-storage-extensions
            fi
        fi
        progress=$STATE/nextcloud-app-$app_id
        if [ -e "$progress" ] || [ -L "$progress" ]; then
            private_file "$progress" 32
            progress_state=$(cat "$progress")
            case "$progress_state" in complete) ;; running) [ "${version_app_installation:-}" = occ ] || fail "Uncertain $app_id installation; explicit recovery is required. No app was replayed." ;; *) fail 'Invalid app progress.' ;; esac
        fi
        app_state=$(optional_app_state "$app_id") \
            || fail "Uncertain native $app_id status; inspect the private finish log."
        if [ "${progress_state:-}" = running ] && [ "$app_state" != enabled ]; then
            fail "Uncertain $app_id installation; explicit recovery is required. No app was replayed."
        fi
        if [ -f "$progress" ]; then
            [ "$app_state" != missing ] || fail "Completed $app_id disappeared; explicit recovery is required."
        fi
        if [ "$external_storage" = yes ] && [ "$app_id" = files_external ]; then
            [ "$app_state" != missing ] || fail 'Bundled files_external code is missing; retain state for explicit recovery.'
            if [ "${progress_state:-}" = complete ]; then
                [ "$app_state" = enabled ] || fail 'Completed files_external is no longer enabled; explicit recovery is required.'
            fi
        fi
        case "$app_state" in
            enabled) ;; # Includes app:install's already-installed exit-1 case.
            disabled|missing|bundled)
                # Keep this marker on error, signal or power loss. A disabled app
                # or installed_version alone cannot prove our migration completed.
                app_progress "$progress" running
                if [ "$app_state" = missing ]; then
                    occ app:install "$app_id" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                        || fail "Native $app_id installation failed; inspect the private finish log. Explicit recovery is required."
                else
                    occ app:enable "$app_id" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                        || fail "Native $app_id enable failed; inspect the private finish log. Explicit recovery is required."
                fi
                [ "$(optional_app_state "$app_id")" = enabled ] \
                    || fail "Native $app_id did not report completed installation/enabling."
                ;;
            *) fail 'Invalid native app state.' ;;
        esac
        if [ "${version_app_installation:-}" = occ ] && [ "$app_id" = snappymail ]; then
            snappy_action=snappymail-configure
            [ "${progress_state:-}" != complete ] || snappy_action=snappymail-check
            mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
                "$HELPER" "$snappy_action" 3< "$RUNTIME" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                || fail 'SnappyMail public configuration failed; inspect the private finish log. Explicit review is required.'
        fi
        if [ "$external_storage" = yes ] && [ "$app_id" = files_external ]; then
            if [ "${progress_state:-}" != complete ]; then
                occ config:app:set files_external allow_user_mounting --value=no --type=boolean < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                    || fail 'External storage administrator-only configuration failed; inspect the private finish log.'
            fi
            mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
                "$HELPER" external-storage-check 3< "$RUNTIME" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                || fail 'External storage app, configuration or extensions differ; explicit review is required.'
        fi
        app_progress "$progress" complete
        progress_state=
    done
}

install_client_push() {
    push_active=1
    private_file "$PAYLOAD/services.json" 65536
    if [ "$web_server" = nginx ]; then
        private_file "$PAYLOAD/nginx-push.conf"
        private_file "$PAYLOAD/nginx-push-callback.conf"
    fi
    if [ "${version_app_installation:-}" = occ ]; then
        private_file "$PAYLOAD/push-native.json" 65536
        private_file "$PAYLOAD/notify-push.bin" 67108864
        [ "$(optional_app_state notify_push)" = enabled ] || fail 'Client Push app installation is incomplete.'
    else
        private_file "$PAYLOAD/notify-push.tar.gz" 26025475
        private_file "$PAYLOAD/notify-push.bin" 22800432
    fi
    json services-check 4< "$PAYLOAD/services.json"
    sysrc cloud_notify_push_enable=NO < /dev/null
    if [ -e /usr/local/etc/rc.d/cloud_notify_push ]; then
        if service cloud_notify_push onestatus < /dev/null >/dev/null 2>&1; then
            service cloud_notify_push onestop < /dev/null
        fi
    fi
    if [ "${version_app_installation:-}" != occ ]; then
    progress=$STATE/nextcloud-app-notify_push
    if [ -e "$progress" ] || [ -L "$progress" ]; then
        private_file "$progress" 32
        [ "$(cat "$progress")" = complete ] || fail 'Uncertain Client Push app migration; explicit recovery is required.'
    else
        app_progress "$progress" running
    fi
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" push-install 3< "$RUNTIME" 4< "$PAYLOAD/services.json" 5< "$PAYLOAD/notify-push.tar.gz" < /dev/null \
        >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Signed Client Push installation failed; retain the staged archive and private diagnostics.'
    [ "$(optional_app_state notify_push)" = enabled ] || fail 'Client Push app migration is incomplete.'
    app_progress "$progress" complete
    fi
    # Pure renderer and byte validator. Paths are fixed below, not from runtime.
    /usr/local/bin/python3 -c '
import json, pathlib, sys
from types import SimpleNamespace
payload, stage = map(pathlib.Path, sys.argv[1:])
sys.path.insert(0, str(payload))
from installer import client_push as p
c = json.loads((payload / "runtime.json").read_text())
if c["versions"].get("app_installation") == "occ":
    selection = json.loads((payload / "push-native.json").read_text())
    lock = p.ArtifactLock(**selection["native"])
    p.validate_pair(selection["app_version"], lock)
    if selection["plan_sha256"] != c["versions"]["plan_sha256"]:
        raise ValueError("Push phase input differs from plan")
else:
    lock = p.ArtifactLock(**c["native_services"]["push"]["native"])
p.validate_artifact((payload / "notify-push.bin").read_bytes(), lock)
web_server = c.get("web_server", "apache")
config = SimpleNamespace(public_url=c["public_url"], tls_mode=c["tls_mode"], proxy_networks=c["proxy_networks"],
                         web_server=web_server)
files = {"push-log.conf": p.log_policy(), "push.rc": p.render_service(
    (payload / "resources/templates/nextcloud/client-push.rc").read_text(), lock,
    web_server=web_server, database=c.get("database", "mariadb"))}
if web_server == "apache":
    files.update({"push-proxy.conf": p.render_proxy(config), "push-callback.conf": p.callback_proxy()})
for name, item in files.items():
    (stage / name).write_text(item.content)
' "$PAYLOAD" "$stage" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Client Push locked binary or renderer validation failed.'
    for directory in /usr/local/libexec/cloud-installer /var/log/cloud-notify-push; do
        permissions=700
        [ "$directory" != /usr/local/libexec/cloud-installer ] || permissions=755
        if [ -e "$directory" ] || [ -L "$directory" ]; then
            [ -d "$directory" ] && [ ! -L "$directory" ] \
                && [ "$(stat -f '%u:%g:%Lp' "$directory")" = "0:0:$permissions" ] \
                || fail 'Client Push private directory ownership changed.'
        else
            install -d -o root -g wheel -m "$permissions" "$directory"
        fi
    done
    if [ -e /usr/local/libexec/cloud-installer/notify_push ] || [ -L /usr/local/libexec/cloud-installer/notify_push ]; then
        [ -f /usr/local/libexec/cloud-installer/notify_push ] && [ ! -L /usr/local/libexec/cloud-installer/notify_push ] \
            && [ "$(stat -f '%u:%g:%Lp' /usr/local/libexec/cloud-installer/notify_push)" = 0:0:555 ] \
            && cmp -s "$PAYLOAD/notify-push.bin" /usr/local/libexec/cloud-installer/notify_push \
            || fail 'Installed Client Push binary differs; automatic replacement refused.'
    else
        install -o root -g wheel -m 555 "$PAYLOAD/notify-push.bin" /usr/local/libexec/cloud-installer/notify_push
    fi
    if [ "${version_app_installation:-}" = occ ]; then
        expected_version=$(/usr/local/bin/python3 -c 'import json,sys; print("notify_push " + json.load(open(sys.argv[1]))["native"]["version"])' "$PAYLOAD/push-native.json" < /dev/null)
        actual_version=$(mdo -u www /usr/local/libexec/cloud-installer/notify_push --version < /dev/null)
        [ "$actual_version" = "$expected_version" ] || fail 'Client Push native loader/version differs from the selected artifact.'
    fi
    push_log=/var/log/cloud-notify-push/notify_push.log
    if [ -e "$push_log" ] || [ -L "$push_log" ]; then
        private_file "$push_log" 1073741824
    else
        install -o root -g wheel -m 600 /dev/null "$push_log"
    fi
    install -o root -g wheel -m 555 "$stage/push.rc" /usr/local/etc/rc.d/cloud_notify_push
    install -d -o root -g wheel -m 755 /usr/local/etc/newsyslog.conf.d
    install -o root -g wheel -m 600 "$stage/push-log.conf" /usr/local/etc/newsyslog.conf.d/cloud-client-push.conf
    if [ "$web_server" = apache ] && [ "${version_app_installation:-}" != occ ]; then
        install -o root -g wheel -m 644 "$stage/push-proxy.conf" /usr/local/etc/apache24/cloud-client-push.conf
        install -o root -g wheel -m 644 "$stage/push-callback.conf" /usr/local/etc/apache24/cloud-push-callback.conf
    fi
    newsyslog -n -f /usr/local/etc/newsyslog.conf.d/cloud-client-push.conf < /dev/null
}

check_client_push() {
    push_selection=$RUNTIME
    [ "${version_app_installation:-}" != occ ] || push_selection=$PAYLOAD/push-native.json
    # App setup and native self-test are INSTALL actions, never Verify operations.
    service cloud_notify_push onestart < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    attempt=0
    until service cloud_notify_push onestatus < /dev/null >/dev/null 2>&1 \
        && json push-listener >/dev/null 2>> "$STATE/nextcloud-finish.log"; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 30 ] || fail 'Client Push supervisor/listener did not start.'
        sleep 1
    done
    occ notify_push:setup "$(json push-endpoint)" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Client Push native callback/Redis setup failed; scheduling remains closed.'
    # Independent strict TLS hostname/chain + authenticated WS and event proof.
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" push-proof 3< "$RUNTIME" 4< "$push_selection" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Client Push strict TLS/WebSocket/event proof failed; scheduling remains closed.'
}

configure_antivirus() {
    # security/clamav is installed ONLY by the prepare phase's locked pkg plan.
    # Reviewed FreeBSD ports 2026-10-18: clamav_clamd / clamav_freshclam rc scripts,
    # clamav account, /usr/local/etc/{clamd,freshclam}.conf and /var/*/clamav.
    antivirus_active=1
    sysrc clamav_clamd_enable=NO clamav_freshclam_enable=NO < /dev/null
    for scanner_service in clamav_freshclam clamav_clamd; do
        if service "$scanner_service" onestatus < /dev/null >/dev/null 2>&1; then
            service "$scanner_service" onestop < /dev/null
        fi
        if service "$scanner_service" onestatus < /dev/null >/dev/null 2>&1; then
            fail 'Antivirus service did not stop; scheduling remains closed.'
        fi
    done
    id clamav < /dev/null >/dev/null
    # clamd creates/chowns its socket AFTER dropping privileges. Keep its own
    # group rather than grant the scanner www's application/data permissions.
    pw groupmod clamav -m www < /dev/null
    install -d -o clamav -g clamav -m 750 /var/db/clamav /var/log/clamav
    install -d -o clamav -g clamav -m 750 /var/run/clamav
    cat > "$stage/clamd.conf" <<'EOF'
User clamav
DatabaseDirectory /var/db/clamav
PidFile /var/run/clamav/clamd.pid
LocalSocket /var/run/clamav/clamd.sock
LocalSocketGroup clamav
LocalSocketMode 660
FixStaleSocket yes
StreamMaxLength 100M
LogFile /var/log/clamav/clamd.log
LogFileMaxSize 10M
LogRotate yes
EOF
    cat > "$stage/freshclam.conf" <<'EOF'
DatabaseOwner clamav
DatabaseDirectory /var/db/clamav
DatabaseMirror database.clamav.net
DNSDatabaseInfo current.cvd.clamav.net
ScriptedUpdates yes
Checks 12
PidFile /var/run/clamav/freshclam.pid
NotifyClamd /usr/local/etc/clamd.conf
UpdateLogFile /var/log/clamav/freshclam.log
LogFileMaxSize 10M
LogRotate yes
EOF
    install -o root -g clamav -m 640 "$stage/clamd.conf" /usr/local/etc/clamd.conf
    install -o root -g clamav -m 640 "$stage/freshclam.conf" /usr/local/etc/freshclam.conf
    # Native freshclam uses HTTPS for database.clamav.net and DNS TXT metadata.
    # Its signed CVD/CDIFF protocol and TLS checks are not replaced with fetch.
    /usr/local/bin/freshclam --config-file=/usr/local/etc/freshclam.conf < /dev/null
    service clamav_clamd onestart < /dev/null
    attempt=0
    until [ -S /var/run/clamav/clamd.sock ] && service clamav_clamd onestatus < /dev/null >/dev/null 2>&1; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 120 ] || fail 'ClamAV socket did not become ready.'
        sleep 1
    done
    [ "$(stat -f '%Su:%Sg:%Lp' /var/run/clamav/clamd.sock)" = clamav:clamav:660 ] \
        || fail 'Unexpected ClamAV socket ownership or permissions.'
    service clamav_freshclam onestart < /dev/null
    service clamav_freshclam onestatus < /dev/null >/dev/null 2>&1
}

antivirus_app_config() {
    occ config:app:set files_antivirus av_mode --value=socket < /dev/null
    occ config:app:set files_antivirus av_socket --value=/var/run/clamav/clamd.sock < /dev/null
    occ config:app:set files_antivirus av_infected_action --value=only_log < /dev/null
    occ config:app:set files_antivirus av_stream_max_length --value=104857600 --type=integer < /dev/null
}
start_service() { service "$1" status < /dev/null >/dev/null 2>&1 || service "$1" start < /dev/null; }

close_cron() {
    cron_fenced=1
    sysrc cron_enable=NO < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    if service cron onestatus < /dev/null >/dev/null 2>&1; then
        service cron onestop < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    fi
    if service cron onestatus < /dev/null >/dev/null 2>&1; then
        fail 'Cron daemon did not stop; scheduling remains disabled.'
    fi
}

cron_check() {
    [ -f "$CRON_HELPER" ] && [ ! -L "$CRON_HELPER" ] || fail 'Missing trusted cron fence helper.'
    case "$(stat -f '%u:%Lp' "$CRON_HELPER")" in
        0:400|0:444|0:600|0:644) ;;
        *) fail 'The cron fence helper must be root-owned and not writable by other users.' ;;
    esac
    /usr/local/bin/php -d display_errors=0 -d log_errors=0 -d zend.exception_ignore_args=1 \
        "$CRON_HELPER" "$@" < /dev/null
}

cron_closed() {
    [ "$(sysrc -n cron_enable < /dev/null)" = NO ] || fail 'Cron boot fence changed.'
    set -- closed "$$"
    if [ "${version_database_engine:-mariadb}" = postgresql ]; then set -- "$@" --postgresql; fi
    if [ "${web_server:-$(json web-server)}" = nginx ]; then set -- "$@" --nginx; fi
    if [ "$antivirus_active" = 1 ]; then set -- "$@" --antivirus; fi
    cron_check "$@" >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Scheduled writers did not close; inspect the private finish log.'
}

require_empty_storage() {
    contents=$(find "$1" -mindepth 1 -maxdepth 1 ! -name .zfs -print) \
        || fail "Cannot inventory storage: $1"
    [ -z "$contents" ] || fail "$2"
}

initialize_state() {
    [ ! -L "$STATE" ] || fail 'State directory must not be a symlink.'
    install -d -o root -g wheel -m 700 "$STATE"
    if [ ! -d "$STATE/nextcloud-started" ]; then
        [ "$mode" = prepare ] || fail 'Run prepare first.'
        if [ "$version_database_engine" = mariadb ]; then
            [ ! -e /root/.my.cnf ] || fail 'Unexpected root database client configuration.'
        fi
        for directory in "$APP" /var/nc-data "$DB_DATA"; do
            require_empty_storage "$directory" "Unowned existing storage; refusing to adopt it: $directory"
        done
        mkdir "$STATE/nextcloud-started"
    fi
    # Pin public inputs before package bootstrap. The host additionally pins
    # package/code/config inputs in its manifest; do not silently reconfigure.
    if [ -f "$STATE/nextcloud-runtime.sha256" ]; then
        [ "$(sha256 -q "$RUNTIME")" = "$(cat "$STATE/nextcloud-runtime.sha256")" ] \
            || fail 'Public runtime changed; resume requires the original immutable configuration.'
    else
        sha256 -q "$RUNTIME" > "$STATE/nextcloud-runtime.sha256.new"
        mv "$STATE/nextcloud-runtime.sha256.new" "$STATE/nextcloud-runtime.sha256"
    fi
    for diagnostic in database-init.log nextcloud-install.log nextcloud-publish.log nextcloud-finish.log; do
        [ -e "$STATE/$diagnostic" ] || install -o root -g wheel -m 600 /dev/null "$STATE/$diagnostic"
        [ -f "$STATE/$diagnostic" ] && [ ! -L "$STATE/$diagnostic" ] && [ "$(stat -f '%u:%Lp' "$STATE/$diagnostic")" = 0:600 ] \
            || fail 'Diagnostics must be root-owned regular mode-0600 files.'
    done
}

start_mariadb() {
    if [ ! -f "$STATE/nextcloud-mariadb-initialized" ]; then
        # The port runs mariadb-install-db --basedir=... --datadir=... --force
        # if mysql/ is missing. Only one checked-empty attempt can enter it.
        [ ! -e "$STATE/nextcloud-mariadb-init-started" ] \
            || fail 'Incomplete MariaDB initialization; refusing to reinitialize it.'
        require_empty_storage "$DB_DATA" 'Unowned MariaDB data; refusing to initialize it.'
        sysrc mysql_enable=NO
        touch "$STATE/nextcloud-mariadb-init-started"
    else
        [ -d "$DB_DATA/mysql" ] && [ ! -L "$DB_DATA/mysql" ] \
            || fail 'MariaDB system directory is missing or unsafe; refusing to start it.'
    fi
    if ! service mysql-server onestatus >/dev/null 2>&1; then
        service mysql-server onestart >> "$STATE/database-init.log" 2>&1 \
            || fail "MariaDB initialization/start failed; inspect $STATE/database-init.log (root-only)."
    fi
    attempt=0
    until ready=$(mariadb --no-defaults --protocol=socket --socket=/var/run/mysql/mysql.sock \
            --connect-timeout=5 -u root --batch --skip-column-names \
            -e 'SELECT 1 FROM mysql.global_priv LIMIT 1' < /dev/null 2>> "$STATE/database-init.log") \
        && [ "$ready" = 1 ]; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 60 ] || fail "MariaDB did not become ready; inspect $STATE/database-init.log (root-only) and /var/log/mysql."
        sleep 1
    done
    if [ ! -f "$STATE/nextcloud-mariadb-initialized" ]; then
        [ -d "$DB_DATA/mysql" ] && [ ! -L "$DB_DATA/mysql" ] \
            || fail 'Initialized MariaDB system directory is missing or unsafe.'
        install -d -o root -g wheel -m 755 /etc/rc.conf.d
        # mysql-server loads rc.conf.d/mysql. rc.subr checks required_dirs
        # before the port precmd on subsequent starts, including jail boot.
        sysrc -f /etc/rc.conf.d/mysql required_dirs="$DB_DATA/mysql"
        touch "$STATE/nextcloud-mariadb-initialized"
    fi
    sysrc mysql_enable=YES
}

prepare_postgresql() {
    chown postgres:postgres "$DB_DATA" "$DB_LOG"
    chmod 700 "$DB_DATA" "$DB_LOG"
    install -o root -g postgres -m 640 "$BOOTSTRAP" "$PG_HELPER"
    cat > "$stage/cloud_postgresql_dirs" <<'RC'
#!/bin/sh
# PROVIDE: cloud_postgresql_dirs
# REQUIRE: cleanvar
# BEFORE: postgresql
. /etc/rc.subr
name=cloud_postgresql_dirs
rcvar=cloud_postgresql_dirs_enable
start_cmd=cloud_postgresql_dirs_start
stop_cmd=:
cloud_postgresql_dirs_start()
{
    [ ! -L /var/run/postgresql ] || return 1
    install -d -o postgres -g postgres -m 700 /var/run/postgresql
}
load_rc_config "$name"
: "${cloud_postgresql_dirs_enable:=NO}"
run_rc_command "$1"
RC
    install -o root -g wheel -m 555 "$stage/cloud_postgresql_dirs" /usr/local/etc/rc.d/cloud_postgresql_dirs
    if [ ! -f "$STATE/nextcloud-pg-configured" ]; then sysrc postgresql_enable=NO; fi
    sysrc cloud_postgresql_dirs_enable=YES postgresql_data="$DB_DATA" \
        postgresql_initdb_flags='--encoding=UTF8 --locale=C --auth-local=peer --auth-host=scram-sha-256'
    service cloud_postgresql_dirs start

    if [ ! -f "$STATE/nextcloud-pg-initdb-complete" ]; then
        [ ! -e "$STATE/nextcloud-pg-initdb-started" ] \
            || fail 'Incomplete or unexpected PostgreSQL cluster; refusing to reinitialize it.'
        require_empty_storage "$DB_DATA" 'Incomplete or unexpected PostgreSQL cluster; refusing to reinitialize it.'
        touch "$STATE/nextcloud-pg-initdb-started"
        service postgresql oneinitdb >> "$STATE/database-init.log" 2>&1
    fi
    [ -s "$DB_DATA/PG_VERSION" ] && [ -f "$DB_DATA/PG_VERSION" ] && [ ! -L "$DB_DATA/PG_VERSION" ] \
        || fail 'Initialized PostgreSQL cluster is missing its version file.'
    [ -f "$STATE/nextcloud-pg-initdb-complete" ] || touch "$STATE/nextcloud-pg-initdb-complete"
    if [ ! -f "$STATE/nextcloud-pg-configured" ]; then
        # rc cannot start this cluster before its private settings are in place.
        db_buffer=$(json db-buffer) || fail 'Cannot render PostgreSQL shared buffers.'
        db_connections=$(json db-connections) || fail 'Cannot render PostgreSQL connection limit.'
        case "$db_buffer" in ''|0*|*[!0-9]*) fail 'Invalid PostgreSQL shared buffers.' ;; esac
        case "$db_connections" in ''|0*|*[!0-9]*) fail 'Invalid PostgreSQL connection limit.' ;; esac
        cat > "$stage/pg_hba.conf" <<'HBA'
local   all         postgres                              peer
host    nextcloud   nextcloud   127.0.0.1/32              scram-sha-256
HBA
        cat > "$stage/postgresql.auto.conf" <<EOF
listen_addresses = '127.0.0.1'
port = 5432
unix_socket_directories = '/var/run/postgresql'
unix_socket_permissions = 0700
password_encryption = 'scram-sha-256'
shared_buffers = '${db_buffer}MB'
max_connections = $db_connections
fsync = on
synchronous_commit = on
full_page_writes = on
log_destination = 'stderr'
logging_collector = on
log_directory = '$DB_LOG'
log_filename = 'postgresql-%a.log'
log_file_mode = 0600
log_rotation_age = '1d'
log_rotation_size = 0
log_truncate_on_rotation = on
log_statement = 'none'
log_min_error_statement = 'panic'
EOF
        install -o postgres -g postgres -m 600 "$stage/pg_hba.conf" "$DB_DATA/pg_hba.conf"
        install -o postgres -g postgres -m 600 "$stage/postgresql.auto.conf" "$DB_DATA/postgresql.auto.conf"
        touch "$STATE/nextcloud-pg-configured"
    fi
    sysrc postgresql_enable=YES
}

start_postgresql() {
    [ -f "$STATE/nextcloud-pg-configured" ] || fail 'PostgreSQL private configuration is incomplete.'
    start_service postgresql >> "$STATE/database-init.log" 2>&1 \
        || fail "PostgreSQL start failed; inspect $STATE/database-init.log (root-only)."
    ready=$(mdo -u postgres /usr/local/bin/psql -XAtw \
        -d 'host=/var/run/postgresql dbname=postgres user=postgres connect_timeout=5' \
        -c 'SELECT 1' < /dev/null 2>> "$STATE/database-init.log") \
        || fail "PostgreSQL private readiness query failed; inspect $STATE/database-init.log (root-only)."
    [ "$ready" = 1 ] \
        || fail 'PostgreSQL is not ready on its private peer-authenticated socket.'
}

start_database_cache() {
    if [ "$version_database_engine" = postgresql ]; then start_postgresql; else start_mariadb; fi
    start_service redis
    attempt=0
    until [ "$(redis-cli -s /var/run/redis/private/nextcloud.sock ping < /dev/null 2>/dev/null || true)" = PONG ]; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 30 ] || fail 'Redis did not become ready; inspect /var/log/redis.'
        sleep 1
    done
}

prepare() {
    # Base-jail rc may already have started cron. Keep it persistently disabled
    # through fresh provisioning and every interrupted pre-finish restart.
    close_cron
    # Markers acknowledge completed effects, never merely attempted effects.
    # Re-entering prepare after installation cannot reinstall packages or replace
    # code/config, and cannot put a published instance back behind a challenge vhost.
    if [ -f "$STATE/nextcloud-prepared" ]; then
        json validate
        json code-check
        start_database_cache
        if [ -f "$STATE/nextcloud-installed" ]; then installed_check; fi
        printf '%s\n' 'Nextcloud prepare already complete.'
        return
    fi

    # Base flua has already validated public versions, environment and the
    # requirements (or retained exact lock) before any mutations. PHP validates
    # the remaining public settings after native pkg supplies the interpreter.
    # install -d applies -m only to the leaf; missing public ancestors must
    # not inherit this worker's private umask (mysql/www need to traverse etc).
    (umask 022; install -d -m 755 /usr/local/etc/pkg/repos)
    cat > /usr/local/etc/pkg/repos/cloud-nextcloud.conf <<EOF
FreeBSD-ports: {
  url: "pkg+https://pkg.FreeBSD.org/\${ABI}/${repository}",
  mirror_type: "srv",
  signature_type: "fingerprints",
  fingerprints: "/usr/share/keys/pkg",
  enabled: yes
}
EOF
    chmod 644 /usr/local/etc/pkg/repos/cloud-nextcloud.conf
    if [ ! -f "$STATE/nextcloud-packages" ]; then
        umask 022
        pkg bootstrap -y -r FreeBSD-ports < /dev/null
        pkg update -r FreeBSD-ports < /dev/null
        umask 077
        version_packages_install
        touch "$STATE/nextcloud-packages"
    fi
    json validate
    select_web_server
    [ "$(json get repository)" = "$repository" ] || fail 'Repository selection does not match runtime.json.'
    sysrc "${web_service}_enable=NO" sendmail_enable=NONE cron_enable=NO
    # A prior jail start may have loaded packaged Apache settings. Close that
    # listener before replacing the config; status alone doesn't prove what it loaded.
    if [ "$web_server" = apache ] && service apache24 onestatus; then
        service apache24 onestop
    fi
    stage=$(mktemp -d "$PAYLOAD/.nextcloud-work.XXXXXX")
    install -d -o root -g wheel -m 755 /usr/local/libexec /usr/local/etc/php-fpm.d
    install -o root -g www -m 640 "$BOOTSTRAP" "$HELPER"
    # Outside DocumentRoot and the upstream updater's code tree. The manager
    # verifies these exact public bytes before querying each private FPM socket.
    install -o root -g www -m 640 "$PAYLOAD/resources/jails/runtime-inventory.php" /usr/local/libexec/cloud-runtime-inventory.php
    # User/backup operations must not add executable-tree entries after the
    # immutable first-readiness enrollment baseline has been sealed.
    install -o root -g www -m 640 "$PAYLOAD/resources/jails/maintenance.php" /usr/local/libexec/cloud-nextcloud-maintenance.php
    install -d -o www -g www -m 750 /var/log/nextcloud
    install -d -o root -g www -m 750 /var/log/php-fpm
    install -d -o redis -g redis -m 750 /var/log/redis /var/db/redis
    if [ "$version_database_engine" = mariadb ]; then
        install -d -o root -g wheel -m 755 /usr/local/etc/mysql/conf.d
        chown mysql:mysql "$DB_DATA" "$DB_LOG"
        chmod 750 "$DB_DATA" "$DB_LOG"
    fi
    chown www:www /var/nc-data
    chmod 750 /var/nc-data
    chown root:www /var/nc-tmp
    chmod 750 /var/nc-tmp
    install -d -o www -g www -m 700 /var/nc-tmp/uploads /var/nc-tmp/php-sessions /var/nc-tmp/nextcloud
    pw groupmod redis -m www
    for log in /var/log/php-fpm/php-error.log /var/log/nextcloud/cron.log; do
        [ -e "$log" ] || install -o www -g www -m 640 /dev/null "$log"
    done
    install -d -o root -g wheel -m 755 /usr/local/etc/newsyslog.conf.d /usr/local/etc/rc.d
    install -o root -g wheel -m 644 "$TEMPLATES/newsyslog.conf" /usr/local/etc/newsyslog.conf.d/cloud-nextcloud.conf
    install -o root -g wheel -m 555 "$TEMPLATES/cloud_php_dirs" /usr/local/etc/rc.d/cloud_php_dirs
    sysrc cloud_php_dirs_enable=YES php_fpm_enable=NO php_fpm_umask=0027 redis_enable=YES
    service cloud_php_dirs start < /dev/null

    # Discover the installed package's php.ini-production and compiled config paths;
    # never fall back to an empty php.ini or copy development defaults.
    php_paths=$(pkg query '%Fp' "$version_php_package") || fail 'Cannot list installed PHP configuration files.'
    php_base=$(printf '%s\n' "$php_paths" | awk '/\/php\.ini-production$/ { print }')
    php_ini=$(/usr/local/bin/php-config --ini-path)/php.ini
    php_scan=$(/usr/local/bin/php-config --ini-dir)
    [ -f "$php_base" ] && [ ! -L "$php_base" ] || fail 'PHP package production defaults were not found.'
    case "$php_ini:$php_scan" in /usr/local/etc/php.ini:/usr/local/etc/php) ;; *) fail 'Unexpected PHP configuration paths; review the installed package layout.' ;; esac
    install -d -o root -g wheel -m 755 "$php_scan"
    [ -e "$php_ini" ] || install -o root -g wheel -m 644 "$php_base" "$php_ini"
    if [ "$web_server" = nginx ]; then
        for template in php.ini redis.conf; do render "$template"; done
    else
        for template in php.ini redis.conf httpd.conf challenge.conf; do render "$template"; done
    fi
    for config in php-fpm.conf www.conf; do
        case "$config" in php-fpm.conf) base=/usr/local/etc/php-fpm.conf.default ;; www.conf) base=/usr/local/etc/php-fpm.d/www.conf.default ;; esac
        [ -f "$base" ] || fail 'Missing packaged PHP-FPM production defaults.'
        template=$config
        if [ "$version_office_backend" = none ] && [ "$config" = www.conf ]; then template=www-none.conf; fi
        json patch-ini "$TEMPLATES/$template" "$base" > "$stage/$config"
    done
    install -m 644 "$stage/php.ini" "$php_scan/zz-cloud-nextcloud.ini"
    install -m 644 "$stage/php-fpm.conf" /usr/local/etc/php-fpm.conf
    install -m 644 "$stage/www.conf" /usr/local/etc/php-fpm.d/www.conf
    if [ "$version_database_engine" = postgresql ]; then
        sed -i '' '\@^/var/log/mysql/@d' /usr/local/etc/newsyslog.conf.d/cloud-nextcloud.conf
        prepare_postgresql
    else
        # Retain the package my.cnf/server.cnf and load our last-sorted overrides.
        render my.cnf
        grep -q '^!includedir /usr/local/etc/mysql/conf.d/' /usr/local/etc/mysql/my.cnf \
            || fail 'MariaDB package no longer includes its conf.d directory.'
        install -m 644 "$stage/my.cnf" /usr/local/etc/mysql/conf.d/zz-cloud-nextcloud.cnf
        install -o root -g wheel -m 555 "$TEMPLATES/mysql-flush-logs" /usr/local/libexec/cloud-mysql-flush-logs
    fi
    install -m 640 -o root -g redis "$stage/redis.conf" /usr/local/etc/redis.conf
    install -d -m 755 /usr/local/www/cloud-acme /usr/local/www/cloud-acme/empty \
        /usr/local/www/cloud-acme/.well-known /usr/local/www/cloud-acme/.well-known/acme-challenge
    if [ "$web_server" = nginx ]; then
        prepare_nginx
    else
        test_apache_candidate "$stage/challenge.conf"
        if [ "${version_app_installation:-}" = occ ]; then
            private_file "$PAYLOAD/apache-office-closed.conf"
            install -S -o root -g wheel -m 600 "$PAYLOAD/apache-office-closed.conf" \
                /usr/local/etc/apache24/cloud-routes.conf
            install -S -o root -g wheel -m 600 /dev/null /usr/local/etc/apache24/cloud-servers.conf
        fi
        install -S -m 644 "$stage/challenge.conf" /usr/local/etc/apache24/cloud-vhost.conf
        install -S -m 644 "$stage/httpd.conf" /usr/local/etc/apache24/httpd.conf
    fi
    php-fpm -t < /dev/null
    start_database_cache

    if [ ! -f "$STATE/nextcloud-code-ready" ]; then
        [ ! -e "$APP/config/config.php" ] || fail 'Application config appeared before code preparation completed; inspect the retained state.'
        # Keep the authenticated archive across an interrupted copy into the app
        # mount. Replaying that copy is permitted only before installation/data.
        release=$STATE/nextcloud-release.tar.bz2
        if [ ! -f "$STATE/nextcloud-release.sha256" ]; then
            archive="nextcloud-${version_nextcloud}.tar.bz2"
            fetch -o "$stage/$archive" "https://download.nextcloud.com/server/releases/$archive" < /dev/null
            fetch -o "$stage/$archive.asc" "https://download.nextcloud.com/server/releases/$archive.asc" < /dev/null
            release_key=28806A878AE423A28372792ED75899B9A724937A
            mkdir -m 700 "$stage/gnupg"
            if fetch -T 20 -o "$stage/nextcloud.asc" https://nextcloud.com/nextcloud.asc < /dev/null; then
                gpg --homedir "$stage/gnupg" --batch --no-tty --import "$stage/nextcloud.asc" \
                    < /dev/null >/dev/null 2>&1 || fail 'Nextcloud release key import failed.'
            else
                printf '%s\n' 'Nextcloud release key download failed; trying keyserver.ubuntu.com over HTTPS.'
                # The private jail has IPv4 egress only. Use the FreeBSD CA bundle
                # for dirmngr's TLS validation without changing global GPG settings.
                printf '%s\n' 'disable-ipv6' 'hkp-cacert /etc/ssl/cert.pem' > "$stage/gnupg/dirmngr.conf"
                gpg --homedir "$stage/gnupg" --batch --no-tty --keyserver hkps://keyserver.ubuntu.com \
                    --recv-keys "$release_key" < /dev/null >/dev/null 2> "$stage/keyserver.log" \
                    || fail 'Nextcloud release key could not be retrieved from keyserver.ubuntu.com.'
            fi
            gpg --homedir "$stage/gnupg" --batch --no-tty --status-fd 1 --verify "$stage/$archive.asc" "$stage/$archive" \
                < /dev/null > "$stage/signature.status" 2> "$stage/signature.log" || fail 'Nextcloud archive signature verification failed.'
            # Pinned primary key; VALIDSIG's final field also identifies a primary
            # key when a signing subkey was used (nextcloud.com/install/).
            awk -v key="$release_key" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && ($3 == key || $12 == key) { valid=1 } END { exit !valid }' \
                "$stage/signature.status" || fail 'Archive was not signed by the pinned Nextcloud release key.'
            install -o root -g wheel -m 600 "$stage/$archive" "$release"
            sha256 -q "$release" > "$STATE/nextcloud-release.sha256.new"
            mv "$STATE/nextcloud-release.sha256.new" "$STATE/nextcloud-release.sha256"
        fi
        [ "$(sha256 -q "$release")" = "$(cat "$STATE/nextcloud-release.sha256")" ] || fail 'Retained authenticated archive changed.'
        require_empty_storage /var/nc-data 'Data appeared before code preparation; refusing to overwrite code.'
        tar -xjf "$release" --strip-components 1 --no-same-owner --no-same-permissions -C "$APP"
        json code-check
        chown -R www:www "$APP"
        chmod 750 "$APP/config"
        install -d -o www -g www -m 750 "$APP/custom_apps"
        touch "$STATE/nextcloud-code-ready"
    else
        json code-check
    fi
    # Only challenge HTTP is reachable. No FPM service or uninstalled app vhost.
    if [ "$web_server" = nginx ]; then
        sysrc nginx_enable=YES
        start_service nginx
    else
        service apache24 onestart
        service apache24 onestatus || fail 'Apache did not start with the checked challenge configuration.'
    fi
    newsyslog -n -f /usr/local/etc/newsyslog.conf.d/cloud-nextcloud.conf < /dev/null
    if [ "$web_server" = nginx ]; then
        newsyslog -n -f /usr/local/etc/newsyslog.conf.d/cloud-nextcloud-nginx.conf < /dev/null
    else
        sysrc apache24_enable=YES
    fi
    touch "$STATE/nextcloud-prepared"
    printf '%s\n' 'Nextcloud prepare complete.'
}

database() {
    require_phase prepared
    json validate
    start_database_cache
    if [ "$version_database_engine" = postgresql ]; then
        set -- mdo -u postgres
        db_helper=$PG_HELPER
    else
        set --
        db_helper=$BOOTSTRAP
    fi
    "$@" /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$db_helper" database 3< "$RUNTIME" >> "$STATE/database-init.log" 2>&1 \
        || fail "Database phase failed; inspect $STATE/database-init.log (root-only)."
    touch "$STATE/nextcloud-database"
    printf '%s\n' 'Nextcloud database complete.'
}

install_nextcloud() {
    require_phase database
    json validate
    start_database_cache
    if [ ! -f "$STATE/nextcloud-installed" ]; then
        [ ! -e "$STATE/nextcloud-published" ] && [ ! -e "$STATE/nextcloud-finished" ] \
            || fail 'Publication occurred without the installed marker; refusing fresh-install repair.'
    fi
    # Root retains stdin from the host and opens ONLY the public runtime on fd3.
    # FreeBSD mdo preserves both descriptors when switching to www.
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" install 3< "$RUNTIME" >> "$STATE/nextcloud-install.log" 2>&1 \
        || fail "Nextcloud installation failed; inspect $STATE/nextcloud-install.log (root-only). Partial tables require explicit host checkpoint recovery."
    installed_check
    chmod 600 "$APP/config/config.php"
    if [ ! -f "$STATE/nextcloud-installed" ]; then
        # Stay inside the host's pre-publication initialization checkpoint boundary.
        # Retry only the native idempotent MIME step, never all app repairs. Keep
        # the original install helper's credential/identity checks on every replay.
        mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
            "$HELPER" mimetype-repair 3< "$RUNTIME" < /dev/null >> "$STATE/nextcloud-install.log" 2>&1 \
            || fail "Nextcloud mimetype repair failed; inspect $STATE/nextcloud-install.log (root-only). Publication remains blocked."
    fi
    touch "$STATE/nextcloud-installed"
    printf '%s\n' 'Nextcloud install complete.'
}

checkpoint_ready() {
    require_phase database
    json validate
    start_database_cache
    # Read-only application/database check. The host next stops the whole jail
    # and atomically snapshots app, data, database and database-log datasets.
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" checkpoint-ready 3< "$RUNTIME" >> "$STATE/database-init.log" 2>&1 \
        || fail "Initialization checkpoint requires a pristine app and empty Nextcloud database; inspect $STATE/database-init.log (root-only)."
    printf '%s\n' 'Nextcloud initialization checkpoint ready.'
}

publish() {
    require_phase installed
    json validate
    web_server=$(json web-server)
    web_service=apache24
    [ "$web_server" != nginx ] || web_service=nginx
    installed_check
    if [ -f "$STATE/nextcloud-published" ]; then
        start_service php_fpm
        start_service "$web_service"
        printf '%s\n' 'Nextcloud publish already complete.'
        return
    fi
    stage=$(mktemp -d "$PAYLOAD/.nextcloud-work.XXXXXX")
    tls_mode=$(json get tls_mode)
    hostname=$(json get public_hostname)
    json system-config > "$stage/system.json"
    occ config:import < "$stage/system.json" >> "$STATE/nextcloud-publish.log" 2>&1
    if [ "$web_server" != nginx ]; then
        occ maintenance:update:htaccess < /dev/null >> "$STATE/nextcloud-publish.log" 2>&1
    fi
    if [ -s "$PAYLOAD/tls/ca.pem" ]; then
        private_file "$PAYLOAD/tls/ca.pem" 1048576
        # certctl/package bootstrap may leave the public certificate parent 0700;
        # occ runs as www and must be able to traverse both public directories.
        install -d -m 755 /usr/local/share/certs /usr/local/share/certs/cloud-installer
        install -m 644 "$PAYLOAD/tls/ca.pem" /usr/local/share/certs/cloud-installer/ca.pem
        # FreeBSD 15.1 certctl creates public trust files subject to umask.
        # Keep them readable to www without relaxing this worker's private mask.
        (umask 022; certctl rehash < /dev/null)
        occ security:certificates:import /usr/local/share/certs/cloud-installer/ca.pem < /dev/null >> "$STATE/nextcloud-publish.log" 2>&1
    fi
    php-fpm -t < /dev/null
    sysrc php_fpm_enable=YES
    start_service php_fpm
    case "$tls_mode" in
        acme)
            start_service "$web_service"
            acme_email=$(json get acme_email)
            certbot certonly --webroot --webroot-path /usr/local/www/cloud-acme \
                --preferred-challenges http --non-interactive --agree-tos --keep-until-expiring \
                --config-dir /usr/local/etc/letsencrypt --work-dir /var/db/letsencrypt \
                --logs-dir /var/log/letsencrypt --cert-name "$hostname" --email "$acme_email" -d "$hostname" < /dev/null
            certbot_hook=certbot-deploy
            [ "$web_server" != nginx ] || certbot_hook=nginx-certbot-deploy
            install -m 555 "$TEMPLATES/$certbot_hook" /usr/local/libexec/cloud-certbot-deploy
            install -d -m 755 /etc/cron.d
            install -m 644 "$TEMPLATES/certbot-cron" /etc/cron.d/cloud-certbot
            ;;
        provided)
            private_file "$PAYLOAD/tls/privkey.pem" 1048576
            private_file "$PAYLOAD/tls/fullchain.pem" 1048576
            install -d -m 700 /usr/local/etc/cloud-tls
            install -m 600 "$PAYLOAD/tls/fullchain.pem" /usr/local/etc/cloud-tls/fullchain.pem
            install -m 600 "$PAYLOAD/tls/privkey.pem" /usr/local/etc/cloud-tls/privkey.pem
            ;;
        external)
            # TLS exists only at the external proxy. It must preserve Host,
            # X-Forwarded-Proto: https and the WebSocket Upgrade/Connection headers.
            ;;
    esac
    if [ "$web_server" = nginx ]; then
        publish_nginx
        start_service nginx
        service nginx reload < /dev/null
    else
        if [ "$tls_mode" = external ]; then vhost=external.conf; else vhost=https.conf; fi
        render "$vhost"
        if [ "${version_app_installation:-}" = occ ]; then
            stage_apache_application
            test_apache_candidate "$stage/$vhost"
        fi
        install -S -m 644 "$stage/$vhost" /usr/local/etc/apache24/cloud-vhost.conf
        if [ "${version_app_installation:-}" != occ ]; then apachectl configtest < /dev/null; fi
        start_service apache24
        service apache24 graceful < /dev/null
    fi
    chmod 600 "$APP/config/config.php"
    touch "$STATE/nextcloud-published"
    printf '%s\n' 'Nextcloud publish complete.'
}

branding() {
    [ "${version_app_installation:-}" = occ ] || fail 'Branding requires the fresh occ contract.'
    require_phase installed
    [ ! -e "$STATE/nextcloud-published" ] || fail 'Branding is fresh-install-only.'
    installed_check
    branding_dir=/tmp/nextcloudonfreebsd-branding
    [ -d "$branding_dir" ] && [ ! -L "$branding_dir" ] || fail 'Unsafe branding directory.'
    [ "$(stat -f '%u:%Lp' "$branding_dir")" = 0:755 ] || fail 'Unsafe branding directory ownership/mode.'
    for image in logo.png logoheader.png favicon.png background.jpg; do
        [ -f "$branding_dir/$image" ] && [ ! -L "$branding_dir/$image" ] || fail 'Unsafe branding file.'
        [ "$(stat -f '%u:%Lp' "$branding_dir/$image")" = 0:644 ] || fail 'Unsafe branding file ownership/mode.'
    done
    occ theming:config name 'NextcloudOnFreeBSD'
    occ theming:config logo /tmp/nextcloudonfreebsd-branding/logo.png
    occ theming:config logoheader /tmp/nextcloudonfreebsd-branding/logoheader.png
    occ theming:config favicon /tmp/nextcloudonfreebsd-branding/favicon.png
    occ theming:config background /tmp/nextcloudonfreebsd-branding/background.jpg
    occ theming:config primary_color '#BAD660'
    occ theming:config background_color '#171B1D'
    occ theming:config disable-user-theming false
    occ theming:config
    # Native Theming now owns the contents. Remove only these four staged files.
    rm "$branding_dir/logo.png" "$branding_dir/logoheader.png" \
       "$branding_dir/favicon.png" "$branding_dir/background.jpg"
}

apps() {
    [ "${version_app_installation:-}" = occ ] || fail 'Native app phase requires the fresh occ contract.'
    close_cron
    require_phase installed
    cron_closed
    installed_check
    selected_apps=$(json apps)
    stage=$(mktemp -d "$PAYLOAD/.nextcloud-work.XXXXXX")
    install_optional_apps
    printf '%s\n' 'Native Nextcloud app installation complete.'
}

finish() {
    close_cron
    antivirus_active=0
    require_phase published
    cron_closed
    cron_table=$(cron_check table "$TEMPLATES/www-crontab") \
        || fail 'Unexpected www crontab; no schedule was changed.'
    json validate
    web_server=$(json web-server)
    selected_apps=$(json apps)
    native_services=$(json native-services)
    stage=$(mktemp -d "$PAYLOAD/.nextcloud-work.XXXXXX")
    if printf '%s\n' "$selected_apps" | grep -Fxq files_antivirus; then
        # Do not put this function in an || condition: POSIX sh would suppress
        # errexit inside it and could continue after a signature/service error.
        configure_antivirus >> "$STATE/nextcloud-finish.log" 2>&1
    else
        [ "$?" -eq 1 ] || fail 'Cannot inspect selected Nextcloud apps.'
    fi
    case "$web_server:$version_office_backend" in
        nginx:none) office_proxy=nginx-office-closed.conf ;;
        nginx:*) office_proxy=nginx-office.conf ;;
        apache:none) office_proxy=apache-office-closed.conf ;;
        apache:*) office_proxy=apache-onlyoffice.conf ;;
    esac
    if [ "$version_office_backend" != none ] || [ "${version_app_installation:-}" = occ ]; then
        private_file "$PAYLOAD/$office_proxy"
    fi
    # Selected connector installation starts after exact scanner selection.
    if [ "$version_office_backend" != none ]; then
        connector_label=ONLYOFFICE
        [ "$version_office_backend" != eurooffice ] || connector_label=Euro-Office
        [ "$version_office_backend" != collabora ] || connector_label=Collabora
        if [ "${version_app_installation:-}" != occ ]; then
        private_file "$PAYLOAD/connector.json" 65536
        # Verify the signed downloaded connector's exact selected version before
        # native installation/migrations. This call cannot consume the JWT pipe.
        mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
            "$HELPER" connector-install 3< "$RUNTIME" 4< "$PAYLOAD/connector.json" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail "Selected signed $connector_label installation failed; inspect $STATE/nextcloud-finish.log (root-only). Retain the original connector release."
        fi
        if [ "$native_services" != yes ]; then
            mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
                "$HELPER" connector-import 3< "$RUNTIME" >> "$STATE/nextcloud-finish.log" 2>&1 \
                || fail "$connector_label input/import failed; inspect $STATE/nextcloud-finish.log (root-only)."
        fi
    fi
    install_optional_apps
    if [ "$native_services" = yes ]; then
        install_client_push >> "$STATE/nextcloud-finish.log" 2>&1
        mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
            "$HELPER" integration-import 3< "$RUNTIME" >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail 'Native integration input/import failed; scheduling remains closed. Inspect the private finish log.'
    fi
    if [ "$antivirus_active" = 1 ]; then
        antivirus_app_config >> "$STATE/nextcloud-finish.log" 2>&1
    fi
    # NC35 dispatches enabled apps' index requirements and skips existing indices.
    # Run after app setup while scheduling is still fenced, including on Resume.
    occ db:add-missing-indices < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Nextcloud missing-index maintenance failed; scheduling remains closed. Inspect the private finish log.'
    # CLI app/config changes do not invalidate the running FPM master's APCu
    # application/route caches. Without a restart, newly enabled callbacks can
    # still return404 even though occ sees the app. Clear both pools before the
    # real conversion/callback check; never work around it by accepting failure.
    restart_fpm < /dev/null
    talk_selected=no
    if [ "$native_services" = yes ]; then talk_selected=$(json native-talk); fi
    case "$talk_selected" in yes|no) ;; *) fail 'Invalid Talk proxy selection.' ;; esac
    harp_selected=$(json harp-selected)
    check_harp_proxy install "$harp_selected"
    if [ "$web_server" = nginx ]; then
        finish_nginx_routes
        service nginx reload < /dev/null
    else
        if [ "${version_app_installation:-}" = occ ]; then
            finish_apache_routes
        else
            if [ "$version_office_backend" != none ]; then
                install -m 600 "$PAYLOAD/apache-onlyoffice.conf" /usr/local/etc/apache24/cloud-onlyoffice.conf
            fi
            if [ "$talk_selected" = yes ]; then
                private_file "$PAYLOAD/apache-talk.conf"
                install -o root -g wheel -m 600 "$PAYLOAD/apache-talk.conf" /usr/local/etc/apache24/cloud-talk.conf
            fi
            apachectl configtest < /dev/null
        fi
        service apache24 graceful < /dev/null
    fi
    if [ "$version_office_backend" = onlyoffice ]; then
        occ onlyoffice:documentserver --check < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail "ONLYOFFICE connection check failed; inspect $STATE/nextcloud-finish.log (root-only)."
    elif [ "$version_office_backend" = eurooffice ]; then
        occ eurooffice:documentserver --check < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail "Euro-Office connection check failed; inspect $STATE/nextcloud-finish.log (root-only)."
    elif [ "$version_office_backend" = collabora ]; then
        code_internal="http://$(json get onlyoffice_ip):8081/collabora/"
        code_callback=$(json get storage_url)
        # Explicit install action. Never call activation from Verify: it writes
        # discovery-derived configuration and can reset callback autodetection.
        occ richdocuments:activate-config --wopi-url "$code_internal" --callback-url "$code_callback" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail "Collabora activation failed; inspect $STATE/nextcloud-finish.log (root-only)."
        code_public=$(json get public_url)
        [ "$(occ config:app:get richdocuments wopi_url < /dev/null)" = "$code_internal" ] \
            && [ "$(occ config:app:get richdocuments wopi_callback_url < /dev/null)" = "$code_callback" ] \
            && [ "$(occ config:app:get richdocuments public_wopi_url < /dev/null)" = "${code_public%/}" ] \
            && [ "$(occ config:app:get richdocuments wopi_allowlist < /dev/null)" = "$(json get onlyoffice_ip)/32" ] \
            || fail "Collabora discovery/configuration postcondition differs; scheduling remains closed."
    fi
    occ background:cron < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    cron_closed
    mdo -u www /usr/local/bin/php -f "$APP/cron.php" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Initial background run failed; inspect the private finish log.'
    # Prune the only two writable code-tree paths; retain executable bits.
    # Repeating this after an interrupted permission pass is harmless.
    find "$APP" \( -path "$APP/config" -o -path "$APP/custom_apps" \) -prune -o \
        -exec chown -h root:www {} +
    find "$APP" \( -path "$APP/config" -o -path "$APP/custom_apps" \) -prune -o \
        \( -type d -o -type f \) -exec chmod u=rwX,g=rX,o= {} +
    chmod 750 "$APP/config" "$APP/custom_apps"
    chmod 600 "$APP/config/config.php"
    installed_check
    cron_closed
    # Push is a long-lived writer excluded by the strict closure inventory.
    # Start/prove it only after initial cron and the final closure check, but
    # before installing/enabling scheduling. Failure still stops Push and cron.
    if [ "$native_services" = yes ]; then
        check_client_push
    fi
    current_table=$(cron_check table "$TEMPLATES/www-crontab") \
        || fail 'Unexpected www crontab; scheduling remains disabled.'
    [ "$current_table" = "$cron_table" ] || fail 'The www crontab changed during finish.'
    case "$current_table" in
        absent) crontab -u www "$TEMPLATES/www-crontab" < /dev/null ;;
        present) ;; # Retain the exact existing native spool unchanged on Resume.
        *) fail 'Invalid crontab observation.' ;;
    esac
    [ "$(cron_check table "$TEMPLATES/www-crontab")" = present ] \
        || fail 'Installed www crontab did not match the source template.'
    sysrc cron_enable=YES < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    if [ "$native_services" = yes ]; then
        sysrc cloud_notify_push_enable=YES < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    fi
    if [ "$antivirus_active" = 1 ]; then
        sysrc clamav_clamd_enable=YES clamav_freshclam_enable=YES < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    fi
    start_service cron
    service cron onestatus < /dev/null >/dev/null 2>&1 \
        || fail 'Cron activation failed.'
    touch "$STATE/nextcloud-finished"
    cron_fenced=0
    antivirus_active=0
    push_active=0
    printf '%s\n' 'Nextcloud finish complete.'
}

if [ "$mode" = verify_harp_frontend ]; then
    select_web_server
    harp_selected=$(json harp-selected)
    check_harp_proxy verify "$harp_selected"
    json harp-frontend-check
    exit 0
fi
if [ "$mode" != prepare ] || [ -f "$STATE/nextcloud-packages" ]; then version_packages_check; fi
initialize_state
case "$mode" in install) install_nextcloud ;; checkpoint-ready) checkpoint_ready ;; *) "$mode" ;; esac
