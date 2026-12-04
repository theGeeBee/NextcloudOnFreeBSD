<?php
declare(strict_types=1);

/* CLI only. runtime.json is PUBLIC configuration; secret objects arrive only on
 * stdin. www inherits a root-opened descriptor 3 for that same public file, since
 * /root/cloud-installer remains 0700. Connector installation additionally receives
 * the locked public release record on fd4. No combined credential document is written.
 * Define CLOUD_NEXTCLOUD_LIBRARY to test the pure functions without provisioning.
 * Interfaces checked against nextcloud/server stable35 (2026-10-14):
 * core/Command/Maintenance/Install.php, lib/private/Setup.php,
 * lib/private/Console/Application.php, lib/public/IAppConfig.php,
 * lib/private/AppConfig.php, lib/private/AppFramework/Http/Request.php.
 */

const CLOUD_APP = '/usr/local/www/nextcloud';
const CLOUD_RUNTIME = '/root/cloud-installer/runtime.json';

// Only our fixed diagnostic codes are printable. Upstream errors can contain
// SQL, password verifiers or input values, even with exception arguments hidden.
final class CloudFailure extends RuntimeException {}

function cloudFail(int $code): never {
    throw new CloudFailure('', $code);
}

function cloudDiagnostic(Throwable $error): string {
    $messages = [
        10 => 'Invalid public configuration or phase input.',
        11 => 'Expected root database helper or www application helper.',
        12 => 'Selected Nextcloud code is missing, incomplete or different; inspect the prepare phase.',
        13 => 'The PHP interpreter must match the selected numeric upstream version and use 64-bit integers.',
        20 => 'Uncertain Nextcloud initialization: tables or data exist without a complete matching installation. Stop and inspect the host pre-install checkpoint; explicitly restore the coherent app/data/database checkpoint or recover manually before resuming. Nothing was deleted.',
        21 => 'Existing Nextcloud instance, administrator, hostname or database configuration does not match the immutable deployment.',
        22 => 'Nextcloud is in maintenance mode or needs an upgrade; resolve this before resuming.',
        23 => 'Database account or schema differs from this deployment; credentials were not changed.',
        24 => 'Nextcloud CLI installation failed. Inspect PHP extensions, directory permissions and database availability, then retry only if the database is still empty; otherwise use the host pre-install checkpoint.',
        25 => 'Selected Nextcloud app or service integration check failed; inspect the private phase log and configured services before retrying.',
        26 => 'Unable to connect to the managed database; check the service/socket and host-retained credentials.',
        27 => 'Unable to write the managed application configuration.',
        28 => 'Initialization checkpoint requires an unconfigured application, an empty Nextcloud database and an empty data directory. An existing installation cannot become a new initialization checkpoint.',
        29 => 'Connector authentication is incomplete or changed. Retain the original connector.json and app tree; explicit recovery is required before retrying. Automatic overwrite or adoption is refused.',
        30 => 'Nextcloud mimetype migrations remain pending after native repair; publication is blocked. Retry the installation phase or inspect the host pre-install checkpoint.',
        31 => 'SnappyMail public path configuration is incomplete, unsafe or changed; retain state for explicit configuration review. Partial state was not reset.',
        32 => 'The managed HaRP daemon is absent, conflicting, or not confirmed as default; existing registration was not overwritten.',
        33 => 'AppAPI could not confirm the registered HaRP daemon connection.',
    ];
    return $error instanceof CloudFailure
        ? ($messages[$error->getCode()] ?? 'Nextcloud helper failed.')
        : 'Nextcloud helper failed; inspect service health and the immutable deployment inputs. Raw exception output was suppressed.';
}

function cloudDecode(string $input): array {
    if (strlen($input) > 65536) {
        cloudFail(10);
    }
    $config = json_decode($input, true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($config) || array_is_list($config)) {
        cloudFail(10);
    }
    return $config;
}

function cloudRead($stream): array {
    $input = stream_get_contents($stream, 65537);
    if ($input === false) {
        cloudFail(10);
    }
    return cloudDecode($input);
}

function cloudString(mixed $value, int $min = 0, int $max = 1024): bool {
    return is_string($value) && strlen($value) >= $min && strlen($value) <= $max
        && !preg_match('/[\x00-\x1f\x7f]/', $value);
}

function cloudVersions(mixed $value): array {
    $patterns = [
        'nextcloud' => '[0-9]+\.[0-9]+\.[0-9]+',
        'onlyoffice' => '[0-9]+\.[0-9]+\.[0-9]+',
        'connector' => '[0-9]+\.[0-9]+\.[0-9]+',
        'connector_sha256' => '[a-f0-9]{64}',
        'php' => '[0-9]+(?:\.[0-9]+)+',
        'database' => '[0-9]+(?:\.[0-9]+)+',
        'freebsd_release' => '[0-9]+\.[0-9]+-RELEASE',
        'architecture' => '[a-z][a-z0-9_]*',
        'php_package' => 'php[0-9]+',
        'plan_sha256' => '[a-f0-9]{64}',
        'packages_sha256' => '[a-f0-9]{64}',
        'dependencies_sha256' => '[a-f0-9]{64}',
    ];
    if (is_array($value) && ($value['office_backend'] ?? null) === 'none') {
        unset($patterns['onlyoffice'], $patterns['connector'], $patterns['connector_sha256']);
        $patterns['office_backend'] = 'none';
    } elseif (is_array($value) && in_array($value['office_backend'] ?? null, ['eurooffice', 'collabora'], true)) {
        unset($patterns['onlyoffice']);
        $patterns['office_backend'] = '(?:eurooffice|collabora)';
        $patterns['connector_app'] = $value['office_backend'] === 'eurooffice' ? 'eurooffice' : 'richdocuments';
    }
    if (is_array($value) && array_key_exists('service_profile', $value)) {
        $patterns += ['service_profile' => 'native-v1', 'services_sha256' => '[a-f0-9]{64}', 'talk_selected' => '(?:yes|no)'];
    }
    if (is_array($value) && array_key_exists('app_installation', $value)) {
        unset($patterns['connector'], $patterns['connector_sha256'], $patterns['connector_app']);
        $patterns['app_installation'] = 'occ';
        $patterns['office_backend'] = '(?:onlyoffice|none|eurooffice|collabora)';
    }
    if (is_array($value) && array_key_exists('package_installation', $value)) {
        unset($patterns['packages_sha256'], $patterns['dependencies_sha256']);
        $patterns['package_installation'] = 'pkg';
        $patterns['requirements_sha256'] = '[a-f0-9]{64}';
        foreach (['php', 'database', 'onlyoffice'] as $key) {
            if (array_key_exists($key, $patterns)) { $patterns[$key] = '(?:[A-Za-z0-9._+][A-Za-z0-9.+_,\\~:\\-]*)?'; }
        }
        if (($value['app_installation'] ?? '') === 'occ'
            && ($value['architecture'] ?? '') === 'amd64') {
            // Runtime carries the unpatched base; staged policy admission and
            // native dependency ABI checks belong to versions.sh, not NC source.
            $patterns['freebsd_release'] = '[1-9][0-9]*\.(?:0|[1-9][0-9]*)-(?:RELEASE|STABLE|CURRENT)';
        }
    }
    if (!is_array($value) || array_diff(array_keys($value), array_keys($patterns))
        || array_diff(array_keys($patterns), array_keys($value))) {
        cloudFail(10);
    }
    if (($value['package_installation'] ?? '') === 'pkg' && ($value['app_installation'] ?? '') === 'occ'
        && ((int)explode('.', $value['freebsd_release'] ?? '')[0] < 15 || ($value['architecture'] ?? '') !== 'amd64')) {
        cloudFail(10);
    }
    foreach ($patterns as $key => $pattern) {
        $minimum = (($value['package_installation'] ?? '') === 'pkg' && in_array($key, ['php', 'database', 'onlyoffice'], true)) ? 0 : 1;
        if (!cloudString($value[$key], $minimum, 128) || !preg_match('~\A' . $pattern . '\z~', $value[$key])) {
            cloudFail(10);
        }
    }
    return $value;
}

function cloudPHPEnvironment(array $c, string $actual = PHP_VERSION, int $integerSize = PHP_INT_SIZE): void {
    if (!cloudPackageVersionMatches($c, $actual, $c['versions']['php']) || $integerSize !== 8
        || !preg_match('/\A[0-9]+(?:\.[0-9]+)+\z/', $actual)) {
        cloudFail(13);
    }
}

function cloudPackageVersionMatches(array $c, string $actual, string $preview): bool {
    // Native pkg owns the selected named flavor's version mapping. The preview
    // is an observation, not a second PHP/MariaDB compatibility gate.
    if (($c['versions']['package_installation'] ?? '') !== 'pkg') { return $actual === $preview; }
    return preg_match('/\A[0-9]+(?:\.[0-9]+)+\z/', $actual) === 1;
}

function cloudApps(mixed $selection): array {
    if (!is_string($selection)) {
        cloudFail(10);
    }
    if ($selection === '' || $selection === 'none') {
        return [];
    }
    $apps = explode(',', $selection);
    $sorted = $apps;
    sort($sorted, SORT_STRING);
    if ($apps !== $sorted || count(array_unique($apps)) !== count($apps)) {
        cloudFail(10);
    }
    foreach ($apps as $id) {
        if (!preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $id)
            || in_array($id, ['none', 'onlyoffice', 'eurooffice', 'richdocuments', 'richdocumentscode', 'richdocumentscode_arm64'], true)) {
            cloudFail(10);
        }
    }
    return $apps;
}

// app:list's disabled entry describes code on disk, NOT completed installation.
// Require the separate native installed_version to match before enabling it.
function cloudOptionalAppState(string $id, mixed $list, string $installed, bool $bundled = false): string {
    if ((!in_array($id, ['onlyoffice', 'eurooffice', 'richdocuments'], true) && cloudApps($id) !== [$id]) || !is_array($list)
        || !is_array($list['enabled'] ?? null) || !is_array($list['disabled'] ?? null)) {
        cloudFail(10);
    }
    $installed = rtrim($installed, "\r\n");
    $enabled = array_key_exists($id, $list['enabled']);
    $disabled = array_key_exists($id, $list['disabled']);
    if ($enabled && !$disabled && cloudString($installed, 1, 128)
        && $list['enabled'][$id] === $installed) {
        return 'enabled';
    }
    if ($disabled && !$enabled && cloudString($installed, 1, 128)
        && $list['disabled'][$id] === $installed . ' (installed ' . $installed . ')') {
        return 'disabled';
    }
    // Bundled files_external ships disabled before its first app:enable. It has
    // code/version metadata but no installed_version until native migrations run.
    if ($bundled && $id === 'files_external' && $disabled && !$enabled && $installed === ''
        && cloudString($list['disabled'][$id], 1, 128)
        && preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $list['disabled'][$id])) {
        return 'bundled';
    }
    if (!$enabled && !$disabled && $installed === '') {
        return 'missing';
    }
    cloudFail(10); // Partial code/migration, stale inventory or ambiguous status.
}

function cloudValidate(array $c): array {
    $c['versions'] = cloudVersions($c['versions'] ?? null);
    $none = ($c['versions']['office_backend'] ?? null) === 'none';
    $strings = ['public_hostname', 'public_url', 'storage_url', 'nextcloud_ip', 'onlyoffice_ip',
        'admin_username', 'db_name', 'timezone', 'admin_email', 'tls_mode', 'acme_email', 'repository'];
    if ($none) {
        $strings = array_values(array_diff($strings, ['storage_url', 'onlyoffice_ip']));
    }
    $budgets = ['php_memory_mb' => [512, 32768], 'php_children' => [$none ? 2 : 3, 512],
        'db_buffer_mb' => [128, 1048576], 'redis_memory_mb' => [32, 32768],
        'upload_max_mb' => [1, 1048576]];
    // An allowlist also rejects accidentally staged passwords/JWTs, including
    // unknown nested credential bundles. Nothing in this file is secret input.
    $keys = array_merge($strings, array_keys($budgets), ['proxy_networks', 'versions']);
    if (array_diff(array_keys($c), array_merge($keys, ['nextcloud_apps', 'native_services', 'nextcloud_defaults', 'default_phone_region',
            'external_storage', 'external_storage_smb', 'external_storage_ftp', 'web_server', 'database', 'enable_harp'])) || array_diff($keys, array_keys($c))) {
        cloudFail(10);
    }
    if (array_key_exists('enable_harp', $c) && (!is_bool($c['enable_harp'])
        || ($c['enable_harp'] && (($c['versions']['package_installation'] ?? '') !== 'pkg'
            || ($c['versions']['app_installation'] ?? '') !== 'occ')))) {
        cloudFail(10);
    }
    if (array_key_exists('database', $c) && ($c['database'] !== 'mariadb'
        && ($c['database'] !== 'postgresql' || ($c['versions']['package_installation'] ?? '') !== 'pkg'
            || ($c['versions']['app_installation'] ?? '') !== 'occ'))) {
        cloudFail(10);
    }
    if (array_key_exists('web_server', $c) && (!in_array($c['web_server'], ['apache', 'nginx'], true)
        || ($c['web_server'] === 'nginx' && (($c['versions']['package_installation'] ?? '') !== 'pkg'
            || ($c['versions']['app_installation'] ?? '') !== 'occ')))) {
        cloudFail(10);
    }
    if (array_key_exists('nextcloud_defaults', $c) && $c['nextcloud_defaults'] !== 'v1') {
        cloudFail(10);
    }
    if (array_key_exists('default_phone_region', $c)
        && (($c['nextcloud_defaults'] ?? '') !== 'v1' || !is_string($c['default_phone_region'])
            || ($c['default_phone_region'] !== '' && !preg_match('/\A[A-Z]{2}\z/', $c['default_phone_region'])))) {
        cloudFail(10);
    }
    if (array_key_exists('nextcloud_apps', $c)) {
        cloudApps($c['nextcloud_apps']);
    }
    cloudExternalStorage($c);
    foreach ($strings as $key) {
        if (!cloudString($c[$key])) {
            cloudFail(10);
        }
    }
    if (strlen($c['public_hostname']) > 253 || !preg_match('/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z/', $c['public_hostname'])
        || filter_var($c['public_hostname'], FILTER_VALIDATE_IP)) {
        cloudFail(10);
    }
    foreach ($none ? ['nextcloud_ip'] : ['nextcloud_ip', 'onlyoffice_ip'] as $key) {
        if (!filter_var($c[$key], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            cloudFail(10);
        }
        $octets = array_map('intval', explode('.', $c[$key]));
        if (!($octets[0] === 10 || ($octets[0] === 172 && $octets[1] >= 16 && $octets[1] <= 31)
            || ($octets[0] === 192 && $octets[1] === 168))) {
            cloudFail(10);
        }
    }
    if ((!$none && $c['nextcloud_ip'] === $c['onlyoffice_ip'])
        || !preg_match('/\A[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}\z/', $c['admin_username'])
        || $c['db_name'] !== 'nextcloud'
        || !in_array($c['timezone'], timezone_identifiers_list(DateTimeZone::ALL_WITH_BC), true)
        || !in_array($c['tls_mode'], ['acme', 'provided', 'external'], true)
        || !in_array($c['repository'], ['latest', 'quarterly'], true)) {
        cloudFail(10);
    }
    if (!preg_match('~\Ahttps://' . preg_quote($c['public_hostname'], '~') . '(?::([1-9][0-9]{0,4}))?/\z~', $c['public_url'], $url)
        || (isset($url[1]) && (int)$url[1] > 65535)) {
        cloudFail(10);
    }
    $storage = $c['tls_mode'] === 'external' ? 'http://' . $c['nextcloud_ip'] . '/'
        : 'https://' . $c['public_hostname'] . '/';
    if ((!$none && $c['storage_url'] !== $storage) || !is_array($c['proxy_networks']) || !array_is_list($c['proxy_networks'])
        || count($c['proxy_networks']) > 64
        || ($c['tls_mode'] === 'external') !== (count($c['proxy_networks']) > 0)) {
        cloudFail(10);
    }
    foreach ($c['proxy_networks'] as $network) {
        if (!is_string($network) || !preg_match('~\A([0-9.]+)/([1-9]|[12][0-9]|3[0-2])\z~', $network, $parts)
            || !filter_var($parts[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            cloudFail(10);
        }
        $mask = (0xffffffff << (32 - (int)$parts[2])) & 0xffffffff;
        if ((ip2long($parts[1]) & $mask) !== ip2long($parts[1])) {
            cloudFail(10);
        }
    }
    if (count(array_unique($c['proxy_networks'])) !== count($c['proxy_networks'])) {
        cloudFail(10);
    }
    foreach (['admin_email', 'acme_email'] as $key) {
        if ($key === 'acme_email' && $c['tls_mode'] !== 'acme' && $c[$key] === '') {
            continue;
        }
        if (!filter_var($c[$key], FILTER_VALIDATE_EMAIL)
            || !preg_match('/\A[A-Za-z0-9_.+%\-]+@[A-Za-z0-9.\-]+\z/', $c[$key])) {
            cloudFail(10);
        }
    }
    foreach ($budgets as $key => [$min, $max]) {
        if (!is_int($c[$key]) || $c[$key] < $min || $c[$key] > $max) {
            cloudFail(10);
        }
    }
    cloudNativeServices($c);
    return $c;
}

function cloudExact(array $value, array $keys): void {
    if (array_diff(array_keys($value), $keys) || array_diff($keys, array_keys($value))) {
        cloudFail(10);
    }
}

function cloudExternalStorage(array $c): void {
    foreach (['external_storage', 'external_storage_smb', 'external_storage_ftp'] as $key) {
        if (array_key_exists($key, $c) && !is_bool($c[$key])) { cloudFail(10); }
    }
    $selected = $c['external_storage'] ?? false;
    if ((($c['external_storage_smb'] ?? false) || ($c['external_storage_ftp'] ?? false)) && !$selected) { cloudFail(10); }
    $app = in_array('files_external', cloudApps($c['nextcloud_apps'] ?? ''), true);
    if ($selected && (!$app || ($c['versions']['service_profile'] ?? '') !== 'native-v1'
        || ($c['versions']['app_installation'] ?? '') !== 'occ'
        || ($c['versions']['package_installation'] ?? '') !== 'pkg')) { cloudFail(10); }
    if (($c['versions']['package_installation'] ?? '') === 'pkg' && $app !== $selected) { cloudFail(10); }
}

function cloudExternalExtensions(array $c, ?array $loaded = null): void {
    $loaded ??= get_loaded_extensions();
    foreach (['external_storage_smb' => 'smbclient', 'external_storage_ftp' => 'ftp'] as $key => $extension) {
        if (($c[$key] ?? false) && !in_array($extension, $loaded, true)) { cloudFail(25); }
    }
}

function cloudExternalObserved(array $c, object $manager, object $config, ?array $loaded = null): void {
    if (!($c['external_storage'] ?? false)) { return; }
    cloudExternalExtensions($c, $loaded);
    cloudObservedApp($manager, $config, 'files_external');
    // NC35 defines this as a lazy boolean, invisible to legacy IConfig reads.
    // Its lexicon defaults to false: require a stored key, not just that default.
    $appConfig = \OCP\Server::get(\OCP\IAppConfig::class);
    if (!$appConfig->hasKey('files_external', 'allow_user_mounting', null)
        || $appConfig->getValueBool('files_external', 'allow_user_mounting', true, true)) { cloudFail(25); }
}

function cloudExternalCheck(array $c): void {
    if (!($c['external_storage'] ?? false)) { cloudFail(10); }
    cloudInstalled($c);
    cloudBoot($c, 'external-storage-check');
    if (\OCP\Util::needUpgrade()) { cloudFail(22); }
    cloudExternalObserved($c, \OCP\Server::get(\OCP\App\IAppManager::class), \OCP\Server::get(\OCP\IConfig::class));
}

function cloudNativeServices(array $c): void {
    if (!isset($c['versions']['service_profile'])) {
        if (array_key_exists('native_services', $c)) { cloudFail(10); }
        return;
    }
    $s = $c['native_services'] ?? null;
    if (!is_array($s)) { cloudFail(10); }
    cloudExact($s, ['profile', 'push', 'talk']);
    $development = ($c['versions']['package_installation'] ?? '') === 'pkg'
        && ($c['versions']['app_installation'] ?? '') === 'occ'
        && preg_match('/\A([1-9][0-9]*)\.(?:0|[1-9][0-9]*)-(?:RELEASE|STABLE|CURRENT)\z/', $c['versions']['freebsd_release'], $release)
        && (int)$release[1] >= 15;
    if ($s['profile'] !== 'native-v1' || !is_array($s['push'])
        || ($c['versions']['freebsd_release'] !== '15.1-RELEASE' && !$development) || $c['versions']['architecture'] !== 'amd64'
        || (($c['versions']['package_installation'] ?? '') !== 'pkg'
            && (!str_starts_with($c['versions']['nextcloud'], '35.') || !str_starts_with($c['versions']['php'], '8.5.')))) {
        cloudFail(10);
    }
    $p = $s['push'];
    cloudExact($p, ['app', 'native', 'endpoint']);
    $fresh = ($c['versions']['app_installation'] ?? '') === 'occ';
    if ($fresh) {
        if ($p['app'] !== 'occ' || $p['native'] !== 'deferred' || $p['endpoint'] !== $c['public_url'] . 'push') { cloudFail(10); }
    } else {
    if (!is_array($p['app']) || !is_array($p['native']) || $p['endpoint'] !== $c['public_url'] . 'push') { cloudFail(10); }
    cloudExact($p['app'], ['version', 'sha256', 'size']);
    cloudExact($p['native'], ['version', 'url', 'sha256', 'size', 'architecture']);
    if ($p['app']['version'] !== '1.4.2' || $p['app']['sha256'] !== '4bd2d62de2de3814e399297bc2443ed127a3ca730e540976a959c0b5a89cc380'
        || $p['app']['size'] !== 26025475) { cloudFail(10); }
    foreach (['version' => '1.4.2', 'url' => 'https://github.com/nextcloud/notify_push/releases/download/v1.4.2/notify_push-x86_64-unknown-freebsd',
        'sha256' => '96fb41c23a84e9524cf0d7272d6744645d06a4bfc60845e6dee7d2fa6e8f646a', 'size' => 22800432, 'architecture' => 'amd64'] as $key => $value) {
        if ($p['native'][$key] !== $value) { cloudFail(10); }
    }
    }
    $apps = cloudApps($c['nextcloud_apps'] ?? '');
    if (in_array('notify_push', $apps, true)
        || (($s['talk'] !== null) !== ($c['versions']['talk_selected'] === 'yes'))
        || (($s['talk'] !== null) !== in_array('spreed', $apps, true))) { cloudFail(10); }
    if ($s['talk'] !== null) {
        if (!is_array($s['talk'])) { cloudFail(10); }
        cloudExact($s['talk'], ['signaling_url', 'turn_server']);
        if ($s['talk']['signaling_url'] !== $c['public_url'] . 'standalone-signaling/'
            || !is_string($s['talk']['turn_server'])
            || !preg_match('/\A([a-z0-9.-]+):([1-9][0-9]{0,4})\z/', $s['talk']['turn_server'], $m)
            || (int)$m[2] < 1024 || (int)$m[2] > 65535) { cloudFail(10); }
        if (preg_match('/\A[0-9.]+\z/', $m[1])) {
            if (!filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { cloudFail(10); }
        } elseif (strlen($m[1]) > 253
            || !preg_match('/\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $m[1])) { cloudFail(10); }
    }
}

function cloudServicesRecord(array $c, string $bytes): array {
    cloudNativeServices($c);
    if (!isset($c['native_services']) || !hash_equals($c['versions']['services_sha256'], hash('sha256', $bytes))) { cloudFail(29); }
    $s = cloudDecode($bytes);
    cloudExact($s, ['profile', 'policy_sha256', 'talk', 'push']);
    if ($s['profile'] !== 'native-v1' || $s['talk'] !== ($c['native_services']['talk'] !== null)
        || !is_string($s['policy_sha256']) || !preg_match('/\A[a-f0-9]{64}\z/', $s['policy_sha256']) || !is_array($s['push'])) { cloudFail(29); }
    cloudExact($s['push'], ['app', 'native']);
    if (($c['versions']['app_installation'] ?? '') === 'occ') {
        if ($s['push']['app'] !== 'occ' || $s['push']['native'] !== 'deferred') { cloudFail(29); }
        return $s;
    }
    $p = $c['native_services']['push'];
    if (!is_array($s['push']['native']) || !is_array($s['push']['app'])) { cloudFail(29); }
    cloudExact($s['push']['native'], array_keys($p['native']));
    foreach ($p['native'] as $key => $value) { if ($s['push']['native'][$key] !== $value) { cloudFail(29); } }
    cloudExact($s['push']['app'], ['release', 'sha256', 'size']);
    if ($s['push']['app']['sha256'] !== $p['app']['sha256'] || $s['push']['app']['size'] !== $p['app']['size']) { cloudFail(29); }
    $r = $s['push']['app']['release'];
    if (!is_array($r)) { cloudFail(29); }
    cloudExact($r, ['version', 'phpVersionSpec', 'platformVersionSpec', 'isNightly', 'signatureDigest', 'download', 'signature', 'certificate']);
    foreach (['version' => '1.4.2', 'phpVersionSpec' => '*', 'platformVersionSpec' => '>=30.0.0 <36.0.0',
        'isNightly' => false, 'signatureDigest' => 'sha512',
        'download' => 'https://github.com/nextcloud-releases/notify_push/releases/download/v1.4.2/notify_push-v1.4.2.tar.gz'] as $key => $value) {
        if ($r[$key] !== $value) { cloudFail(29); }
    }
    cloudConnectorCertificate($r['certificate']);
    if (!is_string($r['signature']) || strlen($r['signature']) > 16384
        || !preg_match('/\A[A-Za-z0-9+\/=\r\n]+\z/', $r['signature'])) { cloudFail(29); }
    $encoded = str_replace(["\r", "\n"], '', $r['signature']);
    $signature = base64_decode($encoded, true);
    if ($signature === false || $signature === '' || base64_encode($signature) !== $encoded) { cloudFail(29); }
    return $r;
}

function cloudSecrets(array $input, string $phase): array {
    $keys = match ($phase) {
        'database', 'checkpoint-ready' => ['db_password' => 12],
        'install' => ['admin_password' => 14, 'db_password' => 12],
        default => throw new CloudFailure('', 10),
    };
    if (array_diff(array_keys($input), array_keys($keys)) || array_diff(array_keys($keys), array_keys($input))) {
        cloudFail(10);
    }
    foreach ($keys as $key => $minimum) {
        if (!cloudString($input[$key], $minimum)) {
            cloudFail(10);
        }
    }
    return $input;
}

function cloudAuthority(array $c): string {
    return substr($c['public_url'], strlen('https://'), -1);
}

function cloudIdentity(array $c): string {
    ksort($c);
    return hash('sha256', json_encode($c, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
}

function cloudTokens(array $c): array {
    // Synchronous office previews need a callback to fetch the source file.
    // Reserve capacity rather than letting previews consume every PHP slot.
    $none = ($c['versions']['office_backend'] ?? null) === 'none';
    $callbacks = $none ? 0 : ($c['php_children'] >= 4 ? 2 : 1);
    $children = $c['php_children'] - $callbacks;
    $spare = max(1, intdiv($children, 4));
    $tls = $c['tls_mode'] === 'acme'
        ? '/usr/local/etc/letsencrypt/live/' . $c['public_hostname'] : '/usr/local/etc/cloud-tls';
    return [
        'PUBLIC_HOSTNAME' => $c['public_hostname'], 'PUBLIC_AUTHORITY' => cloudAuthority($c),
        'ADMIN_EMAIL' => $c['admin_email'], 'TIMEZONE' => $c['timezone'],
        'NEXTCLOUD_IP' => $c['nextcloud_ip'],
        ...($none ? [] : ['ONLYOFFICE_IP' => $c['onlyoffice_ip']]),
        'HTTP_CLIENTS' => implode(' ', array_merge($c['proxy_networks'], $none ? [] : [$c['onlyoffice_ip']], [$c['nextcloud_ip'], '127.0.0.1'])),
        'PHP_MEMORY_MB' => $c['php_memory_mb'], 'PHP_CHILDREN' => $children, 'PHP_MIN_SPARE' => $spare,
        'PHP_START_SERVERS' => min($children, max(2, $spare)),
        'PHP_MAX_SPARE' => min($children, max(2, intdiv($children, 2))),
        ...($none ? [] : ['PHP_CALLBACK_CHILDREN' => $callbacks]),
        'DB_BUFFER_MB' => $c['db_buffer_mb'], 'DB_CONNECTIONS' => max(32, $c['php_children'] + 16),
        'REDIS_MEMORY_MB' => $c['redis_memory_mb'], 'UPLOAD_MAX_MB' => $c['upload_max_mb'],
        'POST_MAX_MB' => $c['upload_max_mb'] + 16,
        'TLS_CHAIN' => $tls . '/fullchain.pem', 'TLS_KEY' => $tls . '/privkey.pem',
        'TLS_MODULES' => $c['tls_mode'] === 'external' ? '# TLS terminates at the external HTTPS proxy.'
            : "LoadModule ssl_module libexec/apache24/mod_ssl.so\nLoadModule socache_shmcb_module libexec/apache24/mod_socache_shmcb.so\nSSLSessionCache \"shmcb:/var/run/ssl_scache(512000)\"\nSSLSessionCacheTimeout 300",
    ];
}

function cloudRender(string $template, array $c): string {
    // Host DNAT still targets 443. Internal same-origin TLS callbacks need the
    // saved public port on the private NC address, sharing this exact vhost.
    // Dedicated tokens occur only in direct-TLS templates, never HTTP templates.
    $port = parse_url($c['public_url'], PHP_URL_PORT) ?? 443;
    if (isset($c['native_services']) && $c['tls_mode'] !== 'external' && $port !== 443) {
        $address = $c['nextcloud_ip'] . ':' . $port;
        $template = str_replace(['@@NATIVE_PRIVATE_TLS_LISTEN@@', '@@NATIVE_PRIVATE_TLS_ADDRESS@@'],
            ['Listen ' . $address . ' https', ' ' . $address], $template);
    } else {
        $template = str_replace(["@@NATIVE_PRIVATE_TLS_LISTEN@@\n", '@@NATIVE_PRIVATE_TLS_ADDRESS@@'], '', $template);
    }
    // Fresh workers install exact include lists, initially closed. Keep the
    // retained render contract for runtimes without the explicit occ policy.
    if (($c['versions']['app_installation'] ?? '') === 'occ') {
        $template = str_replace([
            "    IncludeOptional /usr/local/etc/apache24/cloud-onlyoffice.conf\n",
            "    IncludeOptional /usr/local/etc/apache24/cloud-harp.conf\n",
            '@@NATIVE_PUSH_PROXY@@', '@@NATIVE_PUSH_CALLBACK@@',
        ], ['', '', '    Include /usr/local/etc/apache24/cloud-routes.conf',
            'Include /usr/local/etc/apache24/cloud-servers.conf'], $template);
    } elseif (!isset($c['native_services'])) {
        $template = str_replace(["@@NATIVE_PUSH_PROXY@@\n", "@@NATIVE_PUSH_CALLBACK@@\n"], '', $template);
    } else {
        $template = str_replace(['@@NATIVE_PUSH_PROXY@@', '@@NATIVE_PUSH_CALLBACK@@'],
            ['    IncludeOptional /usr/local/etc/apache24/cloud-client-push.conf'
                . ($c['native_services']['talk'] === null ? '' : "\n    IncludeOptional /usr/local/etc/apache24/cloud-talk.conf"),
             'IncludeOptional /usr/local/etc/apache24/cloud-push-callback.conf'], $template);
    }
    $tokens = cloudTokens($c);
    $none = ($c['versions']['office_backend'] ?? null) === 'none';
    $peers = static fn (array $addresses): string => implode("\n", array_map(
        static fn (string $address): string => "        $address 1;", $addresses));
    $tokens += [
        'NGINX_PUBLIC_PORT' => $port,
        'NGINX_PRIVATE_TLS_LISTEN' => $c['tls_mode'] !== 'external' && $port !== 443
            ? '    listen ' . $c['nextcloud_ip'] . ':' . $port . ' ssl;' : '',
        'NGINX_EXTERNAL_PEERS' => $peers($c['proxy_networks']),
        'NGINX_HTTP_CLIENTS' => $peers(array_values(array_unique(array_merge(
            $c['proxy_networks'], $none ? [] : [$c['onlyoffice_ip']], [$c['nextcloud_ip'], '127.0.0.1'])))),
        'NGINX_OFFICE_POOL' => $none ? ''
            : '        ' . $c['onlyoffice_ip'] . ' unix:/var/run/php-fpm/office-callback.sock;',
    ];
    return preg_replace_callback('/@@([A-Z0-9_]+)@@/', static function (array $match) use ($tokens): string {
        if (!array_key_exists($match[1], $tokens)) {
            cloudFail(10);
        }
        return (string)$tokens[$match[1]];
    }, $template);
}

// Preserve packaged FPM defaults/comments, replacing only managed settings.
// PHP itself uses the production INI plus a separate late-loading drop-in.
function cloudPatchIni(string $base, string $overrides): string {
    $section = '';
    $managed = [];
    foreach (explode("\n", $overrides) as $line) {
        if (preg_match('/^\s*\[([^]]+)\]\s*$/', $line, $m)) {
            $section = $m[1];
        } elseif (preg_match('/^\s*([^;#][^=]*?)\s*=\s*(.*?)\s*$/', $line, $m)) {
            $managed[$section][trim($m[1])] = $m[2];
        }
    }
    $section = '';
    $result = [];
    $written = [];
    $sections = [];
    $flush = static function (string $name) use (&$result, &$written, $managed): void {
        foreach ($managed[$name] ?? [] as $key => $value) {
            if (!isset($written[$name][$key])) {
                $result[] = $key . ' = ' . $value;
                $written[$name][$key] = true;
            }
        }
    };
    foreach (explode("\n", rtrim($base)) as $line) {
        // FPM includes are parsed inline and can leave the active section in
        // an included pool. Emit missing global settings before that include,
        // never append them after it where FPM would interpret pool options.
        if (preg_match('/^\s*include\s*=/', $line)) {
            $flush($section);
        }
        if (preg_match('/^\s*\[([^]]+)\]\s*$/', $line, $m)) {
            $flush($section);
            $section = $m[1];
            $sections[$section] = true;
        } elseif (preg_match('/^\s*([^;#][^=]*?)\s*=/', $line, $m) && isset($managed[$section][trim($m[1])])) {
            $key = trim($m[1]);
            $line = isset($written[$section][$key]) ? '; cloud-installer duplicate: ' . $line
                : $key . ' = ' . $managed[$section][$key];
            $written[$section][$key] = true;
        }
        $result[] = $line;
    }
    $flush($section);
    foreach ($managed as $section => $values) {
        if ($section !== '' && !isset($sections[$section])) {
            $result[] = "\n; cloud-installer managed overrides\n[" . $section . ']';
            $flush($section);
        }
    }
    return implode("\n", $result) . "\n";
}

function cloudSystemConfig(array $c): array {
    $domains = array_values(array_unique([cloudAuthority($c), $c['public_hostname']]));
    $none = ($c['versions']['office_backend'] ?? null) === 'none';
    if (!$none && $c['tls_mode'] === 'external') {
        $domains[] = $c['nextcloud_ip']; // ONLYOFFICE's direct HTTP storage/callback URL.
    }
    if (isset($c['native_services'])) { $domains[] = '127.0.0.1:7868'; }
    return [
        'trusted_domains' => $domains,
        'trusted_proxies' => array_merge($c['tls_mode'] === 'external' ? $c['proxy_networks'] : [],
            isset($c['native_services']) ? ['127.0.0.1'] : []),
        'forwarded_for_headers' => ['HTTP_X_FORWARDED_FOR'],
        'overwrite.cli.url' => $c['public_url'],
        'overwritehost' => cloudAuthority($c), 'overwriteprotocol' => 'https',
        'htaccess.RewriteBase' => '/', 'datadirectory' => '/var/nc-data',
        'tempdirectory' => '/var/nc-tmp/nextcloud',
        'apps_paths' => [
            ['path' => '/usr/local/www/nextcloud/apps', 'url' => '/apps', 'writable' => false],
            ['path' => '/usr/local/www/nextcloud/custom_apps', 'url' => '/custom_apps', 'writable' => true],
        ],
        'upgrade.disable-web' => true,
        'setup_create_db_user' => false,
        ...((cloudDatabaseType($c) === 'mysql') ? ['mysql.utf8mb4' => true] : []),
        'filelocking.enabled' => true, 'memcache.local' => '\\OC\\Memcache\\APCu',
        'memcache.distributed' => '\\OC\\Memcache\\Redis', 'memcache.locking' => '\\OC\\Memcache\\Redis',
        'redis' => ['host' => '/var/run/redis/private/nextcloud.sock', 'port' => 0, 'timeout' => 1.5],
        // Private office callbacks and explicitly selected LAN HTTP storage.
        // PF still protects the host/managed networks; TLS verification is unchanged.
        ...(!$none || ($c['external_storage'] ?? false) ? ['allow_local_remote_servers' => true] : []),
        'maintenance_window_start' => 1,
        'log_type' => 'file', 'logfile' => '/var/log/nextcloud/nextcloud.log',
        'loglevel' => 2, 'logtimezone' => $c['timezone'], 'logdateformat' => 'Y-m-d H:i:s T',
        'log_rotate_size' => 104857600, 'debug' => false, 'profiler' => false,
        'mail_smtpmode' => 'null', // No SMTP relay was requested/verified.
        'mail_from_address' => 'cloud', 'mail_domain' => $c['public_hostname'],
        ...(($c['nextcloud_defaults'] ?? '') === 'v1' ? [
            'default_timezone' => $c['timezone'],
            'serverid' => 0,
            ...(($c['default_phone_region'] ?? '') !== '' ? ['default_phone_region' => $c['default_phone_region']] : []),
        ] : []),
    ];
}

function cloudConnector(array $connector, array $c): array {
    if (($c['versions']['office_backend'] ?? 'onlyoffice') !== 'onlyoffice'
        || array_keys($connector) !== ['apps'] || !is_array($connector['apps'])
        || array_keys($connector['apps']) !== ['onlyoffice'] || !is_array($connector['apps']['onlyoffice'])) {
        cloudFail(10);
    }
    $app = $connector['apps']['onlyoffice'];
    $keys = ['DocumentServerUrl', 'DocumentServerInternalUrl', 'StorageUrl', 'jwt_secret', 'jwt_header', 'verify_peer_off'];
    if (array_diff(array_keys($app), $keys) || array_diff($keys, array_keys($app))) {
        cloudFail(10);
    }
    foreach ($app as $value) {
        if (!cloudString($value)) {
            cloudFail(10);
        }
    }
    if ($app['DocumentServerUrl'] !== $c['public_url'] . 'onlyoffice/'
        || $app['DocumentServerInternalUrl'] !== 'http://' . $c['onlyoffice_ip'] . ':8081/'
        || $app['StorageUrl'] !== $c['storage_url'] || $app['jwt_header'] !== 'AuthorizationJWT'
        || $app['verify_peer_off'] !== 'false' || strlen($app['jwt_secret']) < 32) {
        cloudFail(10);
    }
    return $app;
}

function cloudVmConnector(array $connector, array $c): array {
    $backend = $c['versions']['office_backend'] ?? '';
    $appId = cloudConnectorId($c);
    if (!in_array($backend, ['eurooffice', 'collabora'], true)
        || array_keys($connector) !== ['apps'] || !is_array($connector['apps'])
        || array_keys($connector['apps']) !== [$appId] || !is_array($connector['apps'][$appId])) {
        cloudFail(10);
    }
    $app = $connector['apps'][$appId];
    $expected = $backend === 'eurooffice' ? [
        'DocumentServerUrl' => $c['public_url'] . 'eurooffice/',
        'DocumentServerInternalUrl' => 'http://' . $c['onlyoffice_ip'] . ':8081/',
        'StorageUrl' => $c['storage_url'], 'jwt_header' => 'AuthorizationJWT', 'verify_peer_off' => 'false',
    ] : [
        'wopi_url' => 'http://' . $c['onlyoffice_ip'] . ':8081/collabora/',
        'wopi_callback_url' => $c['storage_url'], 'wopi_allowlist' => $c['onlyoffice_ip'] . '/32',
    ];
    $keys = array_keys($expected);
    if ($backend === 'eurooffice') {
        $keys[] = 'jwt_secret';
        if (!cloudString($app['jwt_secret'] ?? null, 64, 64)
            || !preg_match('/\A[a-fA-F0-9]{64}\z/', $app['jwt_secret'])) {
            cloudFail(10);
        }
    }
    if (array_diff(array_keys($app), $keys) || array_diff($keys, array_keys($app))) {
        cloudFail(10);
    }
    foreach ($expected as $key => $value) {
        if (($app[$key] ?? null) !== $value) {
            cloudFail(10);
        }
    }
    return $app; // Validation only. No app/config import or activation is done.
}

function cloudDatabaseType(array $c): string {
    return ($c['database'] ?? 'mariadb') === 'postgresql' ? 'pgsql' : 'mysql';
}

function cloudPDO(array $c, ?string $password = null): PDO {
    try {
        $pg = cloudDatabaseType($c) === 'pgsql';
        $dsn = $pg
            ? ($password === null ? 'pgsql:host=/var/run/postgresql;port=5432;dbname=postgres'
                : 'pgsql:host=127.0.0.1;port=5432;dbname=nextcloud;sslmode=disable') . ';connect_timeout=5'
            : ($password === null ? 'mysql:unix_socket=/var/run/mysql/mysql.sock;charset=utf8mb4'
                : 'mysql:host=127.0.0.1;dbname=nextcloud;charset=utf8mb4');
        return new PDO($dsn, $password === null ? ($pg ? 'postgres' : 'root') : 'nextcloud', $password,
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
    } catch (Throwable) {
        cloudFail(26);
    }
}

function cloudDatabaseVersion(array $c, string $actual): void {
    if (cloudDatabaseType($c) === 'pgsql') {
        if (!preg_match('/\A[0-9]+(?:\.[0-9]+)+\z/', $actual)) { cloudFail(23); }
        return; // Fresh repository-current PG only. Signed package roots own selection.
    }
    if (!preg_match('/\A([0-9]+(?:\.[0-9]+)+)-MariaDB(?:[-+][A-Za-z0-9.+_~-]+)?\z/', $actual, $version)
        || !cloudPackageVersionMatches($c, $version[1], $c['versions']['database'])) {
        cloudFail(23);
    }
}

function cloudReadDatabaseVersion(array $c, PDO $db): void {
    cloudDatabaseVersion($c, (string)$db->query(
        cloudDatabaseType($c) === 'pgsql' ? 'SHOW server_version' : 'SELECT VERSION()')->fetchColumn());
}

// PostgreSQL accepts a preformatted SCRAM verifier. Generated DB passwords
// are ASCII hex, so SASLprep does not change the bytes. Neither cleartext nor
// the verifier is written to a file, an environment variable or command argv.
function cloudPostgresVerifier(string $password, string $salt): string {
    $salted = hash_pbkdf2('sha256', $password, $salt, 4096, 32, true);
    $client = hash_hmac('sha256', 'Client Key', $salted, true);
    $server = hash_hmac('sha256', 'Server Key', $salted, true);
    return 'SCRAM-SHA-256$4096:' . base64_encode($salt) . '$'
        . base64_encode(hash('sha256', $client, true)) . ':' . base64_encode($server);
}

function cloudEnsurePostgres(array $c, PDO $db, string $password): void {
    cloudReadDatabaseVersion($c, $db);
    if (!preg_match('/\A[a-f0-9]{64}\z/', $password)) { cloudFail(23); }
    $account = $db->query("SELECT rolpassword,
        (rolcanlogin AND NOT (rolsuper OR rolinherit OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
         AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = pg_authid.oid OR roleid = pg_authid.oid))::int AS minimal
        FROM pg_authid WHERE rolname='nextcloud'")->fetch(PDO::FETCH_ASSOC);
    $database = $db->query("SELECT (pg_get_userbyid(datdba)='nextcloud' AND NOT datistemplate
        AND datallowconn AND pg_encoding_to_char(encoding)='UTF8')::int
        FROM pg_database WHERE datname='nextcloud'")->fetchColumn();
    if ($database !== false && ($account === false || (int)$database !== 1)) { cloudFail(23); }
    if ($account === false) {
        $db->exec("SET log_statement='none'");
        $db->exec("SET log_min_error_statement='panic'");
        $verifier = $db->quote(cloudPostgresVerifier($password, random_bytes(16)));
        $db->exec("CREATE ROLE nextcloud LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD $verifier");
    } else {
        $saved = $account['rolpassword'];
        if ((int)$account['minimal'] !== 1 || !is_string($saved)
            || !preg_match('/\ASCRAM-SHA-256\$4096:([A-Za-z0-9+\/=]{24})\$/', $saved, $parts)
            || ($salt = base64_decode($parts[1], true)) === false || strlen($salt) !== 16
            || !hash_equals($saved, cloudPostgresVerifier($password, $salt))) {
            cloudFail(23); // Never reset or weaken an existing role's credentials.
        }
    }
    if ($database === false) {
        $db->exec("CREATE DATABASE nextcloud OWNER nextcloud TEMPLATE template0 ENCODING 'UTF8'");
    }
}

function cloudEnsureDatabase(array $c, PDO $db, string $password): void {
    cloudReadDatabaseVersion($c, $db);
    // Account statements never enter general, slow or binary logs. The hash is
    // built only in PHP memory, never in an SQL file, shell variable or argv.
    $db->exec('SET SESSION sql_log_bin=0');
    $db->exec('SET SESSION sql_log_off=1');
    $db->exec('SET SESSION long_query_time=31536000');
    $verifier = '*' . strtoupper(sha1(sha1($password, true)));
    $privileges = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'INDEX',
        'ALTER', 'REFERENCES', 'CREATE TEMPORARY TABLES', 'LOCK TABLES'];
    $account = $db->query("SELECT plugin, authentication_string FROM mysql.user WHERE User='nextcloud' AND Host='127.0.0.1'")->fetch(PDO::FETCH_ASSOC);
    if ($account !== false && ($account['plugin'] !== 'mysql_native_password'
        || !hash_equals($verifier, $account['authentication_string']))) {
        cloudFail(23);
    }
    if ($account !== false) {
        foreach ($db->query("SHOW GRANTS FOR 'nextcloud'@'127.0.0.1'")->fetchAll(PDO::FETCH_COLUMN) as $grant) {
            // SHOW GRANTS can include the verifier: examine it only in memory.
            if (str_contains($grant, 'WITH GRANT OPTION')) { cloudFail(23); }
            if (str_starts_with($grant, 'GRANT USAGE ON *.* TO ')) { continue; }
            $prefix = strstr($grant, ' ON `nextcloud`.* TO ', true);
            if ($prefix === false || !str_starts_with($prefix, 'GRANT ')
                || array_diff(explode(', ', substr($prefix, 6)), $privileges)) {
                cloudFail(23);
            }
        }
    }
    $db->exec('CREATE DATABASE IF NOT EXISTS `nextcloud` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
    if ($db->query("SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='nextcloud'")->fetchColumn() !== 'utf8mb4_bin') {
        cloudFail(23);
    }
    $db->exec("CREATE USER IF NOT EXISTS 'nextcloud'@'127.0.0.1' IDENTIFIED VIA mysql_native_password USING '$verifier'");
    // ALTER is safe only after existing credentials have matched above.
    $db->exec("ALTER USER 'nextcloud'@'127.0.0.1' IDENTIFIED VIA mysql_native_password USING '$verifier'");
    $db->exec("GRANT " . implode(', ', $privileges) . " ON `nextcloud`.* TO 'nextcloud'@'127.0.0.1'");
    $db->exec("ALTER USER 'root'@'localhost' IDENTIFIED VIA unix_socket");
    foreach ($db->query("SELECT User, Host FROM mysql.user WHERE User='' OR (User='root' AND Host <> 'localhost')")->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $db->exec('DROP USER IF EXISTS ' . $db->quote($row['User']) . '@' . $db->quote($row['Host']));
    }
}

function cloudDatabase(array $c, array $secret): void {
    if (cloudDatabaseType($c) === 'pgsql') {
        $postgres = posix_getpwnam('postgres');
        if ($postgres === false || posix_geteuid() !== $postgres['uid']) { cloudFail(11); }
        cloudEnsurePostgres($c, cloudPDO($c), $secret['db_password']);
    } else {
        if (posix_geteuid() !== 0) { cloudFail(11); }
        cloudEnsureDatabase($c, cloudPDO($c), $secret['db_password']);
    }
    cloudPDO($c, $secret['db_password'])->query('SELECT 1');
}

function cloudWWW(): void {
    $www = posix_getpwnam('www');
    if ($www === false || posix_geteuid() !== $www['uid']) {
        cloudFail(11);
    }
}

function cloudSelectedCodeVersion(array $c, mixed $version): bool {
    return is_string($version) && preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\z/', $version)
        && implode('.', array_slice(explode('.', $version), 0, 3)) === $c['versions']['nextcloud'];
}

function cloudCode(array $c, string $path = CLOUD_APP): string {
    foreach (['version.php', 'occ', '.htaccess', 'lib/base.php', '3rdparty/autoload.php', 'core/signature.json'] as $file) {
        if (!is_file($path . '/' . $file) || is_link($path . '/' . $file)) {
            cloudFail(12);
        }
    }
    // Do not execute application code as root just to identify its version.
    $source = file_get_contents($path . '/version.php', false, null, 0, 65537);
    if ($source === false || strlen($source) > 65536
        || preg_match_all('~\$OC_VersionString\s*=\s*([\'"])([0-9]+\.[0-9]+\.[0-9]+)\1\s*;~', $source, $public, PREG_SET_ORDER) !== 1
        || $public[0][2] !== $c['versions']['nextcloud']) {
        cloudFail(12); // Internal build tuples alone cannot distinguish an RC.
    }
    if (preg_match_all('/\$OC_Version\s*=\s*(?:array\s*\(|\[)\s*([0-9]+)\s*,\s*([0-9]+)\s*,\s*([0-9]+)\s*,\s*([0-9]+)\s*(?:\)|\])\s*;/', $source, $matches, PREG_SET_ORDER) !== 1) {
        cloudFail(12);
    }
    $version = implode('.', array_slice($matches[0], 1));
    if (!cloudSelectedCodeVersion($c, $version)) {
        cloudFail(12);
    }
    return $version;
}

function cloudAppConfig(): array {
    cloudWWW();
    $file = CLOUD_APP . '/config/config.php';
    if (!file_exists($file)) {
        return [];
    }
    if (is_link($file) || !is_file($file) || glob(CLOUD_APP . '/config/*.config.php')) {
        cloudFail(21);
    }
    $CONFIG = [];
    try {
        require $file;
    } catch (Throwable) {
        cloudFail(20);
    }
    if (!is_array($CONFIG)) {
        cloudFail(21);
    }
    return $CONFIG;
}

// Pure decision function: a failed migration is NOT resumed by rerunning setup.
// A host app/data/database checkpoint is the explicit recovery boundary.
function cloudInstallDecision(array $c, array $app, int $tables, array $dataEntries, bool $admin): string {
    if ($app !== [] && ($app['cloud_installer_identity'] ?? '') !== cloudIdentity($c)) {
        cloudFail(21);
    }
    if (($app['installed'] ?? false) === true) {
        if (($app['maintenance'] ?? false) !== false || !cloudSelectedCodeVersion($c, $app['version'] ?? null)) {
            cloudFail(22);
        }
        if ($tables === 0 || !$admin || !in_array('.ncdata', $dataEntries, true)
            || ($app['dbname'] ?? '') !== 'nextcloud' || ($app['dbuser'] ?? '') !== 'nextcloud'
            || ($app['dbhost'] ?? '') !== '127.0.0.1' || ($app['dbtype'] ?? '') !== cloudDatabaseType($c)
            || (cloudDatabaseType($c) === 'pgsql' && !in_array($app['dbport'] ?? '', ['', '5432', 5432], true))
            || ($app['dbtableprefix'] ?? '') !== 'oc_' || ($app['datadirectory'] ?? '') !== '/var/nc-data'
            || ($app['overwrite.cli.url'] ?? '') !== $c['public_url']
            || !in_array(cloudAuthority($c), $app['trusted_domains'] ?? [], true)
            || !cloudString($app['instanceid'] ?? null, 1)) {
            cloudFail(21);
        }
        return 'installed';
    }
    // Setup's environment check creates only these two data-protection files
    // before migrations. Keep them, and all generated config values, on retry.
    $allowed = $app === [] ? [] : ['.htaccess', 'index.html'];
    if ($tables !== 0 || array_diff($dataEntries, $allowed)) {
        cloudFail(20);
    }
    return 'fresh';
}

function cloudDatabaseObjects(array $c, PDO $db): int {
    if (cloudDatabaseType($c) === 'mysql') {
        return (int)$db->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='nextcloud'")->fetchColumn();
    }
    // Treat unexpected objects as a dirty initialization, not only ordinary
    // tables. Ignore only the schemas/objects in a new template0-derived DB.
    return (int)$db->query("SELECT
        (SELECT count(*) FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','pg_toast','public')
            AND nspname !~ '^pg_(toast_)?temp_[0-9]+$')
        + (SELECT count(*) FROM pg_depend WHERE refclassid='pg_namespace'::regclass AND refobjid='public'::regnamespace)
        + (SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace)
        + (SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace)
        + (SELECT count(*) FROM pg_type WHERE typnamespace='public'::regnamespace)
        + (SELECT count(*) FROM pg_extension WHERE extname <> 'plpgsql')")->fetchColumn();
}

function cloudInspect(array $c, array $app, PDO $db): string {
    cloudReadDatabaseVersion($c, $db);
    $tables = cloudDatabaseObjects($c, $db);
    $admin = false;
    if (($app['installed'] ?? false) === true) {
        try {
            $query = $db->prepare("SELECT COUNT(*) FROM oc_users u INNER JOIN oc_group_user g ON g.uid=u.uid WHERE u.uid=? AND g.gid='admin'");
            $query->execute([$c['admin_username']]);
            $admin = (int)$query->fetchColumn() === 1;
            $admin = $admin && $db->query("SELECT configvalue FROM oc_appconfig WHERE appid='core' AND configkey='installedat'")->fetchColumn() !== false;
        } catch (Throwable) {
            cloudFail(20);
        }
    }
    $entries = scandir('/var/nc-data');
    if ($entries === false) {
        cloudFail(21);
    }
    return cloudInstallDecision($c, $app, $tables, array_values(array_diff($entries, ['.', '..', '.zfs'])), $admin);
}

function cloudInstalled(array $c): void {
    $version = cloudCode($c);
    $app = cloudAppConfig();
    if (($app['installed'] ?? false) === true && ($app['version'] ?? '') !== $version) {
        cloudFail(22);
    }
    if (!cloudString($app['dbpassword'] ?? null, 1)
        || cloudInspect($c, $app, cloudPDO($c, $app['dbpassword'])) !== 'installed') {
        cloudFail(20);
    }
}

function cloudCheckpointState(bool $configured, int $tables, array $dataEntries): void {
    if ($configured || $tables !== 0 || $dataEntries !== []) {
        cloudFail(28);
    }
}

function cloudCheckpointReady(array $c, array $secret): void {
    cloudWWW();
    cloudCode($c);
    $config = CLOUD_APP . '/config/config.php';
    $configured = file_exists($config) || is_link($config) || (bool)glob(CLOUD_APP . '/config/*.config.php');
    // Do not bootstrap Nextcloud here: that could create protection files or
    // other application state. PDO only reads metadata; no SQL/auth data prints.
    $db = cloudPDO($c, $secret['db_password']);
    cloudReadDatabaseVersion($c, $db);
    $tables = cloudDatabaseObjects($c, $db);
    $entries = scandir('/var/nc-data');
    if ($entries === false) {
        cloudFail(28);
    }
    cloudCheckpointState($configured, $tables, array_values(array_diff($entries, ['.', '..', '.zfs'])));
}

function cloudBoot(array $c, string $command): void {
    cloudWWW();
    if (!chdir(CLOUD_APP)) {
        cloudFail(12);
    }
    // ConsoleEvent and profiler argv are credential-free, too.
    $GLOBALS['argv'] = $_SERVER['argv'] = [CLOUD_APP . '/occ', $command];
    $_SERVER['argc'] = 2;
    $_SERVER['SCRIPT_FILENAME'] = $_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = CLOUD_APP . '/occ';
    $_SERVER['HTTP_HOST'] = cloudAuthority($c);
    $_SERVER['SERVER_NAME'] = $c['public_hostname'];
    $_SERVER['HTTPS'] = 'on';
    define('OC_CONSOLE', 1);
    require CLOUD_APP . '/lib/versioncheck.php';
    require CLOUD_APP . '/lib/base.php';
    set_time_limit(0);
}

// This field belongs to the installed app's native configuration, not Apache.
// Only a pristine fresh data tree may bootstrap native defaults. Never reset
// missing/corrupt configuration in a tree containing any previous state.
function cloudSnappyMeta(string $file, bool $private = true): array {
    clearstatcache(true, $file);
    if (!str_starts_with($file, '/') || realpath($file) !== $file) { cloudFail(31); }
    for ($parent = dirname($file); ; $parent = dirname($parent)) {
        $s = @lstat($parent);
        if (!$s || ($s['mode'] & 0170000) !== 0040000 || !in_array($s['uid'], [0, posix_geteuid()], true)
            || (($s['mode'] & 0022) && !($s['uid'] === 0 && ($s['mode'] & 01000)))) { cloudFail(31); }
        if ($parent === '/') { break; }
    }
    $s = @lstat($file);
    if (!$s || ($s['mode'] & 0170000) !== 0100000 || $s['nlink'] !== 1
        || $s['size'] < 1 || $s['size'] > 262144
        || ($private ? ($s['uid'] !== posix_geteuid() || ($s['mode'] & 07777) !== 0600)
                     : (!in_array($s['uid'], [0, posix_geteuid()], true) || ($s['mode'] & 07022)))) { cloudFail(31); }
    return array_intersect_key($s, array_flip(['dev', 'ino', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtime', 'ctime']));
}

function cloudSnappyRead(string $file, bool $private = true): array {
    $before = cloudSnappyMeta($file, $private);
    $stream = @fopen($file, 'rb');
    if ($stream === false) { cloudFail(31); }
    try {
        $opened = array_intersect_key(fstat($stream), $before);
        if ($opened !== $before) { cloudFail(31); }
        $bytes = stream_get_contents($stream, 262145);
        if ($opened !== $before || !is_string($bytes) || strlen($bytes) !== $before['size']
            || array_intersect_key(fstat($stream), $before) !== $before
            || cloudSnappyMeta($file, $private) !== $before) { cloudFail(31); }
        return [$bytes, $before];
    } finally { fclose($stream); }
}

function cloudSnappyParsed(string $bytes): array {
    $value = @parse_ini_string($bytes, true, INI_SCANNER_RAW);
    if (!is_array($value) || !is_array($value['webmail'] ?? null)
        || !is_string($value['webmail']['app_path'] ?? null)) { cloudFail(31); }
    return $value;
}

function cloudSnappyOrdered(array $value): array {
    foreach ($value as &$item) { if (is_array($item)) { $item = cloudSnappyOrdered($item); } }
    unset($item); ksort($value); return $value;
}

function cloudSnappyPristine(string $base, string $data): void {
    if ($data !== $base . '/appdata_snappymail/' || realpath($base) !== $base) { cloudFail(31); }
    for ($parent = $base; ; $parent = dirname($parent)) {
        $s = @lstat($parent);
        if (!$s || ($s['mode'] & 0170000) !== 0040000 || !in_array($s['uid'], [0, posix_geteuid()], true)
            || (($s['mode'] & 0022) && !($s['uid'] === 0 && ($s['mode'] & 01000)))) { cloudFail(31); }
        if ($parent === '/') { break; }
    }
    if (lstat($base)['uid'] !== posix_geteuid()) { cloudFail(31); }
    $root = rtrim($data, '/');
    clearstatcache(true, $root);
    if (@lstat($root) === false) {
        if (!is_readable($base) || !is_executable($base)) { cloudFail(31); }
        return; // The native engine, never this helper, creates its data directory.
    }
    $pending = [$root]; $count = 0;
    while ($pending) {
        $directory = array_pop($pending);
        $s = @lstat($directory);
        if (++$count > 64 || !$s || ($s['mode'] & 0170000) !== 0040000
            || $s['uid'] !== posix_geteuid() || ($s['mode'] & 07022)
            || realpath($directory) !== $directory) { cloudFail(31); }
        $stream = @opendir($directory);
        if ($stream === false) { cloudFail(31); }
        try {
            while (false !== ($name = readdir($stream))) {
                if ($name === '.' || $name === '..') { continue; }
                if ($count + count($pending) >= 64) { cloudFail(31); }
                $pending[] = $directory . '/' . $name; // Every entry must be a protected directory.
            }
        } finally { closedir($stream); }
    }
}

function cloudSnappyConfigure(string $file, string $canonical, bool $mutate, callable $load, bool $initialize = false): void {
    if (!preg_match('~\A/(?:[A-Za-z0-9_.-]+/)+app/\z~', $canonical)
        || preg_match('~/(?:\.|\.\.)/~', $canonical)) { cloudFail(31); }
    if ($initialize && !$mutate) { cloudFail(31); }
    // Fresh native defaults are the preservation baseline, not invented settings.
    $loaded = $initialize ? $load(true) : null;
    $initial = cloudSnappyRead($file);
    $before = cloudSnappyParsed($initial[0]);
    $current = $before['webmail']['app_path'];
    if ($current === $canonical) { return; } // No vendor Load, Set or Save.
    if (!$mutate || $current !== '') { cloudFail(31); }
    [$config, $version] = $loaded ?? $load(false);
    if (cloudSnappyRead($file) !== $initial || $config->Get('webmail', 'app_path') !== '') { cloudFail(31); }
    $config->Set('webmail', 'app_path', $canonical);
    if ($config->Get('webmail', 'app_path') !== $canonical || $config->Save() !== true) { cloudFail(31); }
    $after = cloudSnappyParsed(cloudSnappyRead($file)[0]);
    if ($after['webmail']['app_path'] !== $canonical) { cloudFail(31); }
    // Preserve private values in memory only; Save generates these two metadata keys.
    foreach (['current', 'saved'] as $key) {
        if (($before['version'][$key] ?? null) !== ($after['version'][$key] ?? null)) {
            $value = $after['version'][$key] ?? null;
            if ($key === 'current' ? $value !== $version
                : (!is_string($value) || DateTimeImmutable::createFromFormat(DATE_RFC2822, $value) === false)) { cloudFail(31); }
        }
        unset($before['version'][$key], $after['version'][$key]);
    }
    unset($before['webmail']['app_path'], $after['webmail']['app_path']);
    if (cloudSnappyOrdered($before) !== cloudSnappyOrdered($after)) { cloudFail(31); }
}

function cloudSnappyPath(array $c, bool $mutate): void {
    if (($c['versions']['app_installation'] ?? '') !== 'occ'
        || !in_array('snappymail', cloudApps($c['nextcloud_apps'] ?? ''), true)) { cloudFail(10); }
    cloudInstalled($c);
    cloudBoot($c, $mutate ? 'snappymail-configure' : 'snappymail-check');
    if (\OCP\Util::needUpgrade()) { cloudFail(22); }
    $manager = \OCP\Server::get(\OCP\App\IAppManager::class);
    cloudSnappyContext($manager, $mutate);
}

function cloudSnappyContext(object $manager, bool $mutate): void {
    if (!$manager->isEnabledForAnyone('snappymail')) { cloudFail(31); }
    $app = $manager->getAppPath('snappymail');
    $canonical = $manager->getAppWebPath('snappymail') . '/app/';
    cloudSnappyMeta($app . '/lib/Util/SnappyMailHelper.php', false);
    require_once $app . '/lib/Util/SnappyMailHelper.php';
    // The helper's data-directory accessor does not load the embedded engine.
    $data = \OCA\SnappyMail\Util\SnappyMailHelper::getAppDataFolder();
    cloudSnappyMeta($app . '/app/include.php', false);
    require_once $app . '/app/include.php';
    if (APP_DATA_FOLDER_PATH !== $data || defined('MULTIDOMAIN')
        || (defined('APP_CONFIGURATION_NAME') && APP_CONFIGURATION_NAME !== '')) { cloudFail(31); }
    $file = $data . '_data_/_default_/configs/application.ini';
    $initialize = !file_exists($file);
    if ($initialize) {
        if (!$mutate) { cloudFail(31); }
        cloudSnappyPristine(\OCA\SnappyMail\Util\SnappyMailHelper::getDataDirectory(), $data);
    }
    $index = cloudSnappyRead($app . '/app/index.php', false)[0];
    if (preg_match_all("~define\\(\\s*['\"]APP_VERSION['\"]\\s*,\\s*['\"]([^'\"\\r\\n]+)['\"]\\s*\\)~", $index, $matches) !== 1) { cloudFail(31); }
    $initialized = static function () use ($data, $matches): void {
        if (cloudSnappyRead($data . 'INSTALLED', false)[0] !== $matches[1][0]) { cloudFail(31); }
        $salt = cloudSnappyMeta($data . 'SALT.php', false); // Metadata only, never read the salt.
        if ($salt['size'] < 32 || $salt['size'] > 4096) { cloudFail(31); }
    };
    // Canonical configuration skips vendor Load/Save, not existing-state checks.
    if (!$initialize) { $initialized(); }
    cloudSnappyConfigure($file, $canonical, $mutate, static function (bool $initialize) use ($file, $matches, $initialized): array {
        \OCA\SnappyMail\Util\SnappyMailHelper::loadApp();
        if (APP_PRIVATE_DATA . 'configs/application.ini' !== $file || APP_CONFIGURATION_NAME !== ''
            || APP_VERSION !== $matches[1][0]) { cloudFail(31); }
        $config = \RainLoop\Api::Config();
        $initialized();
        return [$config, APP_VERSION];
    }, $initialize);
}

function cloudInstall(array $c, array $secret): void {
    cloudWWW();
    cloudCode($c);
    $app = cloudAppConfig();
    $db = cloudPDO($c, $secret['db_password']);
    if (cloudInspect($c, $app, $db) === 'installed') {
        if (!hash_equals($app['dbpassword'] ?? '', $secret['db_password'])) {
            cloudFail(21);
        }
        cloudInstalled($c);
        return;
    }
    umask(0077);
    $initial = array_replace($app, cloudSystemConfig($c), [
        'installed' => false, 'cloud_installer_identity' => cloudIdentity($c),
        // Setup can log SQL and raw exception context. Only our fixed error
        // categories go to the private phase log; publish restores production logging.
        'logfile' => '/dev/null', 'loglevel' => 4,
    ]);
    $file = CLOUD_APP . '/config/config.php';
    if (file_put_contents($file, "<?php\n\$CONFIG = " . var_export($initial, true) . ";\n", LOCK_EX) === false) {
        cloudFail(27);
    }
    cloudBoot($c, 'maintenance:install');
    $input = new Symfony\Component\Console\Input\ArrayInput([
        'command' => 'maintenance:install', '--no-interaction' => true,
        '--database' => cloudDatabaseType($c), '--database-name' => 'nextcloud',
        '--database-user' => 'nextcloud', '--database-host' => '127.0.0.1',
        '--database-pass' => $secret['db_password'], '--admin-user' => $c['admin_username'],
        // Setup::install HTML-decodes even CLI passwords.
        '--admin-pass' => htmlspecialchars($secret['admin_password'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'),
        '--admin-email' => $c['admin_email'], '--data-dir' => '/var/nc-data',
    ]);
    $input->setInteractive(false);
    // loadCommands requires ConsoleOutputInterface. Drop all upstream output,
    // including exception rendering on its separate error stream.
    $output = new class extends Symfony\Component\Console\Output\ConsoleOutput {
        protected function doWrite(string $message, bool $newline): void {}
    };
    $output->setErrorOutput(new Symfony\Component\Console\Output\NullOutput());
    $application = OCP\Server::get(OC\Console\Application::class);
    // Nextcloud binds only global options while loading commands. Modern
    // Symfony rejects command-specific ArrayInput options at that point; pass
    // credentials only to run(), after maintenance:install is registered.
    $registration = new Symfony\Component\Console\Input\ArrayInput([]);
    $registration->setInteractive(false);
    $application->loadCommands($registration, $output);
    $application->setAutoExit(false);
    if ($application->run($input, $output) !== 0) {
        cloudFail(24);
    }
    cloudInstalled($c);
}

function cloudMimetypeRepair(array $c): void {
    cloudInstalled($c); // Includes the immutable selected code/build and identity checks.
    cloudBoot($c, 'mimetype-repair');
    if (OCP\Util::needUpgrade()) {
        cloudFail(22);
    }
    // Reviewed 2026-10-15: nextcloud/server v35.0.0 and v35.0.1,
    // lib/private/Repair/RepairMimeTypes.php and Migration/NullOutput.php.
    // run() alone owns the final files/mimetype_version write. Do not invoke
    // maintenance:repair's unrelated enabled-app hooks or fake that version.
    $repair = OCP\Server::get(OC\Repair\RepairMimeTypes::class);
    $repair->run(new OC\Migration\NullOutput());
    // Check only AFTER run: the native dry run retains a change counter.
    if ($repair->migrationsAvailable()) {
        cloudFail(30);
    }
}

function cloudConnectorId(array $c): string {
    $backend = $c['versions']['office_backend'] ?? 'onlyoffice';
    $ids = ['onlyoffice' => 'onlyoffice', 'eurooffice' => 'eurooffice', 'collabora' => 'richdocuments'];
    if (!isset($ids[$backend])
        || (($c['versions']['app_installation'] ?? '') !== 'occ' && $backend !== 'onlyoffice' && ($c['versions']['connector_app'] ?? null) !== $ids[$backend])) {
        cloudFail(10);
    }
    return $ids[$backend];
}

function cloudConnectorVersion(array $c, mixed $info): void {
    if (!is_array($info) || ($info['id'] ?? '') !== cloudConnectorId($c)
        || !cloudString($info['version'] ?? null, 1, 128)
        || (($c['versions']['app_installation'] ?? '') !== 'occ' && $info['version'] !== $c['versions']['connector'])) {
        cloudFail(25);
    }
}

function cloudConnectorCertificate(mixed $value): string {
    if (!is_string($value) || strlen($value) > 16384
        || !preg_match('~\A-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----(?:\r?\n)?\z~', $value, $match)) {
        cloudFail(29);
    }
    $encoded = str_replace(["\r", "\n"], '', $match[1]);
    $decoded = base64_decode($encoded, true);
    if ($decoded === false || $decoded === '' || base64_encode($decoded) !== $encoded) {
        cloudFail(29);
    }
    return $decoded; // Shape/identity only; the native installer/checker verifies X.509 trust.
}

function cloudConnectorRecord(array $c, string $input): array {
    $app = cloudConnectorId($c);
    if (strlen($input) > 65536 || !hash_equals($c['versions']['connector_sha256'], hash('sha256', $input))) {
        cloudFail(29);
    }
    $record = cloudDecode($input);
    $keys = ['version', 'phpVersionSpec', 'platformVersionSpec', 'isNightly',
        'signatureDigest', 'download', 'signature', 'certificate'];
    if (array_diff(array_keys($record), $keys) || array_diff($keys, array_keys($record))
        || $record['version'] !== $c['versions']['connector'] || $record['isNightly'] !== false
        || $record['signatureDigest'] !== 'sha512') {
        cloudFail(29);
    }
    foreach (['phpVersionSpec', 'platformVersionSpec'] as $key) {
        $pattern = '/\A>=[0-9]+\.[0-9]+\.[0-9]+ +<[0-9]+\.[0-9]+\.[0-9]+\z/';
        if ($app !== 'onlyoffice' && $key === 'phpVersionSpec') {
            // Preserve the literal VM manifest declaration, not a fabricated
            // ceiling. The host policy and native app dependency check enforce
            // the selected PHP runtime independently.
            $pattern = '/\A(?:\*|>=[0-9]+\.[0-9]+\.[0-9]+(?: +<[0-9]+\.[0-9]+\.[0-9]+)?)\z/';
        }
        if (!cloudString($record[$key], 1, 128) || !preg_match($pattern, $record[$key])) {
            cloudFail(29);
        }
    }
    if (!cloudString($record['download'], 1, 4096) || preg_match('/[\s\\\\]/', $record['download'])
        || !filter_var($record['download'], FILTER_VALIDATE_URL)) {
        cloudFail(29);
    }
    $url = parse_url($record['download']);
    if ($url === false || ($url['scheme'] ?? '') !== 'https' || empty($url['host'])
        || isset($url['user']) || isset($url['pass']) || isset($url['fragment'])) {
        cloudFail(29);
    }
    // The authoritative app-store API folds base64 signatures across lines.
    // Validate a canonical unfolded representation, but retain the signed record
    // bytes unchanged for its hash and the native installer's verification.
    if (!is_string($record['signature']) || strlen($record['signature']) > 16384
        || !preg_match('~\A[A-Za-z0-9+/=\r\n]+\z~', $record['signature'])) {
        cloudFail(29);
    }
    $encoded = str_replace(["\r", "\n"], '', $record['signature']);
    if (!preg_match('~\A[A-Za-z0-9+/]+={0,2}\z~', $encoded)
        || ($signature = base64_decode($encoded, true)) === false
        || base64_encode($signature) !== $encoded) {
        cloudFail(29);
    }
    cloudConnectorCertificate($record['certificate']);
    return $record;
}

function cloudConnectorRead(array $c): array {
    if (!in_array($c['versions']['office_backend'] ?? 'onlyoffice', ['onlyoffice', 'eurooffice', 'collabora'], true)) {
        cloudFail(10);
    }
    $stream = fopen('php://fd/4', 'rb');
    if ($stream === false) {
        cloudFail(29);
    }
    try {
        $stat = fstat($stream);
        if ($stat === false || $stat['uid'] !== 0 || ($stat['mode'] & 0170000) !== 0100000
            || !in_array($stat['mode'] & 0777, [0400, 0600], true) || $stat['size'] > 65536) {
            cloudFail(29);
        }
        $input = stream_get_contents($stream, 65537);
        if ($input === false) {
            cloudFail(29);
        }
        return cloudConnectorRecord($c, $input);
    } finally {
        fclose($stream);
    }
}

function cloudConnectorInstaller(array $record, string $app = 'onlyoffice', ?OCP\Http\Client\IClientService $clientService = null): OC\Installer {
    if (!in_array($app, ['onlyoffice', 'eurooffice', 'richdocuments', 'notify_push'], true)) {
        cloudFail(10);
    }
    // v35.0.1 AppFetcher::get is the only fetcher API used by downloadApp.
    // Supply exactly the retained release; never consult mutable releases[0].
    $fetcher = new class($record, $app) extends OC\App\AppStore\Fetcher\AppFetcher {
        public function __construct(private array $record, private string $app) {}
        public function get($allowUnstable = false): array {
            if ($allowUnstable !== false) {
                cloudFail(29);
            }
            return [['id' => $this->app, 'certificate' => $this->record['certificate'],
                'releases' => [$this->record]]];
        }
    };
    // Retain native CA/CRL/CN, SHA512 archive verification and dependency checks.
    // No reflection, container replacement or custom archive installation.
    return new OC\Installer($fetcher,
        $clientService ?? OCP\Server::get(OCP\Http\Client\IClientService::class), OCP\Server::get(OCP\ITempManager::class),
        OCP\Server::get(Psr\Log\LoggerInterface::class), OCP\Server::get(OCP\IConfig::class),
        OCP\Server::get(OC\App\AppManager::class), OCP\Server::get(OCP\L10N\IFactory::class), true);
}

function cloudConnectorTree(array $record, string $path, object $checker, string $app = 'onlyoffice'): string {
    if (!in_array($app, ['onlyoffice', 'eurooffice', 'richdocuments', 'notify_push'], true)) {
        cloudFail(10);
    }
    if (!is_dir($path) || is_link($path) || !is_dir($path . '/appinfo') || is_link($path . '/appinfo')) {
        cloudFail(29);
    }
    // Native traversal must never follow a link or block on a special file.
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
    foreach ($files as $file) {
        if ($file->isLink() || (!$file->isDir() && !$file->isFile())) {
            cloudFail(29);
        }
    }
    $manifest = $path . '/appinfo/signature.json';
    if (!is_file($manifest) || is_link($manifest) || filesize($manifest) > 1048576) {
        cloudFail(29);
    }
    $bytes = file_get_contents($manifest, false, null, 0, 1048577);
    if ($bytes === false || strlen($bytes) > 1048576) {
        cloudFail(29);
    }
    $signature = json_decode($bytes, true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($signature) || !is_array($signature['hashes'] ?? null)
        || !isset($signature['hashes']['appinfo/info.xml'])
        || !hash_equals(cloudConnectorCertificate($record['certificate']), cloudConnectorCertificate($signature['certificate'] ?? null))) {
        cloudFail(29);
    }
    $digest = hash('sha256', $bytes);
    if ($checker->verifyAppSignature($app, $path, true) !== []
        || hash_file('sha256', $manifest) !== $digest) {
        cloudFail(29);
    }
    return $digest;
}

function cloudConnectorApply(array $c, array $record, string $path, object $installer,
    object $manager, object $config, object $checker, bool $push = false): void {
    $app = $push ? 'notify_push' : cloudConnectorId($c);
    $version = $push ? $c['native_services']['push']['app']['version'] : $c['versions']['connector'];
    $recordHash = $push ? $c['versions']['services_sha256'] : $c['versions']['connector_sha256'];
    if (basename($path) !== $app) {
        cloudFail(29);
    }
    $key = $push ? 'cloud_installer_push_auth' : 'cloud_installer_connector_auth';
    $receipt = $config->getSystemValue($key, null);
    $exists = file_exists($path) || is_link($path);
    // AppConfig::getAppInstalledVersions caches its first result for the process.
    // Use the direct value API, as native installApp/enableApp do, across writes.
    $installed = $config->getAppValue($app, 'installed_version', '');
    if ($installed !== '' && $installed !== $version) {
        cloudFail(25);
    }
    if ($exists) {
        // A directory/info.xml is not proof that downloadApp finished its copy.
        if (!is_array($receipt) || count($receipt) !== 2
            || ($receipt['record_sha256'] ?? null) !== $recordHash
            || !cloudString($receipt['manifest_sha256'] ?? null, 64, 64)
            || !preg_match('/\A[a-f0-9]{64}\z/', $receipt['manifest_sha256'])) {
            cloudFail(29);
        }
    } else {
        if ($receipt !== null || $installed !== '' || $installer->getInstallPath() !== dirname($path)) {
            cloudFail(29);
        }
        // Never overwrite an existing tree, even one left by an interrupted copy.
        $installer->downloadApp($app, false);
    }
    $manifest = cloudConnectorTree($record, $path, $checker, $app);
    if ($exists && !hash_equals($receipt['manifest_sha256'], $manifest)) {
        cloudFail(29);
    }
    if ($manager->getAppPath($app, true) !== $path) {
        cloudFail(25);
    }
    $manager->clearAppsCache();
    $info = $manager->getAppInfo($app);
    if ($push) {
        if (!is_array($info) || ($info['id'] ?? null) !== $app || ($info['version'] ?? null) !== $version) { cloudFail(25); }
    } else {
        cloudConnectorVersion($c, $info);
    }
    if (!$manager->isAppCompatible($c['versions']['nextcloud'], $info, false)) {
        cloudFail(25);
    }
    $manager->checkAppDependencies($app, false);
    if (!$exists) {
        // Durable public evidence outside the signed tree, written only after
        // native archive authentication AND complete per-file verification.
        $receipt = ['record_sha256' => $recordHash, 'manifest_sha256' => $manifest];
        $config->setSystemValue($key, $receipt);
        if ($config->getSystemValue($key, null) !== $receipt) {
            cloudFail(29);
        }
    }
    if ($installed === '' && $installer->installApp($app, false) !== $app) {
        cloudFail(25);
    }
    if ($config->getAppValue($app, 'installed_version', '') !== $version) {
        cloudFail(25);
    }
    if (!$manager->isEnabledForAnyone($app)) {
        $manager->enableApp($app, false);
    }
}

function cloudPublicFd(int $fd, int $maximum) {
    $stream = fopen('php://fd/' . $fd, 'rb');
    if ($stream === false) { cloudFail(29); }
    $stat = fstat($stream);
    if ($stat === false || $stat['uid'] !== 0 || ($stat['mode'] & 0170000) !== 0100000
        || !in_array($stat['mode'] & 0777, [0400, 0600], true) || $stat['size'] > $maximum) { cloudFail(29); }
    return $stream;
}

function cloudPushInstall(array $c): void {
    if (($c['versions']['app_installation'] ?? '') === 'occ') { cloudFail(10); } // Retained artifacts only.
    $metadata = cloudPublicFd(4, 65536);
    $record = cloudServicesRecord($c, stream_get_contents($metadata, 65537));
    fclose($metadata);
    $archive = cloudPublicFd(5, 26025475);
    $hash = hash_init('sha256');
    $size = hash_update_stream($hash, $archive, 26025476);
    if ($size !== $c['native_services']['push']['app']['size']
        || !hash_equals($c['native_services']['push']['app']['sha256'], hash_final($hash)) || !rewind($archive)) { cloudFail(29); }
    cloudInstalled($c);
    cloudBoot($c, 'app:install');
    if (OCP\Util::needUpgrade()) { cloudFail(22); }
    // NC35's supported newClient(handler) seam supplies our already hash-locked
    // archive to Installer::downloadApp. Native CA/CRL/CN/archive signature and
    // app tree/dependency checks remain intact; no custom extraction or trust.
    $clients = cloudPushClients(OCP\Server::get(OCP\Http\Client\IClientService::class), $archive, $record['download']);
    cloudConnectorApply($c, $record, CLOUD_APP . '/custom_apps/notify_push', cloudConnectorInstaller($record, 'notify_push', $clients),
        OCP\Server::get(OCP\App\IAppManager::class), OCP\Server::get(OCP\IConfig::class),
        OCP\Server::get(OC\IntegrityCheck\Checker::class), true);
    fclose($archive);
}

function cloudPushClients(OCP\Http\Client\IClientService $real, $archive, string $url): OCP\Http\Client\IClientService {
    return new class($real, $archive, $url) implements OCP\Http\Client\IClientService {
        public function __construct(private OCP\Http\Client\IClientService $real, private $archive, private string $url) {}
        public function newClient(?callable $handler = null): OCP\Http\Client\IClient {
            if ($handler !== null) { cloudFail(29); }
            return $this->real->newClient(function ($request, array $options) {
                if ($request->getMethod() !== 'GET' || (string)$request->getUri() !== $this->url
                    || !is_string($options['sink'] ?? null) || !rewind($this->archive)) { cloudFail(29); }
                $sink = fopen($options['sink'], 'wb');
                if ($sink === false) { cloudFail(29); }
                try {
                    if (stream_copy_to_stream($this->archive, $sink, 26025476) !== 26025475) { cloudFail(29); }
                } finally { fclose($sink); }
                return GuzzleHttp\Promise\Create::promiseFor(new GuzzleHttp\Psr7\Response(200));
            });
        }
    };
}

function cloudIntegrationSettings(array $c, array $input): array {
    if (!isset($c['native_services'])) { cloudFail(10); }
    $talk = $c['native_services']['talk'];
    cloudExact($input, $talk === null ? ['connector'] : ['connector', 'talk']);
    if (!is_array($input['connector'])) { cloudFail(10); }
    $backend = $c['versions']['office_backend'] ?? 'onlyoffice';
    $jwt = in_array($backend, ['onlyoffice', 'eurooffice'], true);
    cloudExact($input['connector'], $jwt ? ['jwt_secret'] : []);
    $apps = [];
    if ($backend !== 'none') {
        $id = cloudConnectorId($c);
        $settings = $backend === 'collabora' ? [
            'wopi_url' => 'http://' . $c['onlyoffice_ip'] . ':8081/collabora/',
            'wopi_callback_url' => $c['storage_url'], 'wopi_allowlist' => $c['onlyoffice_ip'] . '/32',
        ] : [
            'DocumentServerUrl' => $c['public_url'] . ($backend === 'onlyoffice' ? 'onlyoffice/' : 'eurooffice/'),
            'DocumentServerInternalUrl' => 'http://' . $c['onlyoffice_ip'] . ':8081/',
            'StorageUrl' => $c['storage_url'], 'jwt_secret' => $input['connector']['jwt_secret'],
            'jwt_header' => 'AuthorizationJWT', 'verify_peer_off' => 'false',
        ];
        $wrapped = ['apps' => [$id => $settings]];
        $apps[$id] = $backend === 'onlyoffice' ? cloudConnector($wrapped, $c) : cloudVmConnector($wrapped, $c);
    }
    if ($talk !== null) {
        if (!is_array($input['talk'])) { cloudFail(10); }
        cloudExact($input['talk'], ['signaling_secret', 'turn_secret']);
        foreach ($input['talk'] as $secret) {
            if (!is_string($secret) || !preg_match('/\A[a-f0-9]{64}\z/', $secret)) { cloudFail(10); }
        }
        if (hash_equals($input['talk']['signaling_secret'], $input['talk']['turn_secret'])) { cloudFail(10); }
        // Talk25.0.7: signaling is JSON text, TURN is a typed sensitive ARRAY
        // (ConfigLexicon::TURN_SERVERS, Command/Turn/Add.php). Do not force a
        // JSON string into the typed array key, even though old Talk used one.
        $apps['spreed'] = [
            'signaling_servers' => json_encode(['servers' => [['server' => $talk['signaling_url'], 'verify' => true]],
                'secret' => $input['talk']['signaling_secret']], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            'turn_servers' => [['schemes' => 'turn', 'server' => $talk['turn_server'],
                'secret' => $input['talk']['turn_secret'], 'protocols' => 'udp,tcp']],
        ];
    }
    return $apps;
}

function cloudIntegrationImport(array $c, array $input): void {
    $apps = cloudIntegrationSettings($c, $input); // ONE outer stdin read, all validation first.
    cloudInstalled($c);
    cloudBoot($c, 'config:import');
    if (OCP\Util::needUpgrade()) { cloudFail(22); }
    $manager = OCP\Server::get(OCP\App\IAppManager::class);
    $config = OCP\Server::get(OCP\IAppConfig::class);
    foreach ($apps as $id => $settings) {
        $info = $manager->getAppInfo($id);
        if (($c['versions']['app_installation'] ?? '') === 'occ') {
            cloudObservedApp($manager, OCP\Server::get(OCP\IConfig::class), $id);
        } else {
            if (!$info || !$manager->isEnabledForAnyone($id) || !$manager->isAppCompatible($c['versions']['nextcloud'], $info, false)) { cloudFail(25); }
            if ($id !== 'spreed') { cloudConnectorVersion($c, $info); }
            elseif (($info['version'] ?? null) !== '25.0.7') { cloudFail(25); }
        }
    }
    cloudWriteIntegrationSettings($apps, $config);
}

function cloudWriteIntegrationSettings(array $apps, object $config): void {
    // Called only with cloudIntegrationSettings' validated phase subset.
    foreach ($apps as $id => $settings) {
        foreach ($settings as $key => $value) {
            $signaling = $id === 'spreed' && $key === 'signaling_servers';
            $sensitive = $key === 'jwt_secret' || ($id === 'spreed' && !$signaling);
            $converted = false;
            // Talk25 reads signaling through legacy IConfig, which does not
            // decrypt NC35 typed-sensitive values. A false setter flag alone
            // cannot remove an existing sensitive flag; preserve only an exact
            // already-imported value via the native conversion API.
            if ($signaling && $config->hasKey($id, $key, null) && $config->isSensitive($id, $key, null)) {
                if ($config->isLazy($id, $key) || $config->getValueString($id, $key, '') !== $value) { cloudFail(25); }
                $config->updateSensitive($id, $key, false);
                $config->clearCache();
                $converted = true;
            }
            if ($id === 'spreed' && $key === 'turn_servers') {
                $config->setValueArray($id, $key, $value, false, true);
                $actual = $config->getValueArray($id, $key, []);
            } else {
                if (!$converted) {
                    // Match Talk25's own legacy writer: fresh signaling must
                    // remain MIXED so later talk:signaling:add changes work.
                    if ($signaling) { OCP\Server::get(OCP\IConfig::class)->setAppValue($id, $key, $value); }
                    else { $config->setValueString($id, $key, $value, false, $sensitive); }
                }
                $actual = $config->getValueString($id, $key, '');
            }
            if ($actual !== $value || ($sensitive && !$config->isSensitive($id, $key))) { cloudFail(25); }
            if ($signaling && ($config->isSensitive($id, $key) || $config->isLazy($id, $key))) { cloudFail(25); }
        }
    }
}

function cloudTalkObserved(array $c): void {
    if ($c['native_services']['talk'] === null) { return; }
    if (($c['versions']['app_installation'] ?? '') === 'occ') {
        cloudObservedApp(OCP\Server::get(OCP\App\IAppManager::class), OCP\Server::get(OCP\IConfig::class), 'spreed');
    }
    // Use Talk's actual legacy consumer, not the typed getter that decrypts
    // even incorrectly stored settings. These getters do not create token keys
    // or contact the backend; compatibility/media proof is a separate check.
    $talk = OCP\Server::get(OCA\Talk\Config::class);
    $servers = $talk->getSignalingServers();
    if ($talk->getSignalingMode() !== 'external' || count($servers) !== 1
        || ($servers[0]['server'] ?? null) !== $c['native_services']['talk']['signaling_url']
        || ($servers[0]['verify'] ?? null) !== true
        || $talk->getSignalingSecret() === '') { cloudFail(25); }
    // TURN is a typed-sensitive array, unlike Talk's legacy signaling value.
    // Observe only: never import secrets, refresh DNS or repair configuration.
    $config = OCP\Server::get(OCP\IAppConfig::class);
    if (!$config->hasKey('spreed', 'turn_servers', null)
        || !$config->isSensitive('spreed', 'turn_servers')
        || $config->isLazy('spreed', 'turn_servers')) { cloudFail(25); }
    $turn = $config->getValueArray('spreed', 'turn_servers', []);
    if (array_keys($turn) !== [0] || !is_array($turn[0]) || count($turn[0]) !== 4
        || ($turn[0]['server'] ?? null) !== $c['native_services']['talk']['turn_server']
        || ($turn[0]['schemes'] ?? null) !== 'turn'
        || ($turn[0]['protocols'] ?? null) !== 'udp,tcp'
        || !is_string($turn[0]['secret'] ?? null)
        || !preg_match('/\A[a-f0-9]{64}\z/', $turn[0]['secret'])) { cloudFail(25); }
}

function cloudPushObserved(array $c): void {
    if (!isset($c['native_services'])) { cloudFail(10); }
    cloudInstalled($c);
    cloudBoot($c, 'client-push-observe');
    if (OCP\Util::needUpgrade()) { cloudFail(22); }
    $manager = OCP\Server::get(OCP\App\IAppManager::class);
    $config = OCP\Server::get(OCP\IConfig::class);
    cloudExternalObserved($c, $manager, $config);
    if (($c['versions']['app_installation'] ?? '') === 'occ') {
        $selection = cloudPushSelection($c);
        if (cloudObservedApp($manager, $config, 'notify_push') !== $selection['app_version']
            || $config->getAppValue('notify_push', 'base_endpoint', '') !== $c['native_services']['push']['endpoint']
            || !hash_equals($selection['native']['sha256'], hash_file('sha256', '/usr/local/libexec/cloud-installer/notify_push'))) { cloudFail(25); }
        cloudTalkObserved($c);
        return;
    }
    if (!$manager->isEnabledForAnyone('notify_push')
        || ($manager->getAppInfo('notify_push')['version'] ?? null) !== '1.4.2'
        || $config->getAppValue('notify_push', 'installed_version', '') !== '1.4.2'
        || $config->getAppValue('notify_push', 'base_endpoint', '') !== $c['native_services']['push']['endpoint']
        || !hash_equals($c['native_services']['push']['native']['sha256'], hash_file('sha256', '/usr/local/libexec/cloud-installer/notify_push'))
        || ($config->getSystemValue('cloud_installer_push_auth', [])['record_sha256'] ?? null) !== $c['versions']['services_sha256']) { cloudFail(25); }
    cloudTalkObserved($c);
}

function cloudObservedApp(object $manager, object $config, string $id): string {
    $info = $manager->getAppInfo($id);
    if (!$info || ($info['id'] ?? null) !== $id || !$manager->isEnabledForAnyone($id)
        || !cloudString($info['version'] ?? null, 1, 128)
        || $config->getAppValue($id, 'installed_version', '') !== $info['version']) { cloudFail(25); }
    return $info['version'];
}

function cloudPushSelection(array $c): array {
    $stream = cloudPublicFd(4, 65536);
    $s = cloudRead($stream); fclose($stream);
    return cloudPushSelectionRecord($c, $s);
}

function cloudPushSelectionRecord(array $c, array $s): array {
    cloudExact($s, ['schema_version', 'instance', 'source_sha256', 'plan_sha256', 'app_version', 'native']);
    if ($s['schema_version'] !== 1 || !is_string($s['instance']) || !preg_match('/\A[a-z][a-z0-9]{0,7}\z/', $s['instance'])
        || !is_string($s['source_sha256']) || !preg_match('/\A[a-f0-9]{64}\z/', $s['source_sha256'])
        || $s['plan_sha256'] !== $c['versions']['plan_sha256']
        || !is_string($s['app_version']) || !preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $s['app_version'])
        || !is_array($s['native'])) { cloudFail(29); }
    $n = $s['native'];
    cloudExact($n, ['version', 'url', 'sha256', 'size', 'architecture']);
    if (!is_string($n['version']) || !preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $n['version'])
        || substr($n['version'], 0, strrpos($n['version'], '.')) !== substr($s['app_version'], 0, strrpos($s['app_version'], '.'))
        || $n['url'] !== 'https://github.com/nextcloud/notify_push/releases/download/v' . $n['version'] . '/notify_push-x86_64-unknown-freebsd'
        || !is_string($n['sha256']) || !preg_match('/\A[a-f0-9]{64}\z/', $n['sha256'])
        || !is_int($n['size']) || $n['size'] < 64 || $n['size'] > 67108864 || $n['architecture'] !== 'amd64') { cloudFail(29); }
    return $s;
}

function cloudWsRead($stream, int $length, float $deadline): string {
    if ($length < 0 || $length > 8192) { cloudFail(25); }
    $data = '';
    while (strlen($data) < $length) {
        if (microtime(true) >= $deadline) { cloudFail(25); }
        stream_set_timeout($stream, 1);
        $part = fread($stream, $length - strlen($data));
        if ($part === false || ($part === '' && feof($stream))) { cloudFail(25); }
        $data .= $part;
    }
    return $data;
}

function cloudWsWrite($stream, string $bytes): void {
    $deadline = microtime(true) + 5;
    while ($bytes !== '') {
        if (microtime(true) >= $deadline) { cloudFail(25); }
        stream_set_timeout($stream, 1);
        $written = fwrite($stream, $bytes);
        if ($written === false || $written === 0) { cloudFail(25); }
        $bytes = substr($bytes, $written);
    }
}

function cloudWsSend($stream, string $message, int $opcode = 1): void {
    if (strlen($message) > 125 || !in_array($opcode, [1, 8, 10], true)) { cloudFail(25); }
    $mask = random_bytes(4);
    $data = $message;
    for ($i = 0; $i < strlen($data); $i++) { $data[$i] = $data[$i] ^ $mask[$i % 4]; }
    cloudWsWrite($stream, chr(0x80 | $opcode) . chr(0x80 | strlen($message)) . $mask . $data);
}

function cloudWsMessage($stream, float $deadline): string {
    for ($frames = 0; $frames < 8; $frames++) {
        $head = cloudWsRead($stream, 2, $deadline);
        $first = ord($head[0]); $second = ord($head[1]);
        if (($first & 0xf0) !== 0x80 || ($second & 0x80) !== 0) { cloudFail(25); }
        $length = $second & 0x7f;
        if ($length === 126) { $length = unpack('n', cloudWsRead($stream, 2, $deadline))[1]; }
        elseif ($length === 127) { cloudFail(25); }
        $body = cloudWsRead($stream, $length, $deadline);
        if (($first & 15) === 9 && $length <= 125) { cloudWsSend($stream, $body, 10); continue; }
        if (($first & 15) !== 1) { cloudFail(25); }
        return $body;
    }
    cloudFail(25);
}

function cloudPushProof(array $c): void {
    // INSTALL ONLY: creates short-lived native pre-auth/Redis events, never an
    // account/password or persistent session credential. Verify must not call it.
    cloudPushObserved($c);
    OCP\Server::get(OC\AppFramework\Bootstrap\Coordinator::class)->runLazyRegistration('notify_push');
    $queue = OCP\Server::get(OCA\NotifyPush\Queue\IQueue::class);
    if (!$queue instanceof OCA\NotifyPush\Queue\RedisQueue
        || OCP\Server::get(OCP\IUserManager::class)->get($c['admin_username']) === null) { cloudFail(25); }
    $host = $c['public_hostname'];
    $port = parse_url($c['public_url'], PHP_URL_PORT) ?? 443;
    $context = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true,
        'allow_self_signed' => false, 'peer_name' => $host, 'SNI_enabled' => true,
        'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT]]);
    $stream = stream_socket_client('tls://' . $host . ':' . $port, $errorCode, $errorText, 5, STREAM_CLIENT_CONNECT, $context);
    if ($stream === false) { cloudFail(25); }
    try {
        $key = base64_encode(random_bytes(16));
        cloudWsWrite($stream, "GET /push/ws HTTP/1.1\r\nHost: " . cloudAuthority($c)
            . "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " . $key . "\r\n\r\n");
        $headers = ''; $deadline = microtime(true) + 10;
        while (!str_ends_with($headers, "\r\n\r\n") && strlen($headers) < 8192) { $headers .= cloudWsRead($stream, 1, $deadline); }
        if (!preg_match('~\AHTTP/1\.1 101[^\r\n]*\r\n~', $headers)
            || !preg_match('/\r\nUpgrade:\s*websocket\s*\r\n/i', $headers)
            || !preg_match('/\r\nConnection:\s*Upgrade\s*\r\n/i', $headers)
            || !preg_match('/\r\nSec-WebSocket-Accept:\s*([^\r\n]+)\r\n/i', $headers, $accept)
            || !hash_equals(base64_encode(sha1($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', true)), trim($accept[1]))) { cloudFail(25); }
        $token = bin2hex(random_bytes(32));
        $queue->push('notify_pre_auth', ['user' => $c['admin_username'], 'token' => $token]);
        usleep(100000);
        cloudWsSend($stream, ''); cloudWsSend($stream, $token);
        if (cloudWsMessage($stream, microtime(true) + 10) !== 'authenticated') { cloudFail(25); }
        usleep(100000); // server registers event receiver immediately after auth response
        $message = 'cloud_installer_probe_' . bin2hex(random_bytes(16));
        $queue->push('notify_custom', ['user' => $c['admin_username'], 'message' => $message]);
        if (cloudWsMessage($stream, microtime(true) + 10) !== $message) { cloudFail(25); }
        cloudWsSend($stream, '', 8);
    } finally { fclose($stream); }
}

function cloudConnectorInstall(array $c): void {
    if (($c['versions']['app_installation'] ?? '') === 'occ') { cloudFail(10); } // Retained artifacts only.
    $record = cloudConnectorRead($c); // Authenticate public fd4 bytes before application code.
    $app = cloudConnectorId($c);
    cloudInstalled($c);
    cloudBoot($c, 'app:install');
    if (OCP\Util::needUpgrade()) {
        cloudFail(22);
    }
    cloudConnectorApply($c, $record, CLOUD_APP . '/custom_apps/' . $app, cloudConnectorInstaller($record, $app),
        OCP\Server::get(OCP\App\IAppManager::class), OCP\Server::get(OCP\IConfig::class),
        OCP\Server::get(OC\IntegrityCheck\Checker::class));
}

function cloudConnectorImport(array $c, array $connector): void {
    $backend = $c['versions']['office_backend'] ?? 'onlyoffice';
    if (!in_array($backend, ['onlyoffice', 'eurooffice', 'collabora'], true)) {
        cloudFail(10);
    }
    $settings = $backend !== 'onlyoffice' ? cloudVmConnector($connector, $c) : cloudConnector($connector, $c);
    $app = cloudConnectorId($c);
    cloudInstalled($c);
    cloudBoot($c, 'config:import');
    if (OCP\Util::needUpgrade()) {
        cloudFail(22);
    }
    $manager = OCP\Server::get(OCP\App\IAppManager::class);
    $info = $manager->getAppInfo($app);
    cloudConnectorVersion($c, $info);
    if (($c['versions']['app_installation'] ?? '') === 'occ') {
        cloudObservedApp($manager, OCP\Server::get(OCP\IConfig::class), $app);
    } elseif (!$info || !$manager->isEnabledForAnyone($app)
        || !$manager->isAppCompatible(implode('.', OCP\Util::getVersion()), $info)) { cloudFail(25); }
    // Supported NC35 API, equivalent to apps-only config:import. Unlike an
    // import followed by --sensitive, the JWT is encrypted on its FIRST write,
    // so no plaintext JWT reaches MariaDB's row binlog or the appconfig table.
    $config = OCP\Server::get(OCP\IAppConfig::class);
    foreach ($settings as $key => $value) {
        $config->setValueString($app, $key, $value, false, $key === 'jwt_secret');
    }
    if ($backend !== 'collabora' && !$config->isSensitive($app, 'jwt_secret')) {
        cloudFail(25);
    }
}

function cloudHaRP(array $c, array $input, bool $register): void {
    $keys = ['ip', 'net', 'frp', 'harp_shared_key'];
    if (count($input) !== count($keys) || array_diff($keys, array_keys($input))
        || !is_string($input['ip']) || !filter_var($input['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
        || !cloudString($input['net'], 1, 63) || !preg_match('/\A[a-z][a-z0-9-]*\z/', $input['net'])
        || !cloudString($input['frp'], 6, 68) || !preg_match('/\A[a-z][a-z0-9-]*:8782\z/', $input['frp'])
        || !cloudString($input['harp_shared_key'], 64, 64)
        || !preg_match('/\A[a-f0-9]{64}\z/', $input['harp_shared_key'])) {
        cloudFail(10);
    }
    if (($c['enable_harp'] ?? false) !== true || ($c['versions']['app_installation'] ?? '') !== 'occ') {
        cloudFail(10);
    }
    $name = 'cloud-harp';
    $host = $input['ip'] . ':8780';
    $command = 'app_api:daemon:register';
    cloudInstalled($c);
    cloudBoot($c, $register ? $command : 'app_api:daemon:list');
    if (OCP\Util::needUpgrade()) {
        cloudFail(22);
    }
    $manager = OCP\Server::get(OCP\App\IAppManager::class);
    cloudObservedApp($manager, OCP\Server::get(OCP\IConfig::class), 'app_api');
    // Load enabled-app services and the original OCC command through the
    // same supported entry path as occ. No credential is in the global argv.
    $output = new class extends Symfony\Component\Console\Output\ConsoleOutput {
        protected function doWrite(string $message, bool $newline): void {}
    };
    $output->setErrorOutput(new Symfony\Component\Console\Output\NullOutput());
    $loader = new Symfony\Component\Console\Input\ArrayInput([]);
    $loader->setInteractive(false);
    $application = OCP\Server::get(OC\Console\Application::class);
    $application->loadCommands($loader, $output);
    $application->setAutoExit(false);
    // AppAPI's service list converts a database exception to an empty list.
    // Read through its original mapper so an unreadable list cannot authorize
    // first-time registration. The installed OCC command owns all writes.
    $daemonMapper = OCP\Server::get(OCA\AppAPI\Db\DaemonConfigMapper::class);
    $config = OCP\Server::get(OCP\IAppConfig::class);
    $daemons = $daemonMapper->findAll();
    $default = $config->getValueString('app_api', 'default_daemon_config', '', lazy: true);
    if ($register && $daemons === [] && $default === '') {
        $registration = new Symfony\Component\Console\Input\ArrayInput([
            'command' => $command, '--no-interaction' => true,
            'name' => $name, 'display-name' => 'Installer-managed HaRP',
            'accepts-deploy-id' => 'docker-install', 'protocol' => 'http',
            'host' => $host, 'nextcloud_url' => $c['public_url'],
            '--net' => $input['net'], '--compute_device' => 'cpu',
            '--harp' => true, '--harp_frp_address' => $input['frp'],
            '--harp_shared_key' => $input['harp_shared_key'], '--set-default' => true,
        ]);
        $registration->setInteractive(false);
        if ($application->run($registration, $output) !== 0) {
            cloudFail(32);
        }
        $daemons = $daemonMapper->findAll();
        $default = $config->getValueString('app_api', 'default_daemon_config', '', lazy: true);
    }
    $matching = array_values(array_filter($daemons, static fn ($daemon) => $daemon->getName() === $name));
    if (count($matching) !== 1 || $default !== $name) {
        cloudFail(32);
    }
    $daemon = $matching[0];
    $settings = $daemon->getDeployConfig();
    $crypto = OCP\Server::get(OCP\Security\ICrypto::class);
    if ($daemon->getHost() !== $host || $daemon->getProtocol() !== 'http'
        || $daemon->getAcceptsDeployId() !== 'docker-install'
        || ($settings['net'] ?? null) !== $input['net']
        || ($settings['nextcloud_url'] ?? null) !== rtrim($c['public_url'], '/')
        || ($settings['computeDevice']['id'] ?? null) !== 'cpu'
        || ($settings['harp']['frp_address'] ?? null) !== $input['frp']
        || ($settings['harp']['docker_socket_port'] ?? null) !== '24000'
        || ($settings['harp']['exapp_direct'] ?? null) !== false
        || !is_string($settings['haproxy_password'] ?? null)
        || !hash_equals($input['harp_shared_key'], $crypto->decrypt($settings['haproxy_password']))) {
        cloudFail(32);
    }
    // AppAPI's own Check Connection uses the same read-only Docker ping.
    $docker = OCP\Server::get(OCA\AppAPI\DeployActions\DockerActions::class);
    $docker->initGuzzleClient($daemon);
    if (!$docker->ping($docker->buildDockerUrl($daemon))) {
        cloudFail(33);
    }
}

function cloudCheckHarpFrontend(array $c): void {
    if (($c['enable_harp'] ?? false) !== true) { cloudFail(10); }
    // The exact bare prefix is rejected by the frontend itself. Verify its
    // marker without touching HaRP, sending credentials or following redirects.
    $probe = curl_init(rtrim($c['public_url'], '/') . '/exapps');
    $body = '';
    if ($probe === false || !curl_setopt_array($probe, [
        CURLOPT_PROXY => '',
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body): int {
            if (strlen($body) + strlen($chunk) > 4096) { return 0; }
            $body .= $chunk;
            return strlen($chunk);
        },
    ]) || curl_exec($probe) !== true || curl_getinfo($probe, CURLINFO_RESPONSE_CODE) !== 403
        || !str_contains($body, 'Nextcloud HaRP public route boundary')) {
        cloudFail(33);
    }
}

function cloudMain(array $args): int {
    $buffer = ob_get_level();
    try {
        if (PHP_SAPI !== 'cli') {
            cloudFail(11);
        }
        $mode = $args[1] ?? '';
        $secretPhase = in_array($mode, ['database', 'checkpoint-ready', 'install', 'connector-import', 'integration-import', 'push-proof', 'harp-register', 'harp-verify'], true);
        if ($secretPhase || in_array($mode, ['installed-check', 'mimetype-repair', 'connector-install', 'push-install', 'push-observe', 'snappymail-configure', 'snappymail-check', 'external-storage-check'], true)) {
            ini_set('log_errors', '0');
            ini_set('error_log', '/dev/null');
            ini_set('display_errors', '0');
            ini_set('zend.exception_ignore_args', '1');
            ob_start(static fn (string $text): string => '', 8192);
        }
        // mdo(1) on FreeBSD 15.1 retains inherited descriptors (usr.bin/mdo/mdo.c).
        $public = fopen(posix_geteuid() === 0 ? CLOUD_RUNTIME : 'php://fd/3', 'rb');
        if ($public === false) {
            cloudFail(10);
        }
        $c = cloudValidate(cloudRead($public));
        fclose($public);
        cloudPHPEnvironment($c);
        switch ($mode) {
            case 'validate': break;
            case 'db-buffer': echo $c['db_buffer_mb'], "\n"; break;
            case 'db-connections': echo max(32, $c['php_children'] + 16), "\n"; break;
            case 'web-server': echo ($c['web_server'] ?? 'apache'), "\n"; break;
            case 'harp-selected': echo ($c['enable_harp'] ?? false) ? "yes\n" : "no\n"; break;
            case 'harp-frontend-check': cloudCheckHarpFrontend($c); break;
            case 'native-services': echo isset($c['native_services']) ? "yes\n" : "no\n"; break;
            case 'native-talk': echo isset($c['native_services']['talk']) ? "yes\n" : "no\n"; break;
            case 'external-storage': echo ($c['external_storage'] ?? false) ? "yes\n" : "no\n"; break;
            case 'external-storage-extensions': cloudExternalExtensions($c); break;
            case 'external-storage-check': cloudExternalCheck($c); break;
            case 'push-endpoint':
                if (!isset($c['native_services'])) { cloudFail(10); }
                echo $c['native_services']['push']['endpoint'], "\n"; break;
            case 'push-listener':
                if (!isset($c['native_services'])) { cloudFail(10); }
                $socket = stream_socket_client('tcp://127.0.0.1:7867', $errno, $error, 1);
                if ($socket === false) { cloudFail(25); }
                fclose($socket); break; // Observational bind probe, NOT application readiness.
            case 'services-check':
                $stream = cloudPublicFd(4, 65536);
                cloudServicesRecord($c, stream_get_contents($stream, 65537)); fclose($stream); break;
            case 'get':
                if (!in_array($args[2] ?? '', ['repository', 'tls_mode', 'public_hostname', 'public_url', 'storage_url', 'onlyoffice_ip', 'acme_email'], true)
                    || !array_key_exists($args[2], $c)) {
                    cloudFail(10);
                }
                echo $c[$args[2]], "\n";
                break;
            case 'apps':
                $apps = cloudApps($c['nextcloud_apps'] ?? '');
                if (($c['versions']['app_installation'] ?? '') === 'occ') {
                    if (($c['versions']['office_backend'] ?? 'onlyoffice') !== 'none') { $apps[] = cloudConnectorId($c); }
                    if (isset($c['native_services'])) { $apps[] = 'notify_push'; }
                    $apps = array_unique($apps); sort($apps, SORT_STRING);
                }
                echo implode("\n", $apps); break;
            case 'app-state':
                echo cloudOptionalAppState($args[2] ?? '',
                    json_decode(file_get_contents($args[3]), true, 32, JSON_THROW_ON_ERROR),
                    file_get_contents($args[4]), $c['external_storage'] ?? false), "\n";
                break;
            case 'render': echo cloudRender(file_get_contents($args[2]), $c); break;
            case 'patch-ini': echo cloudPatchIni(file_get_contents($args[3]), cloudRender(file_get_contents($args[2]), $c)); break;
            case 'system-config': echo json_encode(['system' => cloudSystemConfig($c)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), "\n"; break;
            case 'code-check': cloudCode($c); break;
            case 'installed-check': cloudInstalled($c); break;
            case 'mimetype-repair': cloudMimetypeRepair($c); break;
            case 'database': cloudDatabase($c, cloudSecrets(cloudRead(STDIN), 'database')); break;
            case 'checkpoint-ready': cloudCheckpointReady($c, cloudSecrets(cloudRead(STDIN), 'checkpoint-ready')); break;
            case 'install': cloudInstall($c, cloudSecrets(cloudRead(STDIN), 'install')); break;
            case 'harp-register':
            case 'harp-verify':
                cloudHaRP($c, cloudRead(STDIN), $mode === 'harp-register'); break;
            case 'connector-install': cloudConnectorInstall($c); break;
            case 'connector-import': cloudConnectorImport($c, cloudRead(STDIN)); break;
            case 'integration-import': cloudIntegrationImport($c, cloudRead(STDIN)); break;
            case 'push-install': cloudPushInstall($c); break;
            case 'push-proof': cloudPushProof($c); break;
            case 'push-observe': cloudPushObserved($c); break;
            case 'snappymail-configure': cloudSnappyPath($c, true); break;
            case 'snappymail-check': cloudSnappyPath($c, false); break;
            default: cloudFail(10);
        }
        return 0;
    } catch (Throwable $error) {
        fwrite(STDERR, cloudDiagnostic($error) . "\n");
        return 1;
    } finally {
        while (ob_get_level() > $buffer) {
            ob_end_clean();
        }
    }
}

if (!defined('CLOUD_NEXTCLOUD_LIBRARY')) {
    exit(cloudMain($argv));
}
