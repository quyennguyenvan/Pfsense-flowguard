<?php
/*
 * flowguard.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * pfSense glue (ADR-021/023): settings validation, install/deinstall hooks,
 * generation of the runtime file for flowguardd, rc script and service control.
 * Every decision lives in /usr/local/pkg/flowguard/*.inc (pure, tested offline);
 * this file only gathers facts from pfSense and applies the result.
 *
 * pfSense functions used (all seen in Netgate's softflowd package or in the
 * pfSense source, see docs/ARCHITECTURE_DECISIONS.md ADR-018):
 *   config_get_path, get_real_interface, get_interface_ip, get_interface_subnet,
 *   get_interface_ipv6, get_interface_subnetv6, get_configured_interface_with_descr,
 *   convert_friendly_interface_to_friendly_descr, write_rcfile, start_service,
 *   stop_service, restart_service, is_service_running, platform_booting,
 *   unlink_if_exists, log_error.
 *
 * Firewall changes (Phase 7, ADR-024) happen only when an administrator presses
 * Block / Unblock / Emergency Disable on the Blocked or Destinations pages (or when
 * a temporary block expires: flowguard_job.php expire), and only in
 * /usr/local/pkg/flowguard/blocklist.inc: the aliases FLOWGUARD_BLOCKLIST
 * (addresses) and FLOWGUARD_BLOCKNETS (networks) and their floating rules.
 * Nothing else in the firewall or in the softflowd package settings is edited.
 */

require_once('config.inc');
require_once('util.inc');
require_once('service-utils.inc');
require_once('interfaces.inc');
require_once('/usr/local/pkg/flowguard/settings.inc');

define('FLOWGUARD_CONFIG_PATH', 'installedpackages/flowguard/config/0');
define('FLOWGUARD_SERVICE', 'flowguard');

function flowguard_get_settings() {
	$cf = config_get_path(FLOWGUARD_CONFIG_PATH, array());
	return flowguard_normalize_settings(is_array($cf) ? $cf : array());
}

/** Form values for multi-selects arrive as arrays: turn them into "a,b". */
function flowguard_post_to_settings(array $post) {
	$out = array();
	foreach ($post as $k => $v) {
		if (is_array($v)) {
			$v = implode(',', array_map('strval', $v));
		}
		$out[$k] = $v;
	}
	return $out;
}

/*
 * custom_php_command_before_form: the "Send test message" button.
 * Reads the chat ids already saved and the bot token already stored, sends one
 * fixed message, and returns to this page. It does not save the form and it
 * does not change the firewall. Save still only stores settings.
 */
function flowguard_telegram_test_button() {
	$pressed = isset($_POST['telegram_send_test']) && is_string($_POST['telegram_send_test']) && $_POST['telegram_send_test'] !== '';
	if (!$pressed) {
		return;
	}
	require_once('/usr/local/pkg/flowguard/intelligence.inc');
	require_once('/usr/local/pkg/flowguard/telegram.inc');
	try {
		flowguard_send_saved_telegram_test(flowguard_get_settings(), function (array $chatIds) {
			$tg = new FlowGuardTelegram(function ($method, array $payload) {
				return FlowGuardTelegram::phpCallFromFile($method, $payload, FLOWGUARD_TELEGRAM_TOKEN_FILE);
			}, array('FlowGuardRdap', 'phpResolve'), FLOWGUARD_TELEGRAM_TOKEN_FILE);
			return $tg->sendTest($chatIds);
		}, FLOWGUARD_TELEGRAM_TEST_FILE);
	} catch (Throwable $t) {
		flowguard_write_telegram_test_result(FLOWGUARD_TELEGRAM_TEST_FILE, array(
			'ok' => false, 'sent' => 0, 'detail' => 'test message could not be delivered',
		));
		if (function_exists('log_error')) {
			log_error('FlowGuard: Telegram test message could not be delivered');
		}
	}
	if (function_exists('pfSenseHeader')) {
		pfSenseHeader('/pkg_edit.php?xml=flowguard.xml');
	}
	exit;
}

/* custom_php_validation_command in flowguard.xml */
function flowguard_validate_form($post, &$input_errors) {
	if (!is_array($post)) {
		$post = array();
	}
	foreach (flowguard_consume_telegram_token($post, FLOWGUARD_TELEGRAM_TOKEN_FILE) as $e) {
		$input_errors[] = $e;
	}
	/* The package framework saves every field. The token box is blanked so config.xml never receives it.
	   The test button is not a setting: blank it so a press is not written into the configuration. */
	$_POST['telegram_bot_token'] = '';
	$_POST['telegram_remove_token'] = '';
	$_POST['telegram_send_test'] = '';
	$errs = flowguard_validate_settings(flowguard_post_to_settings($post));
	foreach ($errs as $e) {
		$input_errors[] = $e;
	}
}

/** Facts about every configured pfSense interface, keyed by friendly name. */
function flowguard_pfsense_interfaces() {
	$out = array();
	foreach (get_configured_interface_with_descr() as $friendly => $descr) {
		$ip4 = get_interface_ip($friendly);
		$sn4 = get_interface_subnet($friendly);
		$ip6 = get_interface_ipv6($friendly);
		$sn6 = get_interface_subnetv6($friendly);
		$out[$friendly] = array(
			'real' => get_real_interface($friendly),
			'descr' => (string)$descr,
			'ipv4' => is_string($ip4) ? $ip4 : '',
			'subnet4' => ($sn4 === false || $sn4 === null) ? '' : (string)$sn4,
			'ipv6' => is_string($ip6) ? $ip6 : '',
			'subnet6' => ($sn6 === false || $sn6 === null) ? '' : (string)$sn6,
		);
	}
	return $out;
}

function flowguard_softflowd_settings() {
	$cf = config_get_path('installedpackages/softflowd/config/0', array());
	return is_array($cf) ? $cf : array();
}

/** array(runtime config, warnings) from the live pfSense state. */
function flowguard_current_runtime() {
	return flowguard_build_runtime_config(flowguard_get_settings(), flowguard_softflowd_settings(),
	    flowguard_pfsense_interfaces(), array('ram_disk' => config_path_enabled('system', 'use_mfs_tmpvar')));
}

/** Atomically write the runtime file (root only, mode 0600). */
function flowguard_write_runtime(array $cfg) {
	$dir = FLOWGUARD_ETC_DIR;
	if (!is_dir($dir)) {
		@mkdir($dir, 0700, true);
	}
	@chmod($dir, 0700);
	$tmp = FLOWGUARD_RUNTIME_FILE . '.tmp';
	$old = umask(0077);
	$ok = (file_put_contents($tmp, json_encode($cfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) !== false);
	umask($old);
	if ($ok) {
		@chmod($tmp, 0600);
		$ok = @rename($tmp, FLOWGUARD_RUNTIME_FILE);
	}
	return $ok;
}

function flowguard_rc_start_command() {
	return '/usr/sbin/daemon -c -S -T flowguardd -l daemon -r -R 10' .
	    ' -P ' . FLOWGUARD_SUPERVISOR_PID_FILE . ' -p ' . FLOWGUARD_PID_FILE .
	    ' /usr/bin/nice -n 10 /usr/local/bin/php -f /usr/local/libexec/flowguardd.php';
}

function flowguard_rc_stop_command() {
	return '/bin/pkill -TERM -F ' . FLOWGUARD_SUPERVISOR_PID_FILE . ' >/dev/null 2>&1; /bin/sleep 1';
}

/**
 * Is flowguardd running? The pid file is checked against the process list so a
 * recycled pid is not mistaken for the daemon.
 */
function flowguard_daemon_running() {
	$pid = (int)@file_get_contents(FLOWGUARD_PID_FILE);
	if ($pid <= 1) {
		return false;
	}
	$out = array();
	exec('/bin/ps -p ' . $pid . ' -o command= 2>/dev/null', $out);
	return (bool)preg_match('/flowguardd\.php/', implode(' ', $out));
}

/* custom_php_resync_config_command: runs on save, on package sync and at boot. */
function flowguard_sync() {
	$s = flowguard_get_settings();
	if ($s['enable'] !== 'on') {
		stop_service(FLOWGUARD_SERVICE);
		unlink_if_exists('/usr/local/etc/rc.d/flowguard.sh');
		return;
	}
	list($cfg, $warnings) = flowguard_current_runtime();
	if (!flowguard_write_runtime($cfg)) {
		log_error('FlowGuard: cannot write ' . FLOWGUARD_RUNTIME_FILE);
		return;
	}
	foreach ($warnings as $w) {
		log_error('FlowGuard: ' . $w);
	}
	write_rcfile(array(
		'file' => 'flowguard.sh',
		'start' => flowguard_rc_start_command(),
		'stop' => flowguard_rc_stop_command(),
	));
	/* Only (re)start when not booting: rc.start_packages starts it at boot. */
	if (!platform_booting()) {
		if (is_service_running(FLOWGUARD_SERVICE)) {
			restart_service(FLOWGUARD_SERVICE);
		} else {
			start_service(FLOWGUARD_SERVICE);
		}
	}
}

/*
 * custom_php_install_command: creates the two private directories. Does not
 * touch firewall settings, the softflowd package, or any secret.
 */
function flowguard_install() {
	foreach (array(FLOWGUARD_DB_DIR, FLOWGUARD_ETC_DIR) as $dir) {
		if (!is_dir($dir)) {
			@mkdir($dir, 0700, true);
		}
		@chmod($dir, 0700);
		@chown($dir, 'root');
		@chgrp($dir, 'wheel');
	}
	log_error('FlowGuard: package installed. Configure it in Services > FlowGuard, then point softflowd at ' .
	    FLOWGUARD_LISTEN_HOST . ':2055.');
}

/*
 * custom_php_deinstall_command: stops the daemon and removes only generated
 * files (rc script, runtime file). The collected database in /var/db/flowguard
 * and the directory /usr/local/etc/flowguard are the administrator's data and
 * are left in place. Package settings are removed by the package framework.
 */
function flowguard_deinstall() {
	stop_service(FLOWGUARD_SERVICE);
	unlink_if_exists('/usr/local/etc/rc.d/flowguard.sh');
	unlink_if_exists(FLOWGUARD_RUNTIME_FILE);
	log_error('FlowGuard: package removed. Kept (they are yours; delete them if you no longer need them): the database directory ' .
	    FLOWGUARD_DB_DIR . ' (flowguard.db, geoip.db, job files) and, if you stored one, the AbuseIPDB key file ' .
	    FLOWGUARD_ABUSE_KEY_FILE . ' and the Telegram bot token ' . FLOWGUARD_TELEGRAM_TOKEN_FILE .
	    ' (remove them on Services > FlowGuard BEFORE uninstalling, or delete the files). ' .
	    'If you blocked addresses or networks, the aliases FLOWGUARD_BLOCKLIST and FLOWGUARD_BLOCKNETS and the "FlowGuard block list" ' .
	    'floating rules are still in the firewall; use Emergency Disable on the Blocked page BEFORE uninstalling to remove them. ' .
	    'Temporary blocks are no longer lifted automatically once the collector is gone.');
}

/*
 * custom_php_after_head_command: shows the warnings and the interface index
 * map (the same numbering softflowd uses) above the settings form.
 */
function flowguard_display_info() {
	list($cfg, $warnings) = flowguard_current_runtime();
	$msg = '';
	if ($cfg['views']) {
		$msg .= 'Interface indexes in use (from Services > softflowd):<br>';
		foreach ($cfg['views'] as $idx => $v) {
			$msg .= (int)$idx . ': ' . htmlspecialchars($v['interface']) . ' (' . htmlspecialchars($v['role']) . ')<br>';
		}
	}
	$msg .= 'Collector: ' . (flowguard_daemon_running() ? 'running' : 'not running');
	require_once('/usr/local/pkg/flowguard/telegram.inc');
	$tg = new FlowGuardTelegram(function () {
		return null;
	}, function () {
		return array();
	}, FLOWGUARD_TELEGRAM_TOKEN_FILE);
	$tst = $tg->tokenState();
	$chats = isset($cfg['telegram_chat_ids']) ? count($cfg['telegram_chat_ids']) : 0;
	if ($tst['present']) {
		$msg .= '<br>Telegram: token stored (ending ' . htmlspecialchars((string)$tst['last4']) . '), ' . (int)$chats . ' allowlisted chat(s). Reports name a public address only. Nothing is blocked until /yes.';
	} else {
		$msg .= '<br>Telegram: off' . ($tst['problem'] !== null ? ' (' . htmlspecialchars($tst['problem']) . ')' : '') . '.';
	}
	$test = flowguard_read_telegram_test_result(FLOWGUARD_TELEGRAM_TEST_FILE);
	if ($test !== null && $test['detail'] !== '') {
		$msg .= '<br>Last Telegram test: ' . htmlspecialchars($test['detail']) . '.';
	}
	print_info_box($msg, 'info', '');
	if ($warnings) {
		print_info_box(implode('<br>', array_map('htmlspecialchars', $warnings)), 'warning', '');
	}
}

/* ------------------------------------------------------------------------
 * Phase 7 glue (ADR-024): the facts and functions FlowGuardBlocklist needs.
 * This is the ONLY place that calls write_config / filter_configure / pfctl.
 * pfSense functions used: config_get_path, config_set_path, config_del_path,
 * write_config, filter_configure, return_gateways_array (gwlib.inc),
 * get_configured_interface_with_descr.
 * ------------------------------------------------------------------------ */

require_once('/usr/local/pkg/flowguard/netaddr.inc');
/* guarded so the offline tests can point them at a fake pfctl and a temporary lock file */
if (!defined('FLOWGUARD_PFCTL')) {
	define('FLOWGUARD_PFCTL', '/sbin/pfctl');
}
if (!defined('FLOWGUARD_FIREWALL_LOCK')) {
	define('FLOWGUARD_FIREWALL_LOCK', '/var/run/flowguard-firewall.lock');
}

/** Who is making this request: array('name' => ..., 'ip' => ...). */
function flowguard_admin_actor() {
	$name = isset($_SESSION['Username']) && is_string($_SESSION['Username']) && $_SESSION['Username'] !== '' ? $_SESSION['Username'] : 'unknown';
	$ip = isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
	return array('name' => substr($name, 0, 64), 'ip' => substr($ip, 0, 64));
}

/**
 * Addresses that must never be blocked because the firewall or the administrator
 * depends on them: map canonical address => reason. (Private ranges are refused
 * anyway; this matters for public WAN addresses, public gateways and DNS servers.)
 */
function flowguard_protected_addresses() {
	$out = array();
	$add = function ($ip, $why) use (&$out) {
		if (!is_string($ip)) {
			return;
		}
		$p = FlowGuardNet::parse(trim($ip));
		if ($p !== null) {
			$k = FlowGuardNet::text($p);
			if (!isset($out[$k])) {
				$out[$k] = $why;
			}
		}
	};
	foreach (flowguard_pfsense_interfaces() as $friendly => $f) {
		$label = $f['descr'] !== '' ? $f['descr'] : $friendly;
		$add($f['ipv4'], 'address of interface ' . $label);
		$add($f['ipv6'], 'address of interface ' . $label);
	}
	$gws = array();
	if (function_exists('return_gateways_array')) {
		$gws = return_gateways_array(true, false, true);
	}
	if (is_array($gws)) {
		foreach ($gws as $name => $g) {
			if (is_array($g)) {
				$add(isset($g['gateway']) ? $g['gateway'] : null, 'gateway ' . $name);
				$add(isset($g['monitor']) ? $g['monitor'] : null, 'monitor address of gateway ' . $name);
			}
		}
	}
	$dns = config_get_path('system/dnsserver', array());
	foreach (is_array($dns) ? $dns : array($dns) as $d) {
		$add($d, 'DNS server configured in System > General Setup');
	}
	if (isset($_SERVER['REMOTE_ADDR'])) {
		$add($_SERVER['REMOTE_ADDR'], 'your own address (the administrator making this request)');
	}
	return $out;
}

/** Friendly names of the interfaces the floating block rules are placed on. */
function flowguard_firewall_interfaces() {
	return array_keys(get_configured_interface_with_descr());
}

/** Environment for FlowGuardBlocklist (see blocklist.inc for the contract). */
function flowguard_blocklist_env() {
	return array(
	    'get' => function ($path, $default = null) {
		return config_get_path($path, $default);
	    },
	    'set' => function ($path, $value) {
		config_set_path($path, $value);
	    },
	    'del' => function ($path) {
		config_del_path($path);
	    },
	    'write' => function ($desc) {
		$r = write_config($desc);
		return ($r === false || $r === -1 || $r === null) ? 'write_config failed' : true;
	    },
	    'reload' => function () {
		require_once('filter.inc');
		filter_configure();
	    },
	    'pfctl' => function (array $args) {
		$out = array();
		$rc = 1;
		exec(FLOWGUARD_PFCTL . ' ' . implode(' ', array_map('escapeshellarg', $args)) . ' 2>&1', $out, $rc);
		return array($rc, implode("\n", $out));
	    },
	    'sleep' => function ($s) {
		usleep((int)($s * 1000000));
	    },
	    'now' => function () {
		return microtime(true);
	    },
	    'interfaces' => 'flowguard_firewall_interfaces',
	    'protected' => 'flowguard_protected_addresses',
	    'lockfile' => function () {
		return FLOWGUARD_FIREWALL_LOCK;
	    },
	);
}

/** The RDAP client with real HTTPS and DNS; answers from IANA's bootstrap are cached under the database directory. */
function flowguard_rdap_client() {
	require_once('/usr/local/pkg/flowguard/intelligence.inc');
	return new FlowGuardRdap(array('FlowGuardRdap', 'phpHttp'), array('FlowGuardRdap', 'phpResolve'), FLOWGUARD_DB_DIR . '/cache');
}

/* ------------------------------------------------------------------------
 * Phase 6 glue (ADR-025): GeoIP database, AbuseIPDB key, background jobs.
 * ------------------------------------------------------------------------ */

/** The installed GeoIP database (read-only), or null if none has been downloaded. */
function flowguard_geo() {
	require_once('/usr/local/pkg/flowguard/geoip.inc');
	return FlowGuardGeo::open(FLOWGUARD_GEO_FILE);
}

/** The AbuseIPDB client with real HTTPS and DNS; the key file is FLOWGUARD_ABUSE_KEY_FILE (0600). */
function flowguard_abuse_client() {
	require_once('/usr/local/pkg/flowguard/reputation.inc');
	return new FlowGuardAbuse(array('FlowGuardRdap', 'phpHttp'), array('FlowGuardRdap', 'phpResolve'), FLOWGUARD_ABUSE_KEY_FILE);
}

/**
 * Start a background job ("geoip") as a detached process: daemon(8) forks the helper and exits at once,
 * so the web request does not wait for it. No shell; fixed strings only. Returns null or an error text.
 */
function flowguard_spawn_job($job) {
	require_once('/usr/local/pkg/flowguard/jobs.inc');
	if ($job !== 'geoip' || !FlowGuardJobs::known($job)) {
		return 'unknown job';
	}
	if (FlowGuardJobs::running($job)) {
		return 'The update is already running.';
	}
	if (!is_file(FLOWGUARD_JOB_SCRIPT)) {
		return 'The helper script is missing (' . FLOWGUARD_JOB_SCRIPT . '): reinstall the package.';
	}
	$null = array('file', '/dev/null', 'w');
	$p = @proc_open(array(FLOWGUARD_DAEMON_BIN, '-cf', FLOWGUARD_PHP_CLI, '-f', FLOWGUARD_JOB_SCRIPT, '--', $job),
	    array(0 => array('file', '/dev/null', 'r'), 1 => $null, 2 => $null), $pipes);
	if (!is_resource($p)) {
		return 'The helper process could not be started.';
	}
	proc_close($p);
	return null;
}

?>
