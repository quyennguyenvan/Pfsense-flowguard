<?php
/*
 * settings.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Pure functions: default settings, validation, and construction of the runtime
 * configuration that flowguardd reads. No pfSense function is called here; the
 * glue in flowguard.inc passes in what pfSense knows (interfaces, softflowd
 * settings). That keeps every rule below testable offline.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');

define('FLOWGUARD_DB_DIR', '/var/db/flowguard');
define('FLOWGUARD_DB_FILE', '/var/db/flowguard/flowguard.db');
define('FLOWGUARD_ETC_DIR', '/usr/local/etc/flowguard');
define('FLOWGUARD_RUNTIME_FILE', '/usr/local/etc/flowguard/runtime.json');
define('FLOWGUARD_PID_FILE', '/var/run/flowguardd.pid');
define('FLOWGUARD_SUPERVISOR_PID_FILE', '/var/run/flowguardd.supervisor.pid');
define('FLOWGUARD_LISTEN_HOST', '127.0.0.1');
/* guarded so the offline tests can point them at temporary files */
foreach (array(
    'FLOWGUARD_GEO_FILE' => '/var/db/flowguard/geoip.db',
    'FLOWGUARD_ABUSE_KEY_FILE' => '/usr/local/etc/flowguard/abuseipdb.key',
    'FLOWGUARD_TELEGRAM_TOKEN_FILE' => '/usr/local/etc/flowguard/telegram.token',
    'FLOWGUARD_TELEGRAM_TEST_FILE' => '/var/db/flowguard/telegram_test.json',
    'FLOWGUARD_JOB_SCRIPT' => '/usr/local/libexec/flowguard_job.php',
    'FLOWGUARD_JOB_DIR' => '/var/db/flowguard',
    'FLOWGUARD_PHP_CLI' => '/usr/local/bin/php',
    'FLOWGUARD_DAEMON_BIN' => '/usr/sbin/daemon') as $fg_k => $fg_v) {
	if (!defined($fg_k)) {
		define($fg_k, $fg_v);
	}
}
unset($fg_k, $fg_v);

function flowguard_default_settings() {
	return array(
		'enable' => 'off',
		'listen_port' => '2055',
		'lan_interfaces' => '',
		'wan_interfaces' => '',
		'extra_lan_networks' => '',
		'raw_days' => '7',
		'hourly_days' => '90',
		'daily_days' => '365',
		'max_db_mb' => '500',
		'telegram_chat_ids' => '',
		'telegram_user_ids' => '',
		'telegram_bot_token' => '',
		'telegram_remove_token' => '',
	);
}

function flowguard_split_list($s) {
	$out = array();
	foreach (preg_split('/[\s,]+/', (string)$s, -1, PREG_SPLIT_NO_EMPTY) as $x) {
		$out[] = $x;
	}
	return $out;
}

function flowguard_int_in_range($v, $min, $max) {
	if (!is_string($v) && !is_int($v)) {
		return false;
	}
	if (!preg_match('/\A[0-9]{1,9}\z/', (string)$v)) {
		return false;
	}
	return ((int)$v >= $min && (int)$v <= $max);
}

/** Validate the settings form. Returns a list of error strings (empty = valid). */
function flowguard_validate_settings(array $post) {
	$errors = array();
	$s = array_merge(flowguard_default_settings(), $post);

	if (!flowguard_int_in_range($s['listen_port'], 1024, 65535)) {
		$errors[] = 'Collector port must be a number from 1024 to 65535.';
	}
	foreach (array('raw_days' => array('Raw flow retention', 1, 30),
	    'hourly_days' => array('Hourly summary retention', 7, 365),
	    'daily_days' => array('Daily summary retention', 30, 1825),
	    'max_db_mb' => array('Maximum database size (MB)', 20, 20000)) as $k => $d) {
		if (!flowguard_int_in_range($s[$k], $d[1], $d[2])) {
			$errors[] = "{$d[0]} must be a whole number from {$d[1]} to {$d[2]}.";
		}
	}
	$lan = flowguard_split_list($s['lan_interfaces']);
	$wan = flowguard_split_list($s['wan_interfaces']);
	foreach ($lan as $i) {
		if (!preg_match('/\A[A-Za-z0-9_]{1,32}\z/', $i)) {
			$errors[] = 'Invalid interface name in the LAN list.';
			break;
		}
	}
	foreach ($wan as $i) {
		if (!preg_match('/\A[A-Za-z0-9_]{1,32}\z/', $i)) {
			$errors[] = 'Invalid interface name in the WAN list.';
			break;
		}
	}
	if (in_array('loopback', $lan, true) || in_array('loopback', $wan, true)) {
		$errors[] = 'The loopback interface cannot be used: it carries no LAN or Internet traffic. Choose LAN, WAN_FPT, WAN_VIETTEL, etc.';
	}
	if (array_intersect($lan, $wan)) {
		$errors[] = 'An interface cannot be both LAN and WAN: ' . implode(', ', array_intersect($lan, $wan)) . '.';
	}
	if (flowguard_split_list($s['extra_lan_networks'])) {
		foreach (flowguard_split_list($s['extra_lan_networks']) as $c) {
			if (strpos($c, '/') === false || FlowGuardNet::parseCidr($c) === null) {
				$errors[] = 'Extra LAN network "' . htmlspecialchars($c) . '" is not a valid CIDR (for example 10.1.0.0/24).';
			}
		}
	}
	if (!in_array($s['enable'], array('on', 'off', ''), true)) {
		$errors[] = 'Invalid enable value.';
	}
	if (isset($s['telegram_bot_token']) && trim((string)$s['telegram_bot_token']) !== '') {
		$errors[] = 'The Telegram bot token is stored in a file, not in the firewall configuration. Enter it again.';
	}
	require_once('/usr/local/pkg/flowguard/telegram.inc');
	if (FlowGuardTelegram::idList(isset($s['telegram_chat_ids']) ? $s['telegram_chat_ids'] : '', FlowGuardTelegram::MAX_CHATS) === null) {
		$errors[] = 'Telegram chat ids must be 1 to ' . FlowGuardTelegram::MAX_CHATS . ' positive numbers (a private chat), separated by spaces or commas.';
	}
	if (FlowGuardTelegram::idList(isset($s['telegram_user_ids']) ? $s['telegram_user_ids'] : '', FlowGuardTelegram::MAX_USERS) === null) {
		$errors[] = 'Telegram user ids must be 1 to ' . FlowGuardTelegram::MAX_USERS . ' positive numbers, or left empty.';
	}
	return $errors;
}

/** Keep a test-message result free of control characters and of anything shaped like a bot token. */
function flowguard_telegram_test_detail($detail) {
	$s = is_string($detail) ? preg_replace('/[\x00-\x1f\x7f]+/', ' ', $detail) : '';
	$s = preg_replace('/[0-9]{6,16}:[A-Za-z0-9_-]{30,64}/', '[redacted]', $s);
	return substr(trim($s), 0, 200);
}

/** array(ok, sent, detail, at) or null. */
function flowguard_read_telegram_test_result($file) {
	if (!is_file($file) || is_link($file) || filesize($file) > 1000) {
		return null;
	}
	$j = json_decode((string)@file_get_contents($file), true);
	if (!is_array($j) || !isset($j['detail'])) {
		return null;
	}
	return array(
		'ok' => !empty($j['ok']),
		'sent' => isset($j['sent']) ? (int)$j['sent'] : 0,
		'detail' => flowguard_telegram_test_detail($j['detail']),
		'at' => isset($j['at']) ? (int)$j['at'] : 0,
	);
}

function flowguard_write_telegram_test_result($file, array $res) {
	$dir = dirname($file);
	if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
		return;
	}
	$payload = json_encode(array(
		'ok' => !empty($res['ok']),
		'sent' => isset($res['sent']) ? (int)$res['sent'] : 0,
		'detail' => flowguard_telegram_test_detail(isset($res['detail']) ? $res['detail'] : ''),
		'at' => time(),
	));
	$tmp = $file . '.tmp' . getmypid();
	$old = umask(0077);
	$ok = @file_put_contents($tmp, $payload) !== false;
	umask($old);
	if ($ok) {
		@chmod($tmp, 0600);
		@rename($tmp, $file);
	}
}

/**
 * Send one test message from the Telegram settings already stored (chat ids in the
 * firewall configuration, bot token in its file). $send($chatIds) returns array(ok, sent, detail).
 * Nothing is blocked. A failed send is recorded and does not throw.
 */
function flowguard_send_saved_telegram_test(array $settings, $send, $resultFile) {
	require_once('/usr/local/pkg/flowguard/telegram.inc');
	$chats = FlowGuardTelegram::idList(isset($settings['telegram_chat_ids']) ? $settings['telegram_chat_ids'] : '', FlowGuardTelegram::MAX_CHATS);
	if ($chats === null || !$chats) {
		$res = array('ok' => false, 'sent' => 0, 'detail' => 'Save a private chat id before sending a test');
	} else {
		try {
			$res = call_user_func($send, $chats);
		} catch (Throwable $t) {
			$res = null;
		}
		if (!is_array($res) || !isset($res['detail'])) {
			$res = array('ok' => false, 'sent' => 0, 'detail' => 'test message could not be delivered');
		}
	}
	flowguard_write_telegram_test_result($resultFile, $res);
	return $res;
}

/**
 * Take a bot token out of a settings POST before it can be saved in config.xml.
 * A non-empty token is written to $file. A remove flag deletes the file.
 * Both fields are blanked on $post. Returns error strings; none of them contain the token.
 */
function flowguard_consume_telegram_token(array &$post, $file) {
	require_once('/usr/local/pkg/flowguard/telegram.inc');
	$errors = array();
	$remove = isset($post['telegram_remove_token']) && $post['telegram_remove_token'] !== '' && $post['telegram_remove_token'] !== 'off';
	if ($remove && !FlowGuardTelegram::removeToken($file)) {
		$errors[] = 'Could not remove the Telegram bot token file.';
	}
	$posted = isset($post['telegram_bot_token']) ? trim((string)$post['telegram_bot_token']) : '';
	if ($posted !== '') {
		$err = FlowGuardTelegram::storeToken($file, $posted);
		if ($err !== null) {
			$errors[] = $err;
		}
	}
	$post['telegram_bot_token'] = '';
	$post['telegram_remove_token'] = '';
	return $errors;
}

/** Merge saved settings over the defaults, normalising types. */
function flowguard_normalize_settings(array $saved) {
	$s = array_merge(flowguard_default_settings(), $saved);
	foreach ($s as $k => $v) {
		if (!is_string($v)) {
			$s[$k] = is_scalar($v) ? (string)$v : '';
		}
	}
	return $s;
}

/** An address "a.b.c.d" + subnet bits -> "a.b.c.d/bits" or null. */
function flowguard_cidr($ip, $bits) {
	if (FlowGuardNet::parse($ip) === null || !preg_match('/\A[0-9]{1,3}\z/', (string)$bits)) {
		return null;
	}
	$c = $ip . '/' . $bits;
	return FlowGuardNet::parseCidr($c) === null ? null : $c;
}

/**
 * Build the runtime configuration and a list of warnings.
 *
 * $settings   normalised FlowGuard settings
 * $softflowd  array(enable, host, port, interface "lan,opt1", version, biflows) from pfSense
 * $ifaces     friendly name => array(real, descr, ipv4, subnet4, ipv6, subnet6)
 * $opts       array(ram_disk => bool)
 *
 * The interface index follows Netgate's softflowd package exactly: interfaces
 * are numbered from 1 in the order listed, skipping empty entries and entries
 * without a real interface (see sync_package_softflowd()).
 */
function flowguard_build_runtime_config(array $settings, array $softflowd, array $ifaces, array $opts = array()) {
	$warnings = array();
	$lanList = flowguard_split_list($settings['lan_interfaces']);
	$wanList = flowguard_split_list($settings['wan_interfaces']);

	$cfg = array(
		'generated_by' => 'flowguard',
		'exporter_id' => 'pfsense',
		'listen_host' => FLOWGUARD_LISTEN_HOST,
		'listen_port' => (int)$settings['listen_port'],
		'lan_networks' => array(),
		'views' => array(),
		'pairing_window_s' => 5.0,
		'pair_tolerance_s' => 60.0,
		'dedupe_ttl_s' => 600.0,
		'dedupe_max_entries' => 100000,
		'max_pending_legs' => 100000,
		'raw_days' => (int)$settings['raw_days'],
		'hourly_days' => (int)$settings['hourly_days'],
		'daily_days' => (int)$settings['daily_days'],
		'max_db_mb' => (int)$settings['max_db_mb'],
		'ram_disk' => !empty($opts['ram_disk']),
		'db_file' => FLOWGUARD_DB_FILE,
		'telegram_chat_ids' => array(),
		'telegram_user_ids' => array(),
	);
	require_once('/usr/local/pkg/flowguard/telegram.inc');
	$chats = FlowGuardTelegram::idList(isset($settings['telegram_chat_ids']) ? $settings['telegram_chat_ids'] : '', FlowGuardTelegram::MAX_CHATS);
	$users = FlowGuardTelegram::idList(isset($settings['telegram_user_ids']) ? $settings['telegram_user_ids'] : '', FlowGuardTelegram::MAX_USERS);
	if ($chats === null) {
		$warnings[] = 'Telegram chat ids are not valid, so Telegram stays off.';
	} else {
		$cfg['telegram_chat_ids'] = $chats;
	}
	if ($users === null) {
		$warnings[] = 'Telegram user ids are not valid, so Telegram stays off.';
		$cfg['telegram_chat_ids'] = array();
		$cfg['telegram_user_ids'] = array();
	} else {
		$cfg['telegram_user_ids'] = $users;
	}

	if (!empty($opts['ram_disk'])) {
		if ($cfg['max_db_mb'] > 50) {
			$cfg['max_db_mb'] = 50;
		}
		$warnings[] = 'pfSense RAM disks are enabled: FlowGuard data lives in memory-backed /var, is lost at reboot, and is capped at 50 MB.';
	}

	/* LAN-side prefixes: the subnets of the interfaces marked LAN, plus extras */
	foreach ($lanList as $f) {
		if (!isset($ifaces[$f])) {
			$warnings[] = "LAN interface '$f' does not exist on this firewall.";
			continue;
		}
		$c = flowguard_cidr(isset($ifaces[$f]['ipv4']) ? $ifaces[$f]['ipv4'] : '', isset($ifaces[$f]['subnet4']) ? $ifaces[$f]['subnet4'] : '');
		if ($c !== null) {
			$cfg['lan_networks'][] = $c;
		}
		$c6 = flowguard_cidr(isset($ifaces[$f]['ipv6']) ? $ifaces[$f]['ipv6'] : '', isset($ifaces[$f]['subnet6']) ? $ifaces[$f]['subnet6'] : '');
		if ($c6 !== null) {
			$cfg['lan_networks'][] = $c6;
		}
	}
	foreach (flowguard_split_list($settings['extra_lan_networks']) as $c) {
		if (FlowGuardNet::parseCidr($c) !== null) {
			$cfg['lan_networks'][] = $c;
		}
	}
	$cfg['lan_networks'] = array_values(array_unique($cfg['lan_networks']));
	if ($lanList && !$cfg['lan_networks']) {
		$warnings[] = 'No LAN network could be determined from the LAN interfaces: host totals will be empty.';
	}
	if (!$lanList) {
		$warnings[] = 'No LAN interface selected: nothing can be attributed to a LAN host.';
	}

	/* softflowd state (read only: FlowGuard never edits the softflowd package) */
	if (!$softflowd || (isset($softflowd['enable']) && $softflowd['enable'] === 'off')) {
		$warnings[] = 'The softflowd package is not configured or is disabled: no flow data will arrive.';
	} else {
		if (!isset($softflowd['host']) || $softflowd['host'] !== FLOWGUARD_LISTEN_HOST
		    || (string)$softflowd['port'] !== (string)$settings['listen_port']) {
			$warnings[] = 'softflowd must export to ' . FLOWGUARD_LISTEN_HOST . ':' . $settings['listen_port']
			    . ' (currently ' . (isset($softflowd['host']) ? $softflowd['host'] : '?') . ':'
			    . (isset($softflowd['port']) ? $softflowd['port'] : '?') . ').';
		}
		if (!isset($softflowd['version']) || !in_array((string)$softflowd['version'], array('9', '10'), true)) {
			$warnings[] = 'softflowd export version must be 9 (NetFlow v9) or 10 (IPFIX).';
		}
		if (!empty($softflowd['biflows'])) {
			$warnings[] = 'softflowd bi-flows must be disabled: FlowGuard pairs the two directions itself.';
		}
		$idx = 0;
		$listed = array();
		foreach (explode(',', isset($softflowd['interface']) ? $softflowd['interface'] : '') as $f) {
			if ($f === '' || !isset($ifaces[$f]) || empty($ifaces[$f]['real'])) {
				continue;
			}
			$idx++;
			$listed[$f] = true;
			$role = in_array($f, $lanList, true) ? 'lan' : (in_array($f, $wanList, true) ? 'wan' : 'other');
			$local = array();
			if ($role === 'wan') {
				foreach (array('ipv4', 'ipv6') as $k) {
					if (!empty($ifaces[$f][$k]) && FlowGuardNet::parse($ifaces[$f][$k]) !== null) {
						$local[] = $ifaces[$f][$k];
					}
				}
				if (!$local) {
					$warnings[] = "WAN interface '$f' has no address yet: its flows cannot be attributed until it has one.";
				}
			}
			$name = !empty($ifaces[$f]['descr']) ? $ifaces[$f]['descr'] : $f;
			$cfg['views'][$idx] = array('interface' => $name, 'friendly' => $f, 'real' => $ifaces[$f]['real'],
			    'role' => $role, 'local_addresses' => $local);
		}
		foreach (array_merge($lanList, $wanList) as $f) {
			if (!isset($listed[$f]) && isset($ifaces[$f])) {
				$label = !empty($ifaces[$f]['descr']) ? "'" . $ifaces[$f]['descr'] . "' ($f)" : "'$f'";
				$warnings[] = "Interface $label is selected in FlowGuard but not exported by softflowd: add it in Services > softflowd.";
			}
		}
		if (!$cfg['views']) {
			$warnings[] = 'softflowd has no usable interface selected.';
		}
	}
	return array($cfg, $warnings);
}

/** Cheap structural check of a runtime config loaded from disk (daemon side). */
function flowguard_runtime_config_valid($cfg) {
	if (!is_array($cfg) || !isset($cfg['listen_port']) || !is_int($cfg['listen_port'])
	    || $cfg['listen_port'] < 1024 || $cfg['listen_port'] > 65535) {
		return false;
	}
	if (!isset($cfg['listen_host']) || $cfg['listen_host'] !== FLOWGUARD_LISTEN_HOST) {
		return false;
	}
	foreach (array('lan_networks', 'views') as $k) {
		if (!isset($cfg[$k]) || !is_array($cfg[$k])) {
			return false;
		}
	}
	foreach ($cfg['views'] as $idx => $v) {
		if (!is_array($v) || !isset($v['role']) || !in_array($v['role'], array('lan', 'wan', 'other'), true)
		    || !isset($v['interface']) || !is_string($v['interface'])) {
			return false;
		}
	}
	return true;
}
