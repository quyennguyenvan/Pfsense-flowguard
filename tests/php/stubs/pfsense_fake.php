<?php
/*
 * Minimal fake of the pfSense functions FlowGuard calls. Every function mirrors
 * the real signature (checked against pfSense source, see flowguard.inc header).
 * State is kept in $GLOBALS['FAKE'] so tests can set facts and inspect effects.
 * This proves FlowGuard's logic, NOT that the real functions behave the same:
 * that is what the staging pfSense is for.
 */
if (!isset($GLOBALS['FAKE'])) {
	$GLOBALS['FAKE'] = array(
		'config' => array(), 'ifdescr' => array(), 'ifinfo' => array(), 'log' => array(), 'calls' => array(),
		'rcfiles' => array(), 'running' => false, 'booting' => false, 'infobox' => array(), 'unlinked' => array(),
		'writes' => array(), 'write_fail' => false, 'reloads' => 0, 'gateways' => array(), 'persist' => null, 'allowed' => true,
	);
}
if (!function_exists('gettext')) {
	function gettext($s) {
		return $s;
	}
}
function config_get_path($path, $default = null) {
	$n = $GLOBALS['FAKE']['config'];
	foreach (explode('/', $path) as $k) {
		if (!is_array($n) || !array_key_exists($k, $n)) {
			return $default;
		}
		$n = $n[$k];
	}
	return $n;
}
function config_path_enabled($path, $key = 'enable', $default = false) {
	$n = config_get_path($path, null);
	return is_array($n) && array_key_exists($key, $n);
}
function log_error($m) {
	$GLOBALS['FAKE']['log'][] = $m;
}
function get_configured_interface_with_descr($with_disabled = false) {
	return $GLOBALS['FAKE']['ifdescr'];
}
function fake_if($f, $k, $d = false) {
	return isset($GLOBALS['FAKE']['ifinfo'][$f][$k]) ? $GLOBALS['FAKE']['ifinfo'][$f][$k] : $d;
}
function get_real_interface($f = 'wan', $family = 'all', $realv6iface = false, $flush = false) {
	return fake_if($f, 'real', null);
}
function get_interface_ip($f = 'wan') {
	return fake_if($f, 'ipv4');
}
function get_interface_subnet($f = 'wan') {
	return fake_if($f, 'subnet4');
}
function get_interface_ipv6($f = 'wan', $flush = false, $linklocal_fallback = false) {
	return fake_if($f, 'ipv6');
}
function get_interface_subnetv6($f = 'wan') {
	return fake_if($f, 'subnet6');
}
function write_rcfile($p) {
	$GLOBALS['FAKE']['rcfiles'][$p['file']] = $p;
	return true;
}
function start_service($n, $after_sync = false) {
	$GLOBALS['FAKE']['calls'][] = "start:$n";
}
function stop_service($n) {
	$GLOBALS['FAKE']['calls'][] = "stop:$n";
}
function restart_service($n, $pid = '', $timeout = 1) {
	$GLOBALS['FAKE']['calls'][] = "restart:$n";
}
function is_service_running($n, $ps = '') {
	return $GLOBALS['FAKE']['running'];
}
function platform_booting($only_on_console = false) {
	return $GLOBALS['FAKE']['booting'];
}
function unlink_if_exists($f) {
	$GLOBALS['FAKE']['unlinked'][] = $f;
	if (file_exists($f)) {
		@unlink($f);
	}
}
function print_info_box($msg, $class = 'warning', $btn = '') {
	$GLOBALS['FAKE']['infobox'][] = array($class, $msg);
	echo '<div class="alert alert-' . $class . '">' . $msg . '</div>' . "\n";
}
function display_top_tabs($arr) {
	echo '<ul class="nav nav-tabs">';
	foreach ($arr as $t) {
		echo '<li' . ($t[1] ? ' class="active"' : '') . '><a href="' . htmlspecialchars($t[2]) . '">' . htmlspecialchars($t[0]) . '</a></li>';
	}
	echo "</ul>\n";
}
function is_valid_widgetkey($k, $us, $file) {
	return (bool)preg_match('/\A[a-z_]+-[0-9]+\z/', (string)$k);
}

/* ---- configuration writes (Phase 7). With $FAKE['persist'] set to a file, the config survives between
 * page processes, so a Block request in one process is visible to the next page and to fake_pfctl. */
function fake_config_load($file) {
	if (is_file($file)) {
		$c = json_decode(file_get_contents($file), true);
		if (is_array($c)) {
			$GLOBALS['FAKE']['config'] = $c;
		}
	}
	$GLOBALS['FAKE']['persist'] = $file;
}
function config_set_path($path, $value) {
	$n = &$GLOBALS['FAKE']['config'];
	foreach (explode('/', $path) as $k) {
		if (!is_array($n)) {
			$n = array();
		}
		if (!array_key_exists($k, $n)) {
			$n[$k] = array();
		}
		$n = &$n[$k];
	}
	$n = $value;
}
function config_del_path($path) {
	$keys = explode('/', $path);
	$last = array_pop($keys);
	$n = &$GLOBALS['FAKE']['config'];
	foreach ($keys as $k) {
		if (!is_array($n) || !array_key_exists($k, $n)) {
			return;
		}
		$n = &$n[$k];
	}
	unset($n[$last]);
}
function write_config($desc = 'Unknown', $backup = true, $write_config_only = false) {
	$GLOBALS['FAKE']['writes'][] = $desc;
	if ($GLOBALS['FAKE']['write_fail']) {
		return false;
	}
	if ($GLOBALS['FAKE']['persist']) {
		file_put_contents($GLOBALS['FAKE']['persist'], json_encode($GLOBALS['FAKE']['config']));
	}
	return $GLOBALS['FAKE']['config'];
}
function isAllowedPage($page) {
	return (bool)$GLOBALS['FAKE']['allowed'];
}
function return_gateways_array($disabled = false, $localhost = false, $inactive = false) {
	return $GLOBALS['FAKE']['gateways'];
}
