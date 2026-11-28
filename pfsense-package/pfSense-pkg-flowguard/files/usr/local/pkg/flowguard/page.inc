<?php
/*
 * page.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Shared pieces of the WebGUI pages. head.inc / foot.inc are included by each
 * page at file scope (they need pfSense's globals), not from here.
 *
 * Pages are read-only toward the firewall except Block / Unblock (ADR-024),
 * which are POST requests (pfSense's CSRF check) that require the privilege
 * "page-services-flowguard-firewall" and are carried out only by blocklist.inc.
 * The other writes are: storing a reverse DNS, RDAP or AbuseIPDB answer that the
 * administrator asked for, and acknowledging an alert. The Intelligence page
 * (GeoIP database, AbuseIPDB key, database download) needs the separate privilege
 * "page-services-flowguard-admin".
 */

require_once('/usr/local/pkg/flowguard.inc');
require_once('/usr/local/pkg/flowguard/ui.inc');
require_once('/usr/local/pkg/flowguard/storage.inc');
require_once('/usr/local/pkg/flowguard/blocklist.inc');

function fg_now_ms() {
	return (int)(microtime(true) * 1000);
}

function fg_open_reader() {
	try {
		return FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
	} catch (Throwable $e) {
		return null;
	}
}

function fg_tabs($active) {
	$tabs = array(
		'dashboard' => array('Dashboard', '/packages/flowguard/dashboard.php'),
		'flows' => array('Flows', '/packages/flowguard/flows.php'),
		'hosts' => array('Hosts', '/packages/flowguard/hosts.php'),
		'destinations' => array('Destinations', '/packages/flowguard/destinations.php'),
		'alerts' => array('Alerts', '/packages/flowguard/alerts.php'),
		'blocked' => array('Blocked', '/packages/flowguard/blocked.php'),
		'audit' => array('Audit', '/packages/flowguard/audit.php'),
		'status' => array('Status', '/packages/flowguard/status.php'),
		'settings' => array('Settings', '/pkg_edit.php?xml=flowguard.xml'),
	);
	if (fg_can_admin()) {
		$tabs = array_slice($tabs, 0, 8, true) + array('intel' => array('Intelligence', '/packages/flowguard/intel.php')) + array_slice($tabs, 8, null, true);
	}
	$arr = array();
	foreach ($tabs as $k => $t) {
		$arr[] = array(gettext($t[0]), $k === $active, $t[1]);
	}
	display_top_tabs($arr);
}

function fg_no_data_notice() {
	print_info_box(gettext('No data yet. FlowGuard starts empty: enable it in Settings, point softflowd at the collector port, and wait a minute or two. See the Status tab for what is missing.'), 'info', '');
}

/** <select> for the time range; the chosen value is a fixed key, never user text. */
function fg_range_select($current, $name = 'range') {
	$o = '<select name="' . fg_h($name) . '" class="form-control" onchange="this.form.submit()">';
	foreach (fg_ranges() as $k => $sec) {
		$o .= '<option value="' . fg_h($k) . '"' . ($k === $current ? ' selected' : '') . '>' . fg_h($k) . '</option>';
	}
	return $o . '</select>';
}

function fg_link_host($ip) {
	return '<a href="/packages/flowguard/hosts.php?ip=' . rawurlencode($ip) . '">' . fg_h($ip) . '</a>';
}

function fg_link_dest($ip) {
	return '<a href="/packages/flowguard/destinations.php?ip=' . rawurlencode($ip) . '">' . fg_h($ip) . '</a>';
}

/* ------------------------------------------------------------------ Phase 7 */

/** May this user change the block list? (server-side privilege check) */
function fg_can_block() {
	return function_exists('isAllowedPage') && isAllowedPage('/packages/flowguard/blocked.php');
}

/** May this user use the Intelligence page (GeoIP database, AbuseIPDB key, database download)? */
function fg_can_admin() {
	return function_exists('isAllowedPage') && isAllowedPage('/packages/flowguard/intel.php');
}

/** A list of addresses from the request: ips[] and/or ip, canonical, invalid ones dropped, at most 200. */
function fg_ip_list_request() {
	$raw = array();
	if (isset($_POST['ips']) && is_array($_POST['ips'])) {
		$raw = array_slice($_POST['ips'], 0, 200);
	}
	if (isset($_POST['ip'])) {
		$raw[] = $_POST['ip'];
	}
	$out = array();
	foreach ($raw as $r) {
		$ip = fg_ip_param($r);
		if ($ip !== null && !in_array($ip, $out, true)) {
			$out[] = $ip;
		}
	}
	return $out;
}

/**
 * A list of block targets from the request: ips[] and/or ip. Addresses and networks (CIDR) are
 * canonical; a network with host bits set is passed on as typed so the module can explain it;
 * anything else is dropped. At most 200.
 */
function fg_entry_list_request() {
	$raw = array();
	if (isset($_POST['ips']) && is_array($_POST['ips'])) {
		$raw = array_slice($_POST['ips'], 0, 200);
	}
	if (isset($_POST['ip'])) {
		$raw[] = $_POST['ip'];
	}
	$out = array();
	foreach ($raw as $r) {
		$e = FlowGuardBlocklist::entry($r);
		if ($e === null) {
			continue;
		}
		$t = $e['kind'] === 'badnet' ? trim($r) : $e['text'];
		if (!in_array($t, $out, true)) {
			$out[] = $t;
		}
	}
	return $out;
}

/** The duration choices of a temporary block: key => array(label, seconds or null for permanent). */
function fg_durations() {
	return array('' => array('Permanent', null), '1h' => array('1 hour', 3600), '24h' => array('24 hours', 86400),
	    '7d' => array('7 days', 7 * 86400), '30d' => array('30 days', 30 * 86400));
}

/** array(valid, expires_at_ms or null) from the "duration" request field (a fixed key, never free text). */
function fg_expiry_param($nowMs) {
	$d = isset($_POST['duration']) ? $_POST['duration'] : '';
	if (!is_string($d) || !array_key_exists($d, fg_durations())) {
		return array(false, null);
	}
	$sec = fg_durations()[$d][1];
	return array(true, $sec === null ? null : $nowMs + $sec * 1000);
}

function fg_duration_select() {
	$o = '<select name="duration" class="form-control input-sm" title="' . fg_h(gettext('How long the block lasts. A temporary block is lifted automatically when the time is up (checked about every minute while the collector runs).')) . '">';
	foreach (fg_durations() as $k => $d) {
		$o .= '<option value="' . fg_h($k) . '">' . fg_h(gettext($d[0])) . '</option>';
	}
	return $o . '</select>';
}

function fg_reason_param($default) {
	if (!isset($_POST['reason']) || !is_string($_POST['reason'])) {
		return $default;
	}
	$r = trim(preg_replace('/[\x00-\x1f\x7f]+/', ' ', $_POST['reason']));
	return $r === '' ? $default : (function_exists('mb_substr') ? mb_substr($r, 0, 200, 'UTF-8') : substr($r, 0, 200));
}

/** Turn a FlowGuardBlocklist result into array(css class, html). */
function fg_firewall_message(array $res, $verbDone, $verbNoun, $expiresAtMs = null) {
	$lines = array();
	$class = 'success';
	if ($res['error'] !== null) {
		$class = 'danger';
		$lines[] = $res['error'];
	} else {
		$n = count($res['applied']);
		$nets = count(array_filter($res['applied'], array('FlowGuardBlocklist', 'isNetwork')));
		$lines[] = sprintf($nets > 0 ? gettext('%1$d entr(y/ies) %2$s: %3$s') : gettext('%1$d address(es) %2$s: %3$s'), $n, $verbDone, implode(', ', $res['applied']));
		if (!$res['verified']) {
			$class = 'warning';
			$lines[] = gettext('The configuration was saved, but the packet filter had not confirmed the change after 10 seconds. The reload may still be running: open the Blocked tab and check the status there.');
		} elseif ($verbNoun === 'block' && $expiresAtMs !== null) {
			$lines[] = sprintf(gettext('Temporary block: it is lifted automatically at %s.'), fg_time($expiresAtMs));
			if ($res['states_killed'] > 0) {
				$lines[] = sprintf(gettext('Existing connections to %d address(es) were ended.'), $res['states_killed']);
			}
		} elseif ($verbNoun === 'block' && $res['states_killed'] > 0) {
			$lines[] = sprintf(gettext('Existing connections to %d address(es) were ended.'), $res['states_killed']);
		}
	}
	if ($res['rejected']) {
		if ($class === 'success') {
			$class = 'warning';
		}
		$skipped = array();
		foreach ($res['rejected'] as $ip => $why) {
			$skipped[] = $ip . ' (' . $why . ')';
		}
		$lines[] = gettext('Skipped: ') . implode('; ', $skipped);
	}
	return array($class, implode('<br>', array_map('fg_h', $lines)));
}

/** What blocking would affect, as a table: rows of array(target, verdict text, impact array|null). */
function fg_impact_html(array $rows) {
	$h = '<strong>' . fg_h(gettext('Impact preview (last 7 days). Nothing was changed.')) . '</strong>';
	$h .= '<table class="table table-condensed"><thead><tr><th>' . fg_h(gettext('Target')) . '</th><th>' . fg_h(gettext('Result if you block it')) . '</th><th>' .
	    fg_h(gettext('LAN hosts')) . '</th><th>' . fg_h(gettext('Conversations')) . '</th><th>' . fg_h(gettext('Sent')) . '</th><th>' .
	    fg_h(gettext('Received')) . '</th><th>' . fg_h(gettext('Last seen')) . '</th></tr></thead><tbody>';
	$busy = false;
	foreach ($rows as $r) {
		list($target, $verdict, $imp) = $r;
		$h .= '<tr><td>' . fg_h($target) . '</td><td>' . fg_h($verdict) . '</td>';
		if ($imp === null) {
			$h .= '<td colspan="5">&mdash;</td>';
		} else {
			$busy = $busy || $imp['flows'] > 0;
			$h .= '<td>' . fg_h(fg_num($imp['hosts'])) . '</td><td>' . fg_h(fg_num($imp['flows'])) . '</td><td>' . fg_h(fg_bytes($imp['sent'])) .
			    '</td><td>' . fg_h(fg_bytes($imp['recv'])) . '</td><td>' . fg_h($imp['last_ms'] === null ? gettext('no traffic') : fg_time($imp['last_ms'])) . '</td>';
		}
		$h .= '</tr>';
	}
	$h .= '</tbody></table>';
	if ($busy) {
		$h .= fg_h(gettext('Hosts on your network are talking to these destinations. Blocking cuts those conversations (and ends the connections that are open now). Check that no update service, DNS, VPN or cloud service you rely on is among them.'));
	}
	return $h;
}

/**
 * Handle the POST actions block / unblock / preview for any page. Returns array(class, html)
 * when the request was one of them, or null.
 */
function fg_firewall_post($nowMs) {
	if (!isset($_SERVER['REQUEST_METHOD']) || $_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_POST['action']) ||
	    !in_array($_POST['action'], array('block', 'unblock', 'preview'), true)) {
		return null;
	}
	if ($_POST['action'] !== 'preview' && !fg_can_block()) {
		return array('danger', fg_h(gettext('Your account may not change the block list. It needs the privilege "WebCfg - Services: FlowGuard block list".')));
	}
	$ips = fg_entry_list_request();
	if (!$ips) {
		return array('warning', fg_h(gettext('Select at least one valid address first.')));
	}
	if ($_POST['action'] === 'preview') {
		$store = fg_open_reader();
		if ($store === null) {
			return array('danger', fg_h(gettext('The FlowGuard database is not available.')));
		}
		try {
			$bl = new FlowGuardBlocklist(flowguard_blocklist_env());
			$chk = $bl->check($ips, $store->activeBlocks());
			$imp = $store->impact($chk['ok'], time() - 7 * 86400);
			$rows = array();
			foreach ($ips as $t) {
				$e = FlowGuardBlocklist::entry($t);
				$key = $e === null ? $t : $e['text'];
				if (isset($chk['rejected'][$key])) {
					$rows[] = array($key, gettext('would be refused: ') . $chk['rejected'][$key], null);
				} elseif (isset($imp[$key])) {
					$rows[] = array($key, gettext('would be blocked'), $imp[$key]);
				}
			}
			return array('info', fg_impact_html($rows));
		} catch (Throwable $e) {
			return array('danger', fg_h(gettext('The preview failed unexpectedly.')));
		} finally {
			$store->close();
		}
	}
	list($okExp, $expires) = fg_expiry_param($nowMs);
	if (!$okExp) {
		return array('danger', fg_h(gettext('Unknown duration. Nothing was changed.')));
	}
	try {
		$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
	} catch (Throwable $e) {
		$w = null;
	}
	if ($w === null) {
		return array('danger', fg_h(gettext('The FlowGuard database is not available (is the collector enabled?). Nothing was changed.')));
	}
	try {
		$bl = new FlowGuardBlocklist(flowguard_blocklist_env());
		if ($_POST['action'] === 'block') {
			$res = $bl->block($w, $ips, fg_reason_param('Blocked from FlowGuard'), flowguard_admin_actor(), $nowMs, $expires);
			return fg_firewall_message($res, gettext('blocked'), 'block', $expires);
		}
		$res = $bl->unblock($w, $ips, flowguard_admin_actor(), $nowMs, fg_reason_param('Unblocked from FlowGuard'));
		return fg_firewall_message($res, gettext('unblocked'), 'unblock');
	} catch (Throwable $e) {
		log_error('FlowGuard: block list operation failed: ' . $e->getMessage());
		return array('danger', fg_h(gettext('The operation failed unexpectedly. Check the Blocked tab and the system log; the firewall may be partly changed.')));
	} finally {
		$w->close();
	}
}

/** GeoIP country text for a table cell: the code, or 'Unknown' / 'No database'. $geo may be null. */
function fg_geo_text($geo, $ip) {
	if ($geo === null) {
		return gettext('No database');
	}
	$cc = $geo->lookup($ip);
	return $cc === null ? gettext('Unknown') : $cc;
}

/** Reputation text and Bootstrap class from a cached AbuseIPDB row: array(text, class). */
function fg_rep_text(?array $intel) {
	$a = $intel !== null ? $intel['abuse'] : null;
	if ($a === null) {
		return array(gettext('Not checked'), '');
	}
	if ($a['status'] !== 'ok' || $a['reputation_score'] === null) {
		return array(gettext('Check failed'), '');
	}
	$s = (int)$a['reputation_score'];
	return array($s . ' / 100', $s >= 75 ? 'danger' : ($s >= 25 ? 'warning' : 'success'));
}

/** The attribution text the DB-IP licence (CC BY 4.0) requires wherever its data is shown. */
function fg_attribution_html() {
	return '<p class="text-muted small">' . fg_h(gettext('IP geolocation by')) . ' <a href="https://db-ip.com" rel="noopener noreferrer" target="_blank">DB-IP.com</a> (CC BY 4.0). ' .
	    fg_h(gettext('The GeoIP country is an estimate of where an address is used and can be wrong; it is not the registration country shown by the owner look-up.')) . '</p>';
}

/** Country / organisation text from cached RDAP + the reverse DNS name, for tables. */
function fg_intel_text(?array $intel) {
	$rdap = $intel !== null ? $intel['rdap'] : null;
	if ($rdap === null) {
		return array('Not looked up', '', '');
	}
	if ($rdap['status'] !== 'ok') {
		return array('Unknown', '', '');
	}
	$cc = ($rdap['country'] !== null && $rdap['country'] !== '') ? $rdap['country'] : 'Unknown';
	return array($cc, (string)$rdap['organization'], (string)$rdap['network_range']);
}

/** Select-all checkbox script for pages with checkbox tables. Fixed text, no data in it. */
function fg_select_all_script() {
	return '<script>function fgToggleAll(box){var f=box.form;if(!f){return;}var c=f.querySelectorAll(\'input[name="ips[]"]:not(:disabled)\');for(var i=0;i<c.length;i++){c[i].checked=box.checked;}}</script>';
}

?>
