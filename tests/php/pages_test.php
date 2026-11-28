<?php
/*
 * WebGUI page tests: each page runs as a real PHP process against a real SQLite
 * database, with the pfSense functions faked (stubs/). Checks that pages render
 * the data, escape every dynamic value (SEC-IN-05), ignore hostile request
 * parameters, and make no firewall change. It does NOT prove the pages work
 * inside pfSense's real WebGUI (staging T5).
 */
require_once __DIR__ . '/lib.php';
/* the same temporary locations stubs/prepend.php gives the pages (constants are guarded in settings.inc) */
define('FLOWGUARD_GEO_FILE', '/tmp/fgp/geoip.db');
define('FLOWGUARD_ABUSE_KEY_FILE', '/tmp/fgp/abuseipdb.key');
define('FLOWGUARD_JOB_DIR', '/tmp/fgp');
require_once '/usr/local/pkg/flowguard/settings.inc';
require_once '/usr/local/pkg/flowguard/engine.inc';
require_once '/usr/local/pkg/flowguard/storage.inc';
require_once '/usr/local/pkg/flowguard/detection.inc';
require_once '/usr/local/pkg/flowguard/geoip.inc';
require_once '/usr/local/pkg/flowguard/reputation.inc';

$stubs = __DIR__ . '/stubs';
$XSS = '<img src=x onerror=alert(1)>';

function page($file, array $get = array(), array $post = array(), $method = 'GET', array $extraEnv = array()) {
	global $stubs;
	$cmd = array('php', '-d', "include_path=.:$stubs", '-d', "auto_prepend_file=$stubs/prepend.php",
	    '-d', 'display_errors=1', '-d', 'error_reporting=E_ALL', "/usr/local/www/$file");
	$env = array('FG_REQ' => json_encode(array('get' => $get, 'post' => $post, 'method' => $method)),
	    'PATH' => '/usr/local/bin:/usr/bin:/bin') + $extraEnv;
	$p = proc_open($cmd, array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, '/tmp', $env);
	$out = stream_get_contents($pipes[1]);
	$err = stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	proc_close($p);
	return array($out, $err);
}
function render($file, array $get = array(), array $post = array(), $method = 'GET', array $extraEnv = array()) {
	list($out, $err) = page($file, $get, $post, $method, $extraEnv);
	t_ok(!preg_match('/(Warning|Notice|Deprecated|Fatal error|Parse error)/', $out . $err), "$file: no PHP warning/error", substr($out . $err, 0, 300));
	return $out;
}
function no_raw_markup($out, $name) {
	global $XSS;
	t_ok(strpos($out, $XSS) === false, "$name: stored markup is not output raw");
	t_ok(strpos($out, '<script>alert') === false, "$name: no raw script from data or request");
	t_ok(strpos($out, '<b>x</b>') === false, "$name: no raw <b> from data");
}

/* ---- seed a real database ------------------------------------------------- */
if (is_dir(FLOWGUARD_DB_DIR)) {
	foreach (glob(FLOWGUARD_DB_DIR . '/*') as $f) {
		@unlink($f);
	}
}
$nowMs = (int)(microtime(true) * 1000);
$store = FlowGuardStore::openWriter(FLOWGUARD_DB_FILE);
function seed_row($ip, $dst, $port, $sent, $recv, $agoMs, $iface = 'LAN', $role = 'lan', $dir = 'outbound') {
	global $nowMs;
	return array('event_id' => FlowGuardUuid::v5("seed|$ip|$dst|$port|$agoMs|$iface"), 'flow_start_ms' => $nowMs - $agoMs,
	    'flow_end_ms' => $nowMs - $agoMs + 2000, 'exporter_id' => 'pfsense', 'interface' => $iface, 'role' => $role,
	    'source_ip' => $ip, 'source_port' => 50000, 'destination_ip' => $dst, 'destination_port' => $port,
	    'protocol' => 6, 'direction' => $dir, 'pairing_status' => 'paired', 'bytes_sent' => $sent,
	    'bytes_received' => $recv, 'packets_sent' => 5, 'packets_received' => 5, 'tcp_flags' => 0,
	    'time_approx' => false, 'application_protocol' => 'Unknown');
}
$store->insertRows(array(
    seed_row('192.168.10.5', '203.0.113.10', 443, 2000000, 30000000, 600000),
    seed_row('192.168.10.5', '198.51.100.7', 53, 100, 300, 500000),
    seed_row('192.168.10.6', '203.0.113.10', 443, 500000, 700000, 400000),
    seed_row('192.168.10.9', '8.8.8.8', 53, 10, 20, 300000, '=HYPERLINK("http://evil")', 'lan'),
    seed_row('203.0.113.10', '192.168.10.5', 443, 5, 5, 200000, 'WAN_FPT', 'wan', 'other'),
    seed_row('192.168.10.6', '93.184.216.34', 443, 100, 100, 100000),
), $nowMs);
$store->saveRdap('8.8.8.8', array('status' => 'ok', 'registry' => 'ARIN', 'country' => 'US', 'network_range' => '8.8.8.0/24',
    'organization' => 'Google LLC', 'abuse_contact' => 'network-abuse@google.com', 'name' => 'GOGL', 'handle' => 'NET-8-8-8-0-2',
    'region' => 'California', 'server' => 'rdap.arin.net'), $nowMs);
$store->saveRdap('93.184.216.34', array('status' => 'ok', 'registry' => 'RIPE NCC', 'country' => 'NL', 'organization' => $XSS), $nowMs);
$store->updateHostIdentity('192.168.10.5', 'aa:bb:cc:dd:ee:ff', $XSS);
$store->saveReverseDns('203.0.113.10', 'host.example', $nowMs);
$store->saveReverseDns('198.51.100.7', '<b>x</b>', $nowMs);
$store->addAlert(array('alert_id' => FlowGuardUuid::v5('alert1'), 'created_at_ms' => $nowMs, 'rule_name' => 'volume_spike',
    'severity' => 'high', 'source_ip' => '192.168.10.5', 'observed_behavior' => 'sent <script>alert(1)</script> lots',
    'baseline' => array('hours_compared' => 8), 'evidence' => array(), 'recommended_steps' => 'look <b>x</b>'));
$store->auditAppend(array('event_id' => FlowGuardUuid::v5('aud1'), 'occurred_at_ms' => $nowMs, 'actor' => $XSS,
    'actor_ip' => '10.0.0.2', 'action' => 'mode_change', 'mode' => 'readonly', 'reason' => '<b>x</b>'));
$store->setHealth('collector', 'ok', 'collecting', array('counters' => array('legs' => 5)), $nowMs);
$store->setHealth('storage', 'ok', 'within limits', array('db_bytes' => 1), $nowMs);
$store->close();

/* ---- dashboard ----------------------------------------------------------------- */
$o = render('packages/flowguard/dashboard.php');
t_ok(strpos($o, 'Overview') !== false && strpos($o, 'Top hosts') !== false, 'dashboard renders');
t_ok(strpos($o, '2.38 MiB') !== false, 'dashboard shows the LAN sent total (2,500,110 bytes)');
t_ok(strpos($o, '/packages/flowguard/hosts.php?ip=192.168.10.5') !== false, 'dashboard links to host page');
t_ok(strpos($o, '&lt;img src=x onerror=alert(1)&gt;') !== false, 'hostile hostname is escaped on the dashboard');
t_ok(strpos($o, '<svg') !== false, 'dashboard draws the chart');
t_ok(strpos($o, 'WAN_FPT') !== false && strpos($o, 'Do not add the rows together') !== false, 'per-interface table with the double-counting note');
no_raw_markup($o, 'dashboard');
$o = render('packages/flowguard/dashboard.php', array('range' => '<script>alert(1)</script>'));
no_raw_markup($o, 'dashboard hostile range');
t_ok(strpos($o, 'value="24h" selected') !== false, 'hostile range falls back to 24h');
$o = render('packages/flowguard/dashboard.php', array('range' => '1h'));
t_ok(strpos($o, 'value="1h" selected') !== false, 'valid range selected');

/* ---- flows ----------------------------------------------------------------------- */
$o = render('packages/flowguard/flows.php');
t_ok(substr_count($o, '<tr>') >= 6, 'flows lists conversations');
t_ok(strpos($o, '&quot;http://evil&quot;') !== false || strpos($o, '=HYPERLINK') !== false, 'weird interface name shown as text');
no_raw_markup($o, 'flows');
$o = render('packages/flowguard/flows.php', array('src' => '192.168.10.6'));
t_ok(strpos($o, '192.168.10.6') !== false && strpos($o, 'hosts.php?ip=192.168.10.5') === false, 'src filter works');
$o = render('packages/flowguard/flows.php', array('src' => "' OR 1=1 --", 'dst' => '<script>alert(1)</script>', 'port' => 'x;DROP', 'proto' => '-1', 'sort' => 'bytes;DROP TABLE network_flows', 'iface' => '<script>alert(1)</script>', 'direction' => 'sideways', 'page' => '-5'));
no_raw_markup($o, 'flows hostile request');
t_ok(strpos($o, '192.168.10.5') !== false, 'hostile filters ignored (all rows still listed)');
t_ok(FlowGuardStore::openReader(FLOWGUARD_DB_FILE)->rawRowCount() === 6, 'database intact after hostile requests');
list($csv) = page('packages/flowguard/flows.php', array('export' => 'csv'));
t_ok(strpos($csv, 'start_utc,interface') === 0 || strpos($csv, '"start_utc"') === 0, 'CSV export has a header');
t_ok(strpos($csv, "\"'=HYPERLINK") !== false, 'CSV cells that start with = are neutralised');
t_ok(strpos($csv, '<html') === false, 'CSV export is not wrapped in HTML');

/* ---- hosts ------------------------------------------------------------------------- */
$o = render('packages/flowguard/hosts.php');
t_ok(strpos($o, '192.168.10.5') !== false && strpos($o, '192.168.10.6') !== false, 'host list');
t_ok(strpos($o, 'aa:bb:cc:dd:ee:ff') !== false, 'MAC shown when known');
t_ok(strpos($o, 'Unknown') !== false, 'unknown names shown as Unknown, not blank');
no_raw_markup($o, 'hosts');
$o = render('packages/flowguard/hosts.php', array('ip' => '192.168.10.5'));
t_ok(strpos($o, 'Destinations') !== false && strpos($o, '203.0.113.10') !== false, 'host detail lists destinations');
no_raw_markup($o, 'host detail');
$o = render('packages/flowguard/hosts.php', array('ip' => '<script>alert(1)</script>'));
no_raw_markup($o, 'host hostile ip');
t_ok(strpos($o, '<h2 class="panel-title">Hosts</h2>') !== false, 'invalid ip falls back to the list');

/* ---- destinations ---------------------------------------------------------------------- */
$o = render('packages/flowguard/destinations.php');
t_ok(strpos($o, 'host.example') !== false, 'cached reverse DNS shown');
no_raw_markup($o, 'destinations');
$o = render('packages/flowguard/destinations.php', array('ip' => '203.0.113.10'));
t_ok(strpos($o, 'documentation') !== false, 'address class shown');
t_ok(strpos($o, 'Look up reverse DNS') === false, 'no lookup button for non-public classes');
t_ok(strpos($o, '192.168.10.6') !== false, 'hosts talking to the destination');
$o = render('packages/flowguard/destinations.php', array('ip' => '8.8.8.8'));
t_ok(strpos($o, 'Look up reverse DNS') !== false && strpos($o, 'name="action" value="rdns"') !== false, 'public address offers the lookup (POST form)');
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rdns', 'ip' => '10.0.0.1'), 'POST');
t_ok(strpos($o, 'only looked up for public addresses') !== false, 'private address is never looked up');
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rdns', 'ip' => '<script>alert(1)</script>'), 'POST');
t_ok(strpos($o, 'Invalid address') !== false, 'invalid address refused');
no_raw_markup($o, 'destinations hostile post');
$o = render('packages/flowguard/destinations.php', array('ip' => '198.51.100.7'));
no_raw_markup($o, 'destination detail with hostile rdns');

/* ---- registry (RDAP) data and Block / Unblock (ADR-024) ------------------------------------------------------ */
@unlink('/tmp/fg_fake_config.json');
@unlink('/tmp/fg_fake_pfctl_kills.log');
function fake_cfg() {
	return is_file('/tmp/fg_fake_config.json') ? json_decode(file_get_contents('/tmp/fg_fake_config.json'), true) : array();
}
function fake_alias() {
	$c = fake_cfg();
	foreach (isset($c['aliases']['alias']) ? $c['aliases']['alias'] : array() as $a) {
		if ($a['name'] === 'FLOWGUARD_BLOCKLIST') {
			return preg_split('/\s+/', trim($a['address']), -1, PREG_SPLIT_NO_EMPTY);
		}
	}
	return null;
}
function fake_rules() {
	$c = fake_cfg();
	$n = 0;
	foreach (isset($c['filter']['rule']) ? $c['filter']['rule'] : array() as $r) {
		if (isset($r['descr']) && strpos($r['descr'], 'FlowGuard block list') === 0) {
			$n++;
		}
	}
	return $n;
}

$o = render('packages/flowguard/destinations.php');
t_ok(strpos($o, '<td>US</td>') !== false && strpos($o, '<td>Google LLC</td>') !== false, 'list shows the cached country and organisation');
t_ok(strpos($o, '<td>Not looked up</td>') !== false, 'addresses without a registry answer say so');
t_ok(strpos($o, 'name="ips[]" value="8.8.8.8">') !== false, 'public destinations have a checkbox');
t_ok(strpos($o, 'name="ips[]" value="203.0.113.10" disabled') !== false, 'non-public destinations cannot be selected');
t_ok(strpos($o, 'Block selected') !== false && strpos($o, 'Look up owner / country of selected') !== false && strpos($o, 'Unblock selected') !== false, 'list offers look-up, block and unblock for the selection');
t_ok(strpos($o, "onclick=\"return confirm('Block the selected addresses") !== false, 'blocking asks for confirmation in the browser');
t_ok(strpos($o, 'not a measured location') !== false, 'the country caveat is shown');
t_ok(strpos($o, '>Last connect</th>') !== false, 'destinations list has a Last connect column');
t_ok(preg_match('#<td>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [^<]+</td>#', $o) === 1, 'Last connect cell shows a date, time and zone');
no_raw_markup($o, 'destinations with registry data');
t_ok(strpos($o, '&lt;img src=x onerror=alert(1)&gt;') !== false, 'hostile organisation name is escaped');

$o = render('packages/flowguard/destinations.php', array('ip' => '8.8.8.8'));
t_ok(strpos($o, 'Country (registered)') !== false && strpos($o, 'California') !== false && strpos($o, 'Google LLC') !== false && strpos($o, '8.8.8.0/24') !== false, 'detail shows country, region, organisation and range');
t_ok(strpos($o, 'network-abuse@google.com') !== false && strpos($o, 'ARIN') !== false, 'detail shows the abuse contact and registry');
t_ok(strpos($o, 'not a measured physical location') !== false, 'detail repeats the caveat');
t_ok(strpos($o, 'name="action" value="rdap"') !== false && strpos($o, 'name="action" value="block"') !== false, 'detail offers owner look-up and Block');
$o = render('packages/flowguard/destinations.php', array('ip' => '93.184.216.34'));
no_raw_markup($o, 'destination detail with hostile organisation');
$o = render('packages/flowguard/destinations.php', array('ip' => '203.0.113.10'));
t_ok(strpos($o, 'Only public Internet addresses can be looked up or blocked') !== false && strpos($o, 'value="block"') === false, 'no Block button for a non-public address');
$o = render('packages/flowguard/destinations.php', array('ip' => '10.1.2.3'));
t_ok(strpos($o, 'value="block"') === false && strpos($o, 'value="rdap"') === false, 'no look-up or Block for a private address');

/* a user without the firewall privilege sees no buttons and cannot act with a hand-made request */
$o = render('packages/flowguard/destinations.php', array(), array(), 'GET', array('FG_DENY' => '1'));
t_ok(strpos($o, 'value="block"') === false && strpos($o, 'Blocking needs the privilege') !== false, 'without the privilege: no Block / Unblock buttons');
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'block', 'ips' => array('8.8.8.8')), 'POST', array('FG_DENY' => '1'));
t_ok(strpos($o, 'may not change the block list') !== false, 'without the privilege: a hand-made POST is refused');
t_ok(!is_file('/tmp/fg_fake_config.json') && fake_alias() === null, 'and the firewall configuration was not touched');
$o = render('packages/flowguard/hosts.php', array('ip' => '192.168.10.9'), array(), 'GET', array('FG_DENY' => '1'));
t_ok(strpos($o, 'value="block"') === false, 'host page: no Block button without the privilege');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'emergency'), 'POST', array('FG_DENY' => '1'));
t_ok(strpos($o, 'may not change the block list') !== false && !is_file('/tmp/fg_fake_config.json'), 'Emergency Disable also needs the privilege');

/* a GET request can never change anything (no state change from a link or an image tag) */
render('packages/flowguard/destinations.php', array('action' => 'block', 'ips' => array('8.8.8.8'), 'ip' => '8.8.8.8'));
t_ok(fake_alias() === null, 'GET with action=block does nothing');

/* block: valid, private, own address, garbage, markup */
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'block',
    'ips' => array('8.8.8.8', '203.0.113.10', '9.9.9.9', '10.0.0.1', '<script>alert(1)</script>', array('x')), 'reason' => '<b>x</b> scanning'), 'POST');
t_ok(strpos($o, '1 address(es) blocked: 8.8.8.8') !== false, 'block reports what it blocked');
t_ok(strpos($o, '203.0.113.10 (not a public Internet address') !== false, 'a non-public address is reported as skipped');
t_ok(strpos($o, '9.9.9.9 (protected: your own address') !== false, 'the administrator\'s own address is protected');
t_ok(strpos($o, '10.0.0.1 (not a public') !== false, 'a private address is skipped');
no_raw_markup($o, 'block response');
t_eq(fake_alias(), array('8.8.8.8'), 'the alias in the firewall configuration holds exactly the blocked address');
t_eq(fake_rules(), 2, 'two floating rules were created');
$cfg = fake_cfg();
t_eq($cfg['filter']['rule'][0]['interface'], 'lan,wan', 'rules are on every configured interface');
t_ok(strpos(file_get_contents('/tmp/fg_fake_pfctl_kills.log'), '-k 8.8.8.8') !== false, 'existing connections to the address were ended (pfctl -k called)');
t_ok(strpos($o, 'Existing connections to 1 address(es) were ended') !== false, 'and the page says so');
t_ok(strpos($o, '<span class="label label-danger">Blocked</span>') !== false, 'the list now marks it Blocked');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
$act = $ro->activeBlocks();
t_eq(array_keys($act), array('8.8.8.8'), 'recorded in the database');
t_eq(array($act['8.8.8.8']['blocked_by'], $act['8.8.8.8']['blocked_from'], $act['8.8.8.8']['reason']), array('admin', '9.9.9.9', '<b>x</b> scanning'), 'who, from where, why (raw in the database, escaped on output)');
t_eq($ro->all("SELECT action, destination_ip, firewall_result FROM audit_log WHERE action = 'block'"), array(array('action' => 'block', 'destination_ip' => '8.8.8.8', 'firewall_result' => 'success')), 'audited');
$ro->close();

/* the Blocked page */
$o = render('packages/flowguard/blocked.php');
t_ok(strpos($o, 'Blocked addresses') !== false && strpos($o, '8.8.8.8') !== false && strpos($o, '<td>Google LLC</td>') !== false, 'Blocked page lists the address with its owner');
t_ok(strpos($o, 'The firewall matches FlowGuard') !== false && strpos($o, '2 of 2 present') !== false, 'Blocked page compares the record with the firewall');
t_ok(strpos($o, '&lt;b&gt;x&lt;/b&gt; scanning') !== false, 'reason is escaped');
no_raw_markup($o, 'blocked page');
t_ok(strpos($o, 'Emergency Disable') !== false && strpos($o, 'Unblock selected') !== false && strpos($o, 'name="ips[]" value="8.8.8.8"') !== false, 'Blocked page offers Unblock and Emergency Disable');
$o = render('packages/flowguard/destinations.php', array('ip' => '8.8.8.8'));
t_ok(strpos($o, 'value="unblock"') !== false && strpos($o, 'value="block"') === false, 'detail of a blocked address offers Unblock, not Block');
$o = render('packages/flowguard/hosts.php', array('ip' => '192.168.10.9'));
t_ok(strpos($o, 'name="ips[]" value="8.8.8.8">') !== false && strpos($o, 'Block selected') !== false && strpos($o, 'Blocked</span>') !== false, 'host page: destinations are selectable and a blocked one is marked');
no_raw_markup($o, 'host page with block controls');
$o = render('packages/flowguard/audit.php');
t_ok(strpos($o, 'block') !== false && strpos($o, '8.8.8.8') !== false, 'the audit page shows the block');

/* blocking the same address twice, and an already-blocked one via the host page */
$o = render('packages/flowguard/hosts.php', array('ip' => '192.168.10.9'), array('action' => 'block', 'ips' => array('8.8.8.8')), 'POST');
t_ok(strpos($o, 'Nothing could be blocked') !== false && strpos($o, 'already blocked') !== false, 'blocking an already blocked address is refused clearly');
t_eq(fake_alias(), array('8.8.8.8'), 'and the alias is unchanged');

/* block a second one from the host page, then unblock one from the Blocked page */
$o = render('packages/flowguard/hosts.php', array('ip' => '192.168.10.6'), array('action' => 'block', 'ips' => array('93.184.216.34'), 'reason' => ''), 'POST');
t_ok(strpos($o, '1 address(es) blocked: 93.184.216.34') !== false, 'blocking from the host page works');
t_eq(fake_alias(), array('8.8.8.8', '93.184.216.34'), 'alias holds both');
t_eq(fake_rules(), 2, 'still two rules');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '1.1.1.1', 'reason' => 'manual'), 'POST');
t_ok(strpos($o, '1 address(es) blocked: 1.1.1.1') !== false, 'an address can be typed on the Blocked page');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'unblock', 'ips' => array('8.8.8.8', '1.1.1.1', '4.4.4.4')), 'POST');
t_ok(strpos($o, '2 address(es) unblocked: 8.8.8.8, 1.1.1.1') !== false || strpos($o, '2 address(es) unblocked: 1.1.1.1, 8.8.8.8') !== false, 'unblock several at once');
t_ok(strpos($o, '4.4.4.4 (not in the block list)') !== false, 'an address that was not blocked is reported');
t_eq(fake_alias(), array('93.184.216.34'), 'only the remaining address stays in the alias');
t_ok(strpos($o, 'Unblocked (history)') !== false && strpos($o, '<td>8.8.8.8</td>') === false, 'history table present');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
t_eq(count($ro->blockHistory(10)), 2, 'both unblocked addresses are in the history');
$ro->close();
$o = render('packages/flowguard/blocked.php');
t_ok(strpos($o, '8.8.8.8') !== false, 'history shows the unblocked address');

/* re-apply and Emergency Disable */
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'resync'), 'POST');
t_ok(strpos($o, 're-applied') !== false && fake_alias() === array('93.184.216.34') && fake_rules() === 2, 'Re-apply keeps the firewall equal to the record');
$before = fake_cfg();
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'emergency'), 'POST');
t_ok(strpos($o, 'released by Emergency Disable') !== false, 'Emergency Disable reports');
t_eq(array(fake_alias(), fake_rules()), array(array(), 0), 'Emergency Disable empties the alias and removes both rules');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
t_eq($ro->activeBlocks(), array(), 'no active block remains');
t_ok($ro->one("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'emergency_disable'")['n'] >= 1, 'Emergency Disable audited');
$ro->close();
$o = render('packages/flowguard/blocked.php');
t_ok(strpos($o, 'Nothing is blocked') !== false, 'Blocked page empty afterwards');

/* a failing save is explained and leaves nothing behind */
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'block', 'ips' => array('8.8.8.8')), 'POST', array('FG_WRITE_FAIL' => '1'));
t_ok(strpos($o, 'could not save the configuration') !== false && strpos($o, 'Nothing was changed') !== false, 'a failed save is reported as such');
t_eq(fake_alias(), array(), 'and the alias was not changed');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
t_eq($ro->activeBlocks(), array(), 'no record of a block that did not happen');
$ro->close();

/* hostile requests */
render('packages/flowguard/destinations.php', array(), array('action' => 'block', 'ips' => str_split(str_repeat('1', 300)), 'reason' => str_repeat('A', 5000)), 'POST');
render('packages/flowguard/destinations.php', array(), array('action' => 'block', 'ips' => 'not-an-array', 'ip' => array('8.8.8.8')), 'POST');
render('packages/flowguard/destinations.php', array(), array('action' => array('block'), 'ips' => array('8.8.8.8')), 'POST');
render('packages/flowguard/blocked.php', array(), array('action' => "emergency'; DROP TABLE blocked_ips;--"), 'POST');
t_eq(fake_alias(), array(), 'hostile block requests changed nothing');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
t_eq($ro->activeBlocks(), array(), 'and recorded nothing (tables intact)');
$ro->close();

/* owner look-up: nothing selected / private only; a real lookup cannot run offline and must fail cleanly */
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rdap', 'ips' => array('10.0.0.1', '203.0.113.10')), 'POST');
t_ok(strpos($o, 'Select at least one public address') !== false, 'owner look-up refuses private and reserved addresses');
$t0 = microtime(true);
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rdap', 'ips' => array('1.0.0.1')), 'POST');
t_ok(strpos($o, 'Registry lookup finished: 0 of 1 address(es) answered') !== false, 'owner look-up with no network fails cleanly, with a reason');
t_ok(microtime(true) - $t0 < 20, 'and does not hang (' . round(microtime(true) - $t0, 1) . ' s)');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
$im = $ro->intelligenceMap(array('1.0.0.1'), (int)(microtime(true) * 1000));
t_eq($im['1.0.0.1']['rdap']['status'], 'error', 'the failure is cached briefly so the registry is not hammered');
$ro->close();


/* ============================ v0.4.0: networks, temporary blocks, preview ============================ */
function fake_net_alias() {
	$c = fake_cfg();
	foreach (isset($c['aliases']['alias']) ? $c['aliases']['alias'] : array() as $a) {
		if ($a['name'] === 'FLOWGUARD_BLOCKNETS') {
			return $a;
		}
	}
	return null;
}
/* impact preview: changes nothing, works even without the block privilege */
$cfgBeforePreview = fake_cfg();
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'preview', 'ips' => array('8.8.8.8', '10.0.0.1', '9.9.9.9', '8.8.8.0/24', '93.184.216.0/24')), 'POST', array('FG_DENY' => '1'));
t_ok(strpos($o, 'Impact preview') !== false && strpos($o, 'Nothing was changed') !== false, 'preview renders');
t_ok(strpos($o, '<td>8.8.8.8</td><td>would be blocked</td><td>1</td><td>1</td>') !== false, 'preview: one LAN host, one conversation for 8.8.8.8');
t_ok(strpos($o, '<td>8.8.8.0/24</td><td>would be blocked</td><td>1</td><td>1</td>') !== false, 'preview: a network is evaluated over all its addresses');
t_ok(strpos($o, '<td>93.184.216.0/24</td><td>would be blocked</td><td>1</td><td>1</td>') !== false, 'preview: second network');
t_ok(strpos($o, 'would be refused: not a public Internet address') !== false && strpos($o, 'would be refused: protected: your own address') !== false, 'preview says what would be refused and why');
t_ok(strpos($o, 'Hosts on your network are talking to these destinations') !== false, 'preview warns when there is live traffic');
t_ok(fake_cfg() === $cfgBeforePreview, 'preview changed nothing in the firewall');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'preview', 'ip' => '8.8.8.5/24'), 'POST');
t_ok(strpos($o, 'would be refused: not a network address (host bits are set); did you mean 8.8.8.0/24') !== false, 'preview explains a network typed with host bits');

/* block a network for one hour from the Blocked page */
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '8.8.8.0/24', 'reason' => 'scanner range', 'duration' => '1h'), 'POST');
t_ok(strpos($o, '1 entr(y/ies) blocked: 8.8.8.0/24') !== false, 'a network can be blocked from the Blocked page');
t_ok(strpos($o, 'Temporary block: it is lifted automatically at') !== false, 'the page says the block is temporary and when it ends');
$na = fake_net_alias();
t_eq(array($na['type'], $na['address']), array('network', '8.8.8.0/24'), 'the network alias holds the network');
t_eq(fake_rules(), 2, 'one rule pair per alias in use (the host alias is empty and unused)');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
$act = $ro->activeBlocks();
$exp = (int)$act['8.8.8.0/24']['expires_at_ms'];
t_ok(abs($exp - ((int)(microtime(true) * 1000) + 3600000)) < 60000, 'expiry stored about one hour ahead');
$ro->close();
$o = render('packages/flowguard/blocked.php');
t_ok(strpos($o, '<td>8.8.8.0/24</td>') !== false && strpos($o, '<td>(network)</td>') !== false && strpos($o, 'Expires') !== false, 'the Blocked page lists the network with its expiry');
t_ok(strpos($o, '2 of 2 present') !== false && strpos($o, 'The firewall matches FlowGuard') !== false, 'status stays consistent with a network');
no_raw_markup($o, 'blocked page with a network');
/* refusals */
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '10.0.0.0/16'), 'POST');
t_ok(strpos($o, 'not entirely public Internet space') !== false, 'a private network is refused');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '8.0.0.0/8'), 'POST');
t_ok(strpos($o, 'too large') !== false, 'a huge network is refused');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '8.8.8.9'), 'POST');
t_ok(strpos($o, 'already covered by the blocked network 8.8.8.0/24') !== false, 'an address inside a blocked network is not added again');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '93.184.216.0/24', 'duration' => '999d'), 'POST');
t_ok(strpos($o, 'Unknown duration') !== false && fake_net_alias()['address'] === '8.8.8.0/24', 'an unknown duration is refused and nothing changes');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '93.184.216.0/24', 'duration' => array('1h')), 'POST');
t_ok(strpos($o, 'Unknown duration') !== false, 'a duration array is refused');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '93.184.216.0/24'), 'POST', array('FG_DENY' => '1'));
t_ok(strpos($o, 'may not change the block list') !== false && fake_net_alias()['address'] === '8.8.8.0/24', 'networks need the same privilege');
/* the expiry helper (what flowguardd starts when the time is up) lifts it through the same module */
$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
$w->raw()->exec("UPDATE blocked_ips SET expires_at_ms = " . ((int)(microtime(true) * 1000) - 5000) . " WHERE ip = '8.8.8.0/24'");
t_eq($w->expiredBlocks((int)(microtime(true) * 1000)), array('8.8.8.0/24'), 'the block is now due');
$w->close();
$cmd = array('php', '-d', "include_path=.:$stubs", '-d', "auto_prepend_file=$stubs/prepend.php", '-d', 'display_errors=1', '/usr/local/libexec/flowguard_job.php', 'expire');
$p = proc_open($cmd, array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, '/tmp', array('PATH' => '/usr/local/bin:/usr/bin:/bin'));
$jo = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
$rc = proc_close($p);
t_ok($rc === 0 && strpos($jo, '1 temporary block(s) expired') !== false, 'expiry helper runs and reports', "rc=$rc $jo");
t_eq(fake_net_alias()['address'], '', 'the network is out of the firewall alias');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
t_eq($ro->activeBlocks(), array(), 'and out of the record');
t_eq($ro->blockHistory(1)[0]['removed_by'], 'FlowGuard (expiry)', 'history names the expiry as the actor');
t_eq($ro->one("SELECT reason AS r FROM audit_log WHERE action = 'unblock' ORDER BY occurred_at_ms DESC LIMIT 1")['r'], 'Expired', 'audit says Expired');
$ro->close();
$p = proc_open($cmd, array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, '/tmp', array('PATH' => '/usr/local/bin:/usr/bin:/bin'));
$jo = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
t_eq(proc_close($p), 0, 'the expiry helper with nothing due exits quietly');
$p = proc_open(array('php', '/usr/local/libexec/flowguard_job.php', 'rm -rf /'), array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, '/tmp');
stream_get_contents($pipes[1]);
stream_get_contents($pipes[2]);
t_eq(proc_close($p), 2, 'an unknown job name is refused (exit 2)');
/* unblock a network by hand */
render('packages/flowguard/blocked.php', array(), array('action' => 'block', 'ip' => '93.184.216.0/24'), 'POST');
t_eq(fake_net_alias()['address'], '93.184.216.0/24', 'a permanent network block');
$o = render('packages/flowguard/blocked.php', array(), array('action' => 'unblock', 'ips' => array('93.184.216.0/24')), 'POST');
t_ok(strpos($o, '1 entr(y/ies) unblocked: 93.184.216.0/24') !== false && fake_net_alias()['address'] === '', 'a network is unblocked from the page');
$o = render('packages/flowguard/blocked.php');
t_ok(strpos($o, '<td>8.8.8.0/24</td>') !== false && strpos($o, 'Unblocked (history)') !== false, 'networks appear in the history');

/* ---- GeoIP column and attribution ------------------------------------------------------------------------- */
@mkdir('/tmp/fgp', 0700, true);
@unlink(FLOWGUARD_GEO_FILE);
$o = render('packages/flowguard/destinations.php');
t_ok(strpos($o, '<th>GeoIP</th>') === false && strpos($o, 'DB-IP.com') === false, 'without a GeoIP database there is no GeoIP column and no attribution');
file_put_contents('/tmp/fgp/in.csv.gz', gzencode("8.8.8.0,8.8.8.255,US\n93.184.216.0,93.184.216.255,NL\n"));
$r = FlowGuardGeo::install(FLOWGUARD_GEO_FILE, '/tmp/fgp/in.csv.gz', '2026-11', time(), 2);
t_ok($r['ok'], 'test GeoIP database installed');
$o = render('packages/flowguard/destinations.php');
t_ok(strpos($o, '<th>GeoIP</th>') !== false && strpos($o, 'DB-IP.com') !== false && strpos($o, 'CC BY 4.0') !== false, 'with a database: GeoIP column and the required attribution');
t_ok(strpos($o, '<td>US</td><td>US</td>') !== false, 'GeoIP country shown next to the registered country');
$o = render('packages/flowguard/destinations.php', array('ip' => '8.8.8.8'));
t_ok(strpos($o, 'GeoIP country (estimate)') !== false && strpos($o, '<td>US</td>') !== false && strpos($o, 'DB-IP.com') !== false, 'destination detail shows the GeoIP estimate and the attribution');
$o = render('packages/flowguard/destinations.php', array('ip' => '1.0.0.1'));
t_ok(strpos($o, 'GeoIP country (estimate)') !== false && strpos($o, '<td>Unknown</td>') !== false, 'an address not in the database is Unknown, not guessed');

/* ---- AbuseIPDB reputation -------------------------------------------------------------------------------- */
@unlink(FLOWGUARD_ABUSE_KEY_FILE);
$o = render('packages/flowguard/destinations.php');
t_ok(strpos($o, 'value="rep"') === false, 'no reputation button without a key');
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rep', 'ips' => array('8.8.8.8')), 'POST');
t_ok(strpos($o, 'No AbuseIPDB key is stored') !== false, 'a reputation request without a key is refused clearly');
$KEY = str_repeat('cd34', 20);
FlowGuardAbuse::storeKey(FLOWGUARD_ABUSE_KEY_FILE, $KEY);
$o = render('packages/flowguard/destinations.php');
t_ok(strpos($o, 'value="rep"') !== false && strpos($o, 'Check reputation of selected') !== false, 'with a key: the reputation button appears');
t_ok(strpos($o, $KEY) === false, 'the key is never in a page');
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rep', 'ips' => array('8.8.8.8')), 'POST', array('FG_DENY' => '1'));
t_ok(strpos($o, 'may not use AbuseIPDB') !== false, 'a hand-made reputation request without the privilege is refused');
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rep', 'ips' => array('10.0.0.1', '203.0.113.10')), 'POST');
t_ok(strpos($o, 'Select at least one public address') !== false, 'private and reserved addresses are never sent');
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rep', 'ips' => array('8.8.8.8')), 'POST');
t_ok(strpos($o, 'Reputation check finished: 0 checked, 0 already cached.') !== false && strpos($o, '8.8.8.8: refused') !== false && strpos($o, $KEY) === false, 'with no network a check fails cleanly with a reason and without leaking the key');
$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
$w->saveReputation('93.184.216.34', array('status' => 'ok', 'score' => 80, 'total_reports' => 7, 'last_reported' => '2026-11-20T10:00:00+00:00', 'usage_type' => 'Data Center', 'country' => 'US', 'isp' => 'X'), (int)(microtime(true) * 1000));
$w->close();
$o = render('packages/flowguard/destinations.php');
t_ok(strpos($o, '<span class="label label-danger">80 / 100</span>') !== false, 'a cached score is shown with its band');
$o = render('packages/flowguard/destinations.php', array('ip' => '93.184.216.34'));
t_ok(strpos($o, '80 / 100') !== false && strpos($o, '7 report(s)') !== false && strpos($o, 'not a verdict') !== false, 'detail shows the score, the report count and the "not a verdict" note');
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rep', 'ips' => array('93.184.216.34')), 'POST');
t_ok(strpos($o, 'Reputation check finished: 0 checked, 1 already cached.') !== false, 'a fresh cached answer is not looked up again (saves quota)');
$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
for ($i = 0; $i < FlowGuardAbuse::DAILY_SOFT_LIMIT; $i++) {
	$w->usageBump('abuseipdb', (int)(microtime(true) * 1000));
}
$w->close();
$o = render('packages/flowguard/destinations.php', array(), array('action' => 'rep', 'ips' => array('1.0.0.1')), 'POST');
t_ok(strpos($o, 'stops at 900 checks a day') !== false, 'FlowGuard stops before the free daily limit');
no_raw_markup(render('packages/flowguard/destinations.php'), 'destinations with reputation');

/* ---- Intelligence page ---------------------------------------------------------------------------------------- */
$o = render('packages/flowguard/intel.php');
t_ok(strpos($o, 'GeoIP country database (DB-IP Lite)') !== false && strpos($o, 'AbuseIPDB reputation (optional)') !== false && strpos($o, 'Download a copy of the database') !== false, 'Intelligence page renders its three sections');
t_ok(strpos($o, 'ends in ...' . substr($KEY, -4)) !== false && strpos($o, $KEY) === false, 'the stored key shows only its last 4 characters');
t_ok(strpos($o, 'DB-IP.com') !== false && strpos($o, 'CC BY 4.0') !== false, 'attribution on the Intelligence page');
t_ok(strpos($o, '900 of 900 allowed by FlowGuard') !== false, 'daily counter shown');
t_ok(strpos($o, '<a href="/packages/flowguard/intel.php">Intelligence</a>') !== false || strpos($o, 'href="/packages/flowguard/intel.php">Intelligence</a>') !== false, 'the Intelligence tab is shown to an administrator');
$o = render('packages/flowguard/dashboard.php', array(), array(), 'GET', array('FG_DENY' => '1'));
t_ok(strpos($o, 'intel.php') === false, 'the Intelligence tab is hidden from users without the privilege');
$o = render('packages/flowguard/intel.php', array(), array(), 'GET', array('FG_DENY' => '1'));
t_ok(strpos($o, 'may not use this page') !== false && strpos($o, 'Save key') === false, 'without the privilege the page refuses and shows no controls');
$o = render('packages/flowguard/intel.php', array(), array('action' => 'abuse_set', 'abuse_key' => str_repeat('e', 40)), 'POST', array('FG_DENY' => '1'));
t_ok(strpos($o, 'may not') !== false, 'a hand-made POST without the privilege is refused');
t_ok(file_get_contents(FLOWGUARD_ABUSE_KEY_FILE) === "$KEY\n", 'and the stored key is untouched');
$o = render('packages/flowguard/intel.php', array(), array('action' => 'abuse_set', 'abuse_key' => 'not a key'), 'POST');
t_ok(strpos($o, 'The key was not stored') !== false && file_get_contents(FLOWGUARD_ABUSE_KEY_FILE) === "$KEY\n", 'a malformed key is refused and the old key stays');
$o = render('packages/flowguard/intel.php', array(), array('action' => 'abuse_set', 'abuse_key' => array('x')), 'POST');
t_ok(strpos($o, 'The key was not stored') !== false, 'a key sent as an array is refused');
$NEW = str_repeat('9f', 32);
$o = render('packages/flowguard/intel.php', array(), array('action' => 'abuse_set', 'abuse_key' => $NEW), 'POST');
t_ok(strpos($o, 'was stored') !== false && strpos($o, $NEW) === false && strpos($o, '...' . substr($NEW, -4)) !== false, 'a new key is stored and not echoed back');
t_eq(decoct(fileperms(FLOWGUARD_ABUSE_KEY_FILE) & 0777), '600', 'key file is 0600');
$cfgNow = file_exists('/tmp/fg_fake_config.json') ? file_get_contents('/tmp/fg_fake_config.json') : '';
t_ok(strpos($cfgNow, $NEW) === false && strpos($cfgNow, $KEY) === false, 'the key is not in the pfSense configuration');
$db = file_get_contents(FLOWGUARD_DB_FILE);
t_ok(strpos($db, $NEW) === false && strpos($db, $KEY) === false, 'the key is not in the database');
$o = render('packages/flowguard/intel.php', array(), array('action' => 'abuse_remove'), 'POST');
t_ok(strpos($o, 'key was deleted') !== false && !is_file(FLOWGUARD_ABUSE_KEY_FILE), 'the key can be deleted');
render('packages/flowguard/intel.php', array(), array('action' => array('abuse_remove')), 'POST');
render('packages/flowguard/intel.php', array('action' => 'abuse_remove'));
/* GeoIP update: starts a detached helper; offline it must end as a clear error, never hang or leave "running" */
@unlink('/tmp/fgp/job_geoip.json');
@unlink(FLOWGUARD_GEO_FILE);
$o = render('packages/flowguard/intel.php', array(), array('action' => 'geo_update'), 'POST');
t_ok(strpos($o, 'started in the background') !== false, 'the update starts in the background');
$state = 'idle';
$msgJob = '';
for ($i = 0; $i < 100; $i++) {
	usleep(200000);
	$j = is_file('/tmp/fgp/job_geoip.json') ? json_decode(file_get_contents('/tmp/fgp/job_geoip.json'), true) : null;
	if (is_array($j) && $j['state'] !== 'running') {
		$state = $j['state'];
		$msgJob = $j['message'];
		break;
	}
}
t_ok($state === 'error' && strpos($msgJob, 'refused to fetch https://download.db-ip.com/free/dbip-country-lite-') !== false, 'offline, the helper ends as a clear error', "state=$state msg=$msgJob");
t_ok(!is_file(FLOWGUARD_GEO_FILE) && !is_file(FLOWGUARD_GEO_FILE . '.new') && !is_file(FLOWGUARD_GEO_FILE . '.download'), 'no partial database left behind');
$o = render('packages/flowguard/intel.php');
t_ok(strpos($o, '<span class="label label-danger">error</span>') !== false && strpos($o, 'refused to fetch') !== false, 'the page shows the failure');
t_ok(strpos($o, 'setTimeout') === false, 'no auto-refresh once the job has ended');
file_put_contents('/tmp/fgp/job_geoip.json', json_encode(array('state' => 'running', 'message' => 'downloading', 'started' => time())));
$lk = fopen('/tmp/fgp/job_geoip.lock', 'c');
flock($lk, LOCK_EX);
$o = render('packages/flowguard/intel.php');
t_ok(strpos($o, 'label-info">running') !== false && strpos($o, 'setTimeout') !== false && strpos($o, 'value="geo_update" class="btn btn-sm btn-primary" disabled') !== false, 'while running: status shown, page refreshes itself, button disabled');
$o = render('packages/flowguard/intel.php', array(), array('action' => 'geo_update'), 'POST');
t_ok(strpos($o, 'already running') !== false, 'a second update cannot be started while one runs');
flock($lk, LOCK_UN);
fclose($lk);
@unlink('/tmp/fgp/job_geoip.json');
/* database download */
list($o, $err) = page('packages/flowguard/intel.php', array(), array('action' => 'snapshot'), 'POST');
t_ok(substr($o, 0, 15) === 'SQLite format 3', 'the download is a SQLite database', substr($o . $err, 0, 200));
file_put_contents('/tmp/fgp/copy.db', $o);
$cp = new SQLite3('/tmp/fgp/copy.db', SQLITE3_OPEN_READONLY);
t_ok((int)$cp->querySingle('SELECT COUNT(*) FROM network_flows') > 0 && $cp->querySingle('PRAGMA integrity_check') === 'ok', 'the copy is intact and holds the recorded conversations');
$cp->close();
t_eq(glob(FLOWGUARD_DB_DIR . '/snapshot-*'), array(), 'no temporary copy is left on the firewall');
$ro = FlowGuardStore::openReader(FLOWGUARD_DB_FILE);
$au = $ro->all("SELECT actor, mode, firewall_result FROM audit_log WHERE action = 'database_download'");
t_eq($au, array(array('actor' => 'admin', 'mode' => 'observe', 'firewall_result' => 'not_applicable')), 'the download is audited');
$ro->close();
list($o) = page('packages/flowguard/intel.php', array(), array('action' => 'snapshot'), 'POST', array('FG_DENY' => '1'));
t_ok(substr($o, 0, 15) !== 'SQLite format 3', 'without the privilege there is no download');
list($o) = page('packages/flowguard/intel.php', array('action' => 'snapshot'));
t_ok(substr($o, 0, 15) !== 'SQLite format 3', 'a GET never downloads');
@unlink('/tmp/fgp/copy.db');
@unlink(FLOWGUARD_GEO_FILE);
@unlink(FLOWGUARD_ABUSE_KEY_FILE);

/* ---- alerts ------------------------------------------------------------------------------ */
$o = render('packages/flowguard/alerts.php');
t_ok(strpos($o, 'volume_spike') !== false && strpos($o, 'signals to investigate') !== false, 'alert listed with its disclaimer');
t_ok(strpos($o, '&lt;script&gt;alert(1)&lt;/script&gt;') !== false, 'alert text escaped');
no_raw_markup($o, 'alerts');
$id = FlowGuardUuid::v5('alert1');
$o = render('packages/flowguard/alerts.php', array(), array('alert_id' => $id, 'status' => 'acknowledged'), 'POST');
t_ok(strpos($o, 'Alert updated') !== false, 'acknowledge works');
t_eq(FlowGuardStore::openReader(FLOWGUARD_DB_FILE)->alerts('acknowledged', 5)[0]['alert_id'], $id, 'status stored');
render('packages/flowguard/alerts.php', array(), array('alert_id' => "x'; DROP TABLE security_alerts;--", 'status' => 'closed'), 'POST');
render('packages/flowguard/alerts.php', array(), array('alert_id' => $id, 'status' => 'deleted'), 'POST');
t_eq(FlowGuardStore::openReader(FLOWGUARD_DB_FILE)->alerts('acknowledged', 5)[0]['status'], 'acknowledged', 'invalid status/id ignored');

/* ---- audit, status, widget, index ----------------------------------------------------------- */
$o = render('packages/flowguard/audit.php');
t_ok(strpos($o, 'Firewall actions') !== false, 'audit page explains scope');
no_raw_markup($o, 'audit');
t_ok(strpos($o, '&lt;img src=x onerror=alert(1)&gt;') !== false, 'audit actor escaped');
$o = render('packages/flowguard/status.php');
t_ok(strpos($o, 'Interface mapping') !== false && strpos($o, 'Internal counters') !== false, 'status renders');
t_ok(strpos($o, 'not configured') !== false, 'status lists what is missing (fake pfSense has no softflowd)');
t_ok(strpos($o, '127.0.0.1:2055') !== false, 'status shows the loopback listener');
$o = render('widgets/widgets/flowguard.widget.php', array('widgetkey' => 'flowguard-0'));
t_ok(strpos($o, 'Collector') !== false && strpos($o, 'register_ajax') !== false, 'widget renders with its refresh hook');
no_raw_markup($o, 'widget');
$o = render('widgets/widgets/flowguard.widget.php', array('widgetkey' => 'flowguard-0', 'ajax' => 'ajax'));
t_ok(strpos($o, '<script') === false && strpos($o, 'Last hour') !== false, 'widget ajax returns only table rows');
list($o) = page('widgets/widgets/flowguard.widget.php', array('widgetkey' => '"><script>alert(1)</script>'));
t_ok(strpos($o, 'Invalid Widget Key') !== false && strpos($o, '<script>alert') === false, 'invalid widget key rejected');
list($o) = page('packages/flowguard/index.php');
t_eq(trim($o), '', 'index.php only redirects');

/* ---- no database yet ---------------------------------------------------------------------------- */
foreach (glob(FLOWGUARD_DB_DIR . '/*') as $f) {
	@unlink($f);
}
foreach (array('dashboard', 'flows', 'hosts', 'destinations', 'alerts', 'audit', 'blocked') as $pg) {
	$o = render("packages/flowguard/$pg.php");
	t_ok(strpos($o, 'No data yet') !== false, "$pg: friendly message when there is no database");
}
t_ok(!file_exists(FLOWGUARD_DB_FILE), 'pages never create the database');

/* ---- ui helpers -------------------------------------------------------------------------------------- */
require_once '/usr/local/pkg/flowguard/ui.inc';
t_eq(fg_bytes(0), '0 B', 'fg_bytes 0');
t_eq(fg_bytes(1023), '1023 B', 'fg_bytes 1023');
t_eq(fg_bytes(1024), '1.00 KiB', 'fg_bytes KiB');
t_eq(fg_bytes(1536 * 1048576), '1.50 GiB', 'fg_bytes GiB');
t_eq(fg_bytes(null), 'Unknown', 'fg_bytes null is Unknown, not 0');
date_default_timezone_set('UTC');
t_eq(fg_time(1700000000000), '2023-11-14 22:13:20 UTC', 'fg_time in UTC');
date_default_timezone_set('Asia/Ho_Chi_Minh');
t_eq(fg_time(1700000000000), '2023-11-15 05:13:20 +07', 'fg_time follows the machine timezone (UTC+7)');
date_default_timezone_set('UTC');
t_eq(fg_time(null), 'Unknown', 'fg_time null');
t_eq(fg_age(1000, 1000 + 30000), '30 s ago', 'age seconds');
t_eq(fg_age(1000, 1000 + 7200000), '2 h ago', 'age hours');
t_eq(fg_csv_cell('=1+1'), '"\'=1+1"', 'csv formula neutralised');
t_eq(fg_csv_cell('@x'), '"\'@x"', 'csv @ neutralised');
t_eq(fg_csv_cell('a"b'), '"a""b"', 'csv quotes doubled');
t_eq(fg_int_param('12', 0, 100, 5), 12, 'int param ok');
t_eq(fg_int_param('101', 0, 100, 5), 5, 'int param above range -> default');
t_eq(fg_int_param('1e3', 0, 1000, 5), 5, 'int param rejects exponent form');
t_eq(fg_int_param(array('1'), 0, 100, 5), 5, 'int param rejects arrays');
t_eq(fg_ip_param('010.1.1.1'), null, 'ip param rejects leading zeros');
t_eq(fg_ip_param('::ffff:1.2.3.4'), '1.2.3.4', 'ip param canonicalises v4-mapped');
t_eq(fg_ip_param(array('1.1.1.1')), null, 'ip param rejects arrays');
t_eq(fg_enum_param('x', array('a', 'b'), 'a'), 'a', 'enum fallback');
t_ok(strpos(fg_svg_bars(array(array('hour_ts' => 3600, 'sent' => 10, 'recv' => 20))), '<rect') !== false, 'svg bars');
t_ok(strpos(fg_svg_bars(array()), '<rect') === false, 'svg empty');

t_finish('pages');
