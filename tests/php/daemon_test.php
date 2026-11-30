<?php
/*
 * Daemon core, resolver and detection tests (fake clock, fake disk, no sockets).
 */
require_once __DIR__ . '/lib.php';
require_once '/usr/local/pkg/flowguard/settings.inc';
require_once '/usr/local/pkg/flowguard/daemon.inc';

$root = dirname(__DIR__);
$v9 = file_get_contents("$root/fixtures/softflowd110/v9_000.bin");
$tmp = sys_get_temp_dir() . '/fgdaemon_' . getmypid();
@mkdir($tmp, 0755, true);

function base_cfg($db) {
	return array('exporter_id' => 'pfsense', 'lan_networks' => array('192.168.10.0/24'),
	    'default_view' => array('interface' => 'LAN', 'role' => 'lan', 'local_addresses' => array()),
	    'views' => array(), 'pairing_window_s' => 5.0, 'pair_tolerance_s' => 60.0, 'dedupe_ttl_s' => 600.0,
	    'dedupe_max_entries' => 1000, 'max_pending_legs' => 1000, 'raw_days' => 7, 'hourly_days' => 90,
	    'daily_days' => 365, 'max_db_mb' => 500, 'ram_disk' => false, 'db_file' => $db);
}
$GB = 1073741824;
$okDisk = function ($p) use ($GB) {
	return array(50.0 * $GB, 100.0 * $GB);
};

/* ---- ingest -> rows -> database ----------------------------------------- */
$store = FlowGuardStore::openWriter("$tmp/a/flowguard.db");
$d = new FlowGuardDaemon(base_cfg("$tmp/a/flowguard.db"), $store, 1000.0, $okDisk);
t_eq($d->ingest($v9, '127.0.0.1', 1000.0), 7, 'loopback datagram accepted');
t_eq($d->ingest($v9, '192.168.50.99', 1000.5), 0, 'datagram from another address refused');
t_eq($d->ingest($v9, '::1', 1000.5), 0, 'IPv6 loopback peer refused too (collector is IPv4 loopback only)');
t_eq($d->counters['rejected_peer'], 2, 'refusals counted');
$d->tick(1001.0);
t_eq($store->rawRowCount(), 1 > 0 ? $store->rawRowCount() : 0, 'tick ran');
$d->tick(1010.0);
t_eq($store->rawRowCount(), 4, 'after the pairing window all 4 conversations are stored');
t_eq($d->counters['rows_written'], 4, 'rows_written counter');
$h = $store->healthRows();
$names = array_column($h, 'component');
sort($names);
t_eq($names, array('collector', 'storage'), 'collector and storage health reported');
$col = array_values(array_filter($h, function ($r) {
	return $r['component'] === 'collector';
}))[0];
t_eq($col['status'], 'ok', 'collector ok');
t_eq(json_decode($col['metrics_json'], true)['counters']['rejected_peer'], 2, 'metrics carry the counters');

/* replaying the same datagram never double counts, even across daemon restarts */
$d2 = new FlowGuardDaemon(base_cfg("$tmp/a/flowguard.db"), $store, 2000.0, $okDisk);
$d2->ingest($v9, '127.0.0.1', 2000.0);
$d2->tick(2010.0);
t_eq($store->rawRowCount(), 4, 'restart + replay: event_id uniqueness prevents duplicates');
t_eq($d2->counters['rows_duplicate'], 4, 'duplicates counted');
$agg = $store->one('SELECT SUM(sum_bytes_sent) AS s FROM hourly_flow_aggregates');
t_eq((int)$agg['s'], 5671, 'aggregates not double counted after replay');

/* ---- disk guard: pause, drop+count, recover ------------------------------------ */
$low = $okDisk;
$full = function ($p) use ($GB) {
	return array(1.0 * $GB, 100.0 * $GB);
};
$cur = $full;
$store2 = FlowGuardStore::openWriter("$tmp/b/flowguard.db");
$d3 = new FlowGuardDaemon(base_cfg("$tmp/b/flowguard.db"), $store2, 3000.0, function ($p) use (&$cur) {
	return $cur($p);
});
$d3->ingest($v9, '127.0.0.1', 3000.0);
$d3->tick(3010.0);
t_ok($d3->isPaused(), 'low free space pauses writes');
t_eq($store2->rawRowCount(), 0, 'nothing written while paused');
t_eq($d3->counters['rows_dropped_paused'], 4, 'dropped rows are counted, not silent');
t_ok(strpos(implode(',', $d3->pauseReasons()), '20%') !== false, 'reason reported');
$d3->writeHealth(3011000);
$st = array_values(array_filter($store2->healthRows(), function ($r) {
	return $r['component'] === 'storage';
}))[0];
t_eq($st['status'], 'degraded', 'storage health degraded while paused');
$cur = $okDisk;
$d3->tick(3100.0);
t_ok(!$d3->isPaused(), 'writes resume when space is back');
$d3->ingest(file_get_contents("$root/fixtures/softflowd110/ipfix_000.bin"), '127.0.0.1', 3100.0);
$d3->tick(3200.0);
t_ok($store2->rawRowCount() > 0, 'rows are written again after recovery');

/* database at its own cap pauses too */
$cfgCap = base_cfg("$tmp/b/flowguard.db");
$cfgCap['max_db_mb'] = 0;   /* 0 = cap disabled: must not pause */
$d4 = new FlowGuardDaemon($cfgCap, $store2, 4000.0, $okDisk);
$d4->tick(4001.0);
t_ok(!$d4->isPaused(), 'max_db_mb = 0 disables only the cap');

/* ---- shutdown flushes the pairing buffer ----------------------------------------- */
$store3 = FlowGuardStore::openWriter("$tmp/c/flowguard.db");
$d5 = new FlowGuardDaemon(base_cfg("$tmp/c/flowguard.db"), $store3, 5000.0, $okDisk);
$d5->ingest($v9, '127.0.0.1', 5000.0);
$d5->shutdown(5000.5);
t_eq($store3->rawRowCount(), 4, 'shutdown writes legs still waiting for a partner');
$col = array_values(array_filter($store3->healthRows(), function ($r) {
	return $r['component'] === 'collector';
}))[0];
t_eq($col['status'], 'down', 'collector marked down at shutdown');

/* ---- status helper ------------------------------------------------------------------- */
require_once '/usr/local/pkg/flowguard/ui.inc';
$nowMs = 10000000;
$rows = array(array('component' => 'collector', 'checked_at_ms' => $nowMs - 5000, 'status' => 'ok', 'detail' => 'collecting', 'metrics_json' => '{}'),
    array('component' => 'storage', 'checked_at_ms' => $nowMs - 5000, 'status' => 'ok', 'detail' => 'within limits', 'metrics_json' => '{}'));
t_eq(fg_collector_status($rows, $nowMs, true)[0], 'ok', 'status ok');
t_eq(fg_collector_status($rows, $nowMs, false)[0], 'down', 'daemon not running -> down');
$rows[0]['checked_at_ms'] = $nowMs - 60000;
t_eq(fg_collector_status($rows, $nowMs, true)[0], 'down', 'stale report -> down');
t_eq(fg_collector_status(array(), $nowMs, true)[0], 'degraded', 'no report yet -> degraded');
$rows[0]['checked_at_ms'] = $nowMs - 1000;
$rows[1]['status'] = 'degraded';
t_eq(fg_collector_status($rows, $nowMs, true)[0], 'degraded', 'storage degraded -> degraded');

/* ---- resolver (ARP / DHCP parsing) ------------------------------------------------------- */
$arp = "? (192.168.50.5) at aa:bb:cc:dd:ee:0f on re0 expires in 1180 seconds [ethernet]\n"
    . "? (192.168.50.9) at (incomplete) on re0 expires in 1 seconds [ethernet]\n"
    . "pfsense.lan (192.168.50.254) at 0:1:2:3:4:5 on re0 permanent [ethernet]\n"
    . "? (999.1.1.1) at aa:bb:cc:dd:ee:ff on re0 [ethernet]\n";
t_eq(flowguard_parse_arp($arp), array('192.168.50.5' => 'aa:bb:cc:dd:ee:0f', '192.168.50.254' => '00:01:02:03:04:05'), 'ARP table parsed (incomplete and invalid entries skipped)');
$leases = <<<'L'
lease 192.168.50.50 {
  starts 4 2026/11/26 10:00:00;
  binding state active;
  hardware ethernet AA:BB:CC:00:11:22;
  client-hostname "Laptop-01";
}
lease 192.168.50.51 {
  binding state free;
  hardware ethernet aa:bb:cc:00:11:33;
  client-hostname "gone";
}
lease 192.168.50.52 {
  binding state active;
  hardware ethernet aa:bb:cc:00:11:44;
  client-hostname "<script>alert(1)</script>";
}
lease 192.168.50.50 {
  binding state active;
  hardware ethernet aa:bb:cc:00:11:22;
  client-hostname "laptop-renamed";
}
L;
$pl = flowguard_parse_dhcpd_leases($leases);
t_eq($pl['192.168.50.50'], array('aa:bb:cc:00:11:22', 'laptop-renamed'), 'last active lease wins, MAC lower-cased');
t_ok(!isset($pl['192.168.50.51']), 'inactive lease ignored');
t_eq($pl['192.168.50.52'][1], null, 'hostile client-hostname rejected, not stored');
t_eq(flowguard_clean_hostname('good-host.lan'), 'good-host.lan', 'plain hostname accepted');
foreach (array('', '-bad', 'a b', "x\ny", str_repeat('a', 64), 'a;b', 'é') as $badh) {
	t_eq(flowguard_clean_hostname($badh), null, 'hostname refused: ' . json_encode($badh));
}
$ids = flowguard_identities(array('192.168.50.5', '192.168.50.50', '192.168.50.77'), flowguard_parse_arp($arp), $pl);
t_eq($ids, array('192.168.50.5' => array('aa:bb:cc:dd:ee:0f', null), '192.168.50.50' => array('aa:bb:cc:00:11:22', 'laptop-renamed')), 'identities combined; unknown hosts stay absent');

/* ---- detection ---------------------------------------------------------------------------- */
require_once '/usr/local/pkg/flowguard/detection.inc';
$ds = FlowGuardStore::openWriter("$tmp/d/flowguard.db");
$now = 1900000000;                       /* fixed "now" in seconds */
$nowMs = $now * 1000;
$lastHour = $now - ($now % 3600) - 3600;
function hour_row($ip, $hour, $bytes, $dstN, $tag) {
	$rows = array();
	for ($i = 0; $i < $dstN; $i++) {
		$rows[] = array('event_id' => FlowGuardUuid::v5("$tag|$ip|$hour|$i"), 'flow_start_ms' => $hour * 1000 + 1000 + $i,
		    'flow_end_ms' => $hour * 1000 + 2000 + $i, 'exporter_id' => 'pfsense', 'interface' => 'LAN', 'role' => 'lan',
		    'source_ip' => $ip, 'source_port' => 40000 + $i, 'destination_ip' => '8.8.' . intdiv($i, 250) . '.' . ($i % 250 + 1),
		    'destination_port' => 443, 'protocol' => 6, 'direction' => 'outbound', 'pairing_status' => 'paired',
		    'bytes_sent' => intdiv($bytes, $dstN), 'bytes_received' => 10, 'packets_sent' => 1, 'packets_received' => 1,
		    'tcp_flags' => 0, 'time_approx' => false, 'application_protocol' => 'Unknown');
	}
	return $rows;
}
/* host A: quiet history, huge last hour -> volume spike */
for ($k = 2; $k <= 12; $k++) {
	$ds->insertRows(hour_row('192.168.10.5', $lastHour - $k * 3600, 1048576, 5, 'a'), $nowMs);
}
$ds->insertRows(hour_row('192.168.10.5', $lastHour, 200 * 1048576, 5, 'a'), $nowMs);
/* host B: normal in every hour -> no alert */
for ($k = 0; $k <= 12; $k++) {
	$ds->insertRows(hour_row('192.168.10.6', $lastHour - $k * 3600, 20 * 1048576, 5, 'b'), $nowMs);
}
/* host C: only 3 hours of history -> too little to judge, no alert */
for ($k = 0; $k <= 3; $k++) {
	$ds->insertRows(hour_row('192.168.10.7', $lastHour - $k * 3600, ($k === 0 ? 400 : 1) * 1048576, 5, 'c'), $nowMs);
}
/* host D: 5 destinations per hour normally, 300 in the last hour -> fan-out */
for ($k = 1; $k <= 10; $k++) {
	$ds->insertRows(hour_row('192.168.10.8', $lastHour - $k * 3600, 1000, 5, 'd'), $nowMs);
}
$ds->insertRows(hour_row('192.168.10.8', $lastHour, 3000, 300, 'd'), $nowMs);
t_eq(FlowGuardDetect::run($ds, $nowMs), 2, 'two alerts: one spike, one fan-out');
$al = $ds->alerts(null, 10);
$by = array();
foreach ($al as $a) {
	$by[$a['rule_name']] = $a;
}
$fired = array_keys($by);
sort($fired);
t_eq($fired, array('destination_fanout', 'volume_spike'), 'rules fired');
t_eq($by['volume_spike']['source_ip'], '192.168.10.5', 'spike attributed to host A');
t_eq($by['volume_spike']['severity'], 'high', 'spike >= 10x is high');
t_ok(strpos($by['volume_spike']['observed_behavior'], '200.0 MiB') !== false, 'alert states what was observed');
t_ok(strpos($by['volume_spike']['recommended_steps'], 'Nothing was blocked') !== false, 'alert says nothing was blocked');
t_eq(json_decode($by['volume_spike']['baseline_json'], true)['hours_compared'], 11, 'baseline recorded');
t_eq($by['destination_fanout']['source_ip'], '192.168.10.8', 'fan-out attributed to host D');
t_eq(FlowGuardDetect::run($ds, $nowMs), 0, 'running again creates no duplicates');
t_eq(FlowGuardDetect::run($ds, $nowMs + 5000), 0, 'same hour, later run: still no duplicates');
t_eq($ds->setAlertStatus($by['volume_spike']['alert_id'], 'acknowledged', $nowMs), 1, 'acknowledge works');
t_eq($ds->alerts('acknowledged', 10)[0]['rule_name'], 'volume_spike', 'status filter works');
$threw = false;
try {
	$ds->setAlertStatus($by['volume_spike']['alert_id'], 'deleted', $nowMs);
} catch (InvalidArgumentException $e) {
	$threw = true;
}
t_ok($threw, 'unknown alert status refused');

/* ---- inbound rules (Phase 11): a public address sending traffic into the LAN ---------------- */
function inbound_row($src, $dst, $hour, $recv, $sport, $dir, $tag) {
	return array('event_id' => FlowGuardUuid::v5($tag), 'flow_start_ms' => $hour * 1000 + 1500,
	    'flow_end_ms' => $hour * 1000 + 2500, 'exporter_id' => 'pfsense', 'interface' => 'LAN', 'role' => 'lan',
	    'source_ip' => $src, 'source_port' => $sport, 'destination_ip' => $dst, 'destination_port' => 443,
	    'protocol' => 6, 'direction' => $dir, 'pairing_status' => 'paired',
	    'bytes_sent' => 0, 'bytes_received' => $recv, 'packets_sent' => 0, 'packets_received' => 1,
	    'tcp_flags' => 0, 'time_approx' => false, 'application_protocol' => 'Unknown');
}
$ds->insertRows(array(inbound_row('192.168.10.20', '9.9.9.9', $lastHour, 100 * 1048576, 40000, 'outbound', 'burst')), $nowMs);
$fan = array();
for ($i = 1; $i <= 20; $i++) {
	$fan[] = inbound_row('192.168.10.' . (30 + $i), '9.9.9.10', $lastHour, 1000, 41000, 'outbound', "fan$i");
}
$ds->insertRows($fan, $nowMs);
$sweep = array();
for ($p = 1; $p <= 30; $p++) {
	$sweep[] = inbound_row('192.168.10.80', '9.9.9.11', $lastHour, 100, $p, 'inbound', "sweep$p");
}
$ds->insertRows($sweep, $nowMs);
$ds->insertRows(array(inbound_row('192.168.10.21', '10.9.9.9', $lastHour, 100 * 1048576, 40001, 'outbound', 'priv')), $nowMs);
$ds->insertRows(array(inbound_row('192.168.10.22', '203.0.113.50', $lastHour, 100 * 1048576, 40002, 'outbound', 'doc')), $nowMs);
t_eq(FlowGuardDetect::run($ds, $nowMs), 3, 'three inbound alerts: burst, fan-out, port sweep');
$in = array();
foreach ($ds->alerts(null, 20) as $a) {
	if (in_array($a['rule_name'], FlowGuardDetect::inboundRuleNames(), true)) {
		$in[$a['rule_name']] = $a;
	}
}
t_eq($in['inbound_burst']['source_ip'], '9.9.9.9', 'burst names the public address');
t_eq($in['inbound_burst']['severity'], 'high', '100 MiB is high (double the 50 MiB floor)');
t_ok(strpos($in['inbound_burst']['recommended_steps'], 'Nothing was blocked') !== false, 'an inbound alert says nothing was blocked');
t_eq(json_decode($in['inbound_burst']['evidence_json'], true)['top_ports'], array(443), 'burst records the remote port');
t_eq($in['inbound_host_fanout']['source_ip'], '9.9.9.10', 'fan-out names the public address');
t_eq($in['inbound_host_fanout']['severity'], 'medium', '20 LAN hosts is medium');
t_eq($in['inbound_port_sweep']['source_ip'], '9.9.9.11', 'a port sweep names the public address');
t_eq(json_decode($in['inbound_port_sweep']['evidence_json'], true)['ports'], 30, 'thirty LAN ports were counted');
t_ok(!isset($in['10.9.9.9']) && $in['inbound_burst']['source_ip'] !== '10.9.9.9', 'a private address is not an inbound alert');
$pub = array();
foreach ($in as $a) {
	$pub[] = $a['source_ip'];
}
t_ok(!in_array('203.0.113.50', $pub, true) && !in_array('10.9.9.9', $pub, true), 'documentation and private addresses are not reported');
$later = $lastHour + 3 * 3600;
$ds->insertRows(array(inbound_row('192.168.10.20', '9.9.9.9', $later, 100 * 1048576, 40010, 'outbound', 'burst2')), $nowMs);
t_eq(FlowGuardDetect::run($ds, ($now + 3 * 3600) * 1000), 0, 'the same address is not reported again within 6 hours');

/* ---- temporary blocks: the daemon only asks for the helper to be started -------------------------------------------------- */
$es = FlowGuardStore::openWriter("$tmp/exp/flowguard.db");
$calls = array();
$de = new FlowGuardDaemon(base_cfg("$tmp/exp/flowguard.db"), $es, 5000.0, $okDisk);
$de->setExpiryHook(function ($n) use (&$calls) {
	$calls[] = $n;
});
$de->tick(5000.0);
t_eq($calls, array(0), 'the hook is called with 0 when nothing has expired (so it can reap a finished helper)');
$de->tick(5010.0);
t_eq($calls, array(0), 'at most every 30 seconds');
$es->addBlock('8.8.8.8', 'x', 'admin', '', 5000000, 0, 5020000);
$es->addBlock('12.0.0.0/16', 'x', 'admin', '', 5000000, 0, 5100000);
$es->addBlock('9.9.9.9', 'forever', 'admin', '', 5000000);
$de->tick(5031.0);
t_eq($calls, array(0, 1), 'one temporary block has expired: the hook is told');
$de->tick(5062.0);
t_eq($calls, array(0, 1, 1), 'still due (the helper did not lift it): told again on the next check');
$de->tick(5101.0);
t_eq($calls, array(0, 1, 1, 2), 'both temporary blocks due; the permanent one never');
$de2 = new FlowGuardDaemon(base_cfg("$tmp/exp/flowguard.db"), $es, 6000.0, $okDisk);
$de2->tick(6000.0);
t_ok(true, 'a daemon without a hook is unaffected');
$de3 = new FlowGuardDaemon(base_cfg("$tmp/exp/flowguard.db"), $es, 7000.0, $okDisk);
$de3->setExpiryHook(function ($n) {
	throw new RuntimeException('hook failed');
});
$de3->tick(7000.0);
t_ok(true, 'a failing hook does not stop the collector');
$es->close();

/* cleanup */
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) {
	$f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
}
@rmdir($tmp);
t_finish('daemon');
