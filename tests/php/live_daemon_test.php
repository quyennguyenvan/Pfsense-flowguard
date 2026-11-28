<?php
/*
 * Live test: starts flowguardd.php as a real process, sends it real softflowd
 * datagrams and synthetic IPFIX over a real UDP socket on 127.0.0.1, and checks
 * the SQLite database it writes. Also checks refusal of bad configuration and of
 * a second instance. Synthetic datagrams prove the engine's index attribution
 * logic; whether softflowd on pfSense really sets the interface index as
 * documented is staging test T12.
 */
require_once __DIR__ . '/lib.php';
require_once '/usr/local/pkg/flowguard/settings.inc';
require_once '/usr/local/pkg/flowguard/engine.inc';
require_once '/usr/local/pkg/flowguard/storage.inc';

$root = dirname(__DIR__);
$v9 = file_get_contents("$root/fixtures/softflowd110/v9_000.bin");
$tmp = sys_get_temp_dir() . '/fglive_' . getmypid();
@mkdir($tmp, 0700, true);
$port = 18055;

$cfg = array(
	'exporter_id' => 'pfsense', 'listen_host' => '127.0.0.1', 'listen_port' => $port,
	'lan_networks' => array('192.168.10.0/24'),
	'views' => array(1 => array('interface' => 'LAN', 'role' => 'lan', 'local_addresses' => array()),
	    2 => array('interface' => 'WAN_FPT', 'role' => 'wan', 'local_addresses' => array('203.0.113.2'))),
	'pairing_window_s' => 1.0, 'pair_tolerance_s' => 60.0, 'dedupe_ttl_s' => 600.0, 'dedupe_max_entries' => 1000,
	'max_pending_legs' => 1000, 'raw_days' => 7, 'hourly_days' => 90, 'daily_days' => 365, 'max_db_mb' => 100,
	'ram_disk' => false, 'db_file' => "$tmp/data/flowguard.db",
);
file_put_contents("$tmp/runtime.json", json_encode($cfg));
file_put_contents("$tmp/bad.json", '{"listen_port": 80}');

function start_daemon($conf) {
	$p = proc_open(array('php', '/usr/local/libexec/flowguardd.php', "--config=$conf"),
	    array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes);
	stream_set_blocking($pipes[2], false);
	return array($p, $pipes);
}
function wait_for($fn, $secs) {
	$end = microtime(true) + $secs;
	while (microtime(true) < $end) {
		if ($fn()) {
			return true;
		}
		usleep(100000);
	}
	return false;
}
function send_udp($port, $data) {
	$s = stream_socket_client("udp://127.0.0.1:$port", $e, $es, 2);
	fwrite($s, $data);
	fclose($s);
}
function ipfix_flows(array $flows, $exportSec, $withTemplate) {
	/* fields: src4 dst4 sport dport proto bytes pkts first last input_if */
	$tpl = pack('nn', 256, 10) . pack('nn', 8, 4) . pack('nn', 12, 4) . pack('nn', 7, 2) . pack('nn', 11, 2)
	    . pack('nn', 4, 1) . pack('nn', 1, 4) . pack('nn', 2, 4) . pack('nn', 152, 8) . pack('nn', 153, 8) . pack('nn', 10, 4);
	$sets = $withTemplate ? pack('nn', 2, 4 + strlen($tpl)) . $tpl : '';
	$data = '';
	foreach ($flows as $f) {
		$data .= inet_pton($f[0]) . inet_pton($f[1]) . pack('nn', $f[2], $f[3]) . chr($f[4]) . pack('NN', $f[5], $f[6])
		    . pack('J', $f[7]) . pack('J', $f[8]) . pack('N', $f[9]);
	}
	$sets .= pack('nn', 256, 4 + strlen($data)) . $data;
	return pack('nnNNN', 10, 16 + strlen($sets), $exportSec, 0, 1) . $sets;
}

/* ---- refuses to start without a valid configuration ---------------------------- */
list($p, $pipes) = start_daemon("$tmp/bad.json");
$st = null;
wait_for(function () use ($p, &$st) {
	$s = proc_get_status($p);
	if (!$s['running']) {
		$st = $s['exitcode'];
		return true;
	}
	return false;
}, 5);
t_eq($st, 2, 'invalid runtime configuration -> exit code 2');
proc_close($p);
list($p, $pipes) = start_daemon("$tmp/does-not-exist.json");
wait_for(function () use ($p, &$st) {
	$s = proc_get_status($p);
	if (!$s['running']) {
		$st = $s['exitcode'];
		return true;
	}
	return false;
}, 5);
t_eq($st, 2, 'missing runtime configuration -> exit code 2');
proc_close($p);

/* ---- real run ------------------------------------------------------------------------ */
list($proc, $pipes) = start_daemon("$tmp/runtime.json");
$up = wait_for(function () use ($proc, $tmp) {
	return is_file("$tmp/data/flowguard.db") && proc_get_status($proc)['running'];
}, 8);
t_ok($up, 'daemon started and created its database');
usleep(500000);
t_eq(decoct(fileperms("$tmp/data") & 0777), '700', 'live: data directory 0700');
t_eq(decoct(fileperms("$tmp/data/flowguard.db") & 0777), '600', 'live: database 0600');

/* a second instance cannot bind the same port */
list($p2, $pp2) = start_daemon("$tmp/runtime.json");
$st2 = null;
wait_for(function () use ($p2, &$st2) {
	$s = proc_get_status($p2);
	if (!$s['running']) {
		$st2 = $s['exitcode'];
		return true;
	}
	return false;
}, 8);
t_eq($st2, 4, 'second instance on the same port exits with code 4');
proc_close($p2);

/* real softflowd v9 datagram carries input_if=0: refused as unmapped, never guessed */
send_udp($port, $v9);
/* synthetic IPFIX with real interface indexes: LAN (1) sees client traffic, WAN (2) sees the NATed side */
$t0 = time() - 30;
$flows = array(
	array('192.168.10.5', '8.8.8.8', 40000, 443, 6, 1000, 5, $t0 * 1000, $t0 * 1000 + 500, 1),
	array('8.8.8.8', '192.168.10.5', 443, 40000, 6, 9000, 8, $t0 * 1000 + 10, $t0 * 1000 + 510, 1),
	array('203.0.113.2', '8.8.8.8', 61000, 443, 6, 1000, 5, $t0 * 1000, $t0 * 1000 + 500, 2),
	array('8.8.8.8', '203.0.113.2', 443, 61000, 6, 9000, 8, $t0 * 1000 + 10, $t0 * 1000 + 510, 2),
	array('192.168.10.5', '8.8.8.8', 40009, 443, 6, 77, 1, $t0 * 1000, $t0 * 1000 + 5, 9),
);
send_udp($port, ipfix_flows($flows, time(), true));
send_udp($port, "\x00\x09garbage");
send_udp($port, ipfix_flows($flows, time(), false));   /* replay */

$db = "$tmp/data/flowguard.db";
$ok = wait_for(function () use ($db) {
	$r = FlowGuardStore::openReader($db);
	if ($r === null) {
		return false;
	}
	$n = $r->raw()->querySingle('SELECT COUNT(*) FROM network_flows');
	$r->close();
	return $n >= 2;
}, 12);
t_ok($ok, 'rows reached the database through the real socket');
sleep(2);
$r = FlowGuardStore::openReader($db);
$rows = $r->all('SELECT observation_interface AS i, observation_role AS role, direction, pairing_status AS pair, bytes_sent AS s, bytes_received AS rcv, source_ip AS sip, destination_ip AS dip FROM network_flows ORDER BY observation_interface');
t_eq(count($rows), 2, 'exactly 2 conversations: LAN paired and WAN paired (replay and unmapped index added nothing)');
$byIf = array();
foreach ($rows as $x) {
	$byIf[$x['i']] = $x;
}
t_eq($byIf['LAN']['sip'] . '>' . $byIf['LAN']['dip'] . ' ' . $byIf['LAN']['s'] . '/' . $byIf['LAN']['rcv'] . ' ' . $byIf['LAN']['pair'],
    '192.168.10.5>8.8.8.8 1000/9000 paired', 'index 1 attributed to LAN, client -> remote orientation');
t_eq($byIf['WAN_FPT']['sip'] . ' ' . $byIf['WAN_FPT']['role'] . ' ' . $byIf['WAN_FPT']['pair'], '203.0.113.2 wan paired', 'index 2 attributed to WAN_FPT using its local address');
$h = $r->one('SELECT SUM(sum_bytes_sent) AS s, SUM(sum_bytes_received) AS rcv, SUM(flow_count) AS n FROM hourly_flow_aggregates');
t_eq(array((int)$h['s'], (int)$h['rcv'], (int)$h['n']), array(1000, 9000, 1), 'host totals come from the LAN observation only (WAN not added)');
/* the daemon writes health every 10 s: wait for a write that includes our datagrams */
$health = array();
for ($i = 0; $i < 30; $i++) {
	$health = array();
	foreach ($r->healthRows() as $x) {
		$health[$x['component']] = $x;
	}
	$mm = isset($health['collector']) ? json_decode($health['collector']['metrics_json'], true) : null;
	if ($mm && !empty($mm['counters']['unmapped_ifindex'])) {
		break;
	}
	sleep(1);
}
t_ok(isset($health['collector']) && $health['collector']['status'] !== 'down', 'collector reports health');
$m = json_decode($health['collector']['metrics_json'], true);
t_ok($m['counters']['unmapped_ifindex'] >= 7, 'unmapped interface indexes counted (' . $m['counters']['unmapped_ifindex'] . ')');
t_ok($m['counters']['decode_errors'] >= 1, 'garbage datagram counted as decode error');
t_ok($m['counters']['duplicate_legs'] >= 4, 'replayed datagram counted as duplicates');
$r->close();

/* ---- graceful stop ------------------------------------------------------------------------ */
if (function_exists('posix_kill') && extension_loaded('pcntl')) {
	$pid = proc_get_status($proc)['pid'];
	posix_kill($pid, SIGTERM);
	$gone = wait_for(function () use ($proc) {
		return !proc_get_status($proc)['running'];
	}, 8);
	t_ok($gone, 'SIGTERM stops the daemon');
	$r = FlowGuardStore::openReader($db);
	$col = array_values(array_filter($r->healthRows(), function ($x) {
		return $x['component'] === 'collector';
	}))[0];
	t_eq($col['status'], 'down', 'graceful stop recorded in the database');
	$r->close();
} else {
	fwrite(STDERR, "SKIPPED: pcntl/posix not available in this PHP: graceful SIGTERM not tested\n");
	proc_terminate($proc);
}
proc_close($proc);

foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) {
	$f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
}
@rmdir($tmp);
t_finish('live daemon');
