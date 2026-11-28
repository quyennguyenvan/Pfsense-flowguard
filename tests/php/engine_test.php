<?php
/*
 * Engine tests: address classification, NetFlow v9/IPFIX decoding, normalizing,
 * de-duplication and pairing. Expected values are NOT written by hand: they come
 * from tests/fixtures/php_oracle.json, produced by running the Revision 1.0
 * Python implementation on the same real softflowd datagrams
 * (generator: retired Revision 1.0 Python reference, not included in this repository). Equal output proves the port, offline.
 */
require_once __DIR__ . '/lib.php';
require_once '/usr/local/pkg/flowguard/engine.inc';

$root = dirname(__DIR__);
$oracle = json_decode(file_get_contents("$root/fixtures/php_oracle.json"), true);
$fix = "$root/fixtures/softflowd110";
$v9 = file_get_contents("$fix/v9_000.bin");
$ipfix = file_get_contents("$fix/ipfix_000.bin");

function ks(array $a) {
	ksort($a);
	return $a;
}

/* ---- address parsing / classification vs Python ---------------------- */
foreach ($oracle['addresses'] as $a) {
	$packed = FlowGuardNet::parse($a['text']);
	$label = 'addr ' . var_export($a['text'], true);
	if ($a['canonical'] === null) {
		t_ok($packed === null, "$label rejected");
		continue;
	}
	t_ok($packed !== null, "$label accepted");
	if ($packed === null) {
		continue;
	}
	t_eq(FlowGuardNet::text($packed), $a['canonical'], "$label canonical");
	t_eq(FlowGuardNet::classify($packed), $a['class'], "$label class");
}
t_ok(FlowGuardNet::isBlockable('public') && !FlowGuardNet::isBlockable('private')
    && !FlowGuardNet::isBlockable('cgnat') && !FlowGuardNet::isBlockable('documentation')
    && FlowGuardNet::isBlockable('documentation', true), 'blockable classes');
$lan = array(FlowGuardNet::parseCidr('192.168.10.0/24'));
t_ok(FlowGuardNet::inAny(FlowGuardNet::parse('192.168.10.255'), $lan), 'cidr edge in');
t_ok(!FlowGuardNet::inAny(FlowGuardNet::parse('192.168.11.0'), $lan), 'cidr edge out');
t_ok(!FlowGuardNet::inAny(FlowGuardNet::parse('::1'), $lan), 'v6 not in v4 net');
t_eq(FlowGuardNet::parseCidr('10.0.0.0/33'), null, 'bad prefix length');
t_eq(FlowGuardNet::parseCidr('10.0.0.0/08'), null, 'leading zero prefix refused');
$odd = FlowGuardNet::parseCidr('10.1.2.3/13');
t_ok($odd !== null && FlowGuardNet::inAny(FlowGuardNet::parse('10.7.255.255'), array($odd)), 'non-octet prefix in');
t_ok(!FlowGuardNet::inAny(FlowGuardNet::parse('10.8.0.0'), array($odd)), 'non-octet prefix out');

/* ---- UUIDv5 equals Python's uuid.uuid5 -------------------------------- */
t_eq(FlowGuardUuid::v5('x'), '6122544b-6279-527d-b86e-91d41c700cce', 'uuid5 equals Python uuid.uuid5');
t_eq(FlowGuardUuid::v5('lan|LAN|192.168.10.5:1>8.8.8.8:2/6|1|2|3|4'), '79927034-45fb-544b-80ee-e7d0c7c27906', 'uuid5 (leg-id shaped input)');
t_ok((bool)preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/', FlowGuardUuid::v5('x')), 'uuid5 shape');

/* ---- decoder vs Python ------------------------------------------------- */
foreach (array('v9_000.bin' => $v9, 'ipfix_000.bin' => $ipfix) as $name => $bytes) {
	$d = new FlowGuardNetflowDecoder();
	$recs = $d->decode($bytes, 'x');
	$want = $oracle['decoded'][$name];
	t_eq(count($recs), count($want), "$name record count");
	foreach ($want as $i => $w) {
		t_eq(ks($recs[$i]), ks($w), "$name record $i identical to Python");
	}
	foreach ($oracle['decoded']["$name.stats"] as $k => $v) {
		t_eq($d->stats[$k], $v, "$name stats $k");
	}
}

/* ---- hostile / malformed input never warns or throws anything else ---- */
$bad = array(
	'', "\x00", "\x00\x09", "\x00\x09garbage", "\x00\x0a\x00\x10", "\xff\xff" . str_repeat("\x00", 40),
	substr($v9, 0, 19), substr($v9, 0, 25), substr($v9, 0, strlen($v9) - 3), substr($ipfix, 0, 20),
	substr($ipfix, 0, strlen($ipfix) - 1), str_repeat("\x00\x09", 50),
);
$d = new FlowGuardNetflowDecoder();
$thrown = 0;
set_error_handler(function ($no, $str) {
	t_ok(false, 'PHP warning during decode', $str);
	return true;
});
foreach ($bad as $i => $b) {
	try {
		$d->decode($b, 'x');
	} catch (FlowGuardDecodeError $e) {
		$thrown++;
	}
}
t_ok($thrown >= 10, 'malformed datagrams rejected (' . $thrown . ')');
/* fuzz: flip bytes of the real datagrams; only FlowGuardDecodeError is allowed */
mt_srand(12345);
$escaped = 0;
for ($i = 0; $i < 600; $i++) {
	$src = ($i % 2) ? $v9 : $ipfix;
	$buf = $src;
	for ($k = 0; $k < 1 + ($i % 4); $k++) {
		$buf[mt_rand(0, strlen($buf) - 1)] = chr(mt_rand(0, 255));
	}
	if ($i % 5 === 0) {
		$buf = substr($buf, 0, mt_rand(0, strlen($buf)));
	}
	try {
		$d2 = new FlowGuardNetflowDecoder();
		$d2->decode($buf, 'f');
	} catch (FlowGuardDecodeError $e) {
		/* expected */
	} catch (Throwable $e) {
		$escaped++;
		fwrite(STDERR, 'ESCAPED: ' . get_class($e) . ' ' . $e->getMessage() . "\n");
	}
}
t_eq($escaped, 0, 'fuzz: no exception other than FlowGuardDecodeError escapes');
restore_error_handler();

/* template flood is capped */
$d = new FlowGuardNetflowDecoder();
$over = 0;
for ($tid = 256; $tid < 256 + 600; $tid++) {
	$set = pack('nn', $tid, 1) . pack('nn', 1, 4);
	$pkt = pack('nnNNNN', 9, 1, 0, 1700000000, 0, 1) . pack('nn', 0, 4 + strlen($set)) . $set;
	try {
		$d->decode($pkt, 'flood');
	} catch (FlowGuardDecodeError $e) {
		$over++;
	}
}
t_eq($over, 600 - 512, 'template limit per exporter (512)');

/* ---- engine pipeline vs Python ----------------------------------------- */
function view_cfg($role, $iface, array $local = array()) {
	return array('interface' => $iface, 'role' => $role, 'local_addresses' => $local);
}
function run_engine(array $cfg, $data, $now) {
	$e = new FlowGuardEngine($cfg);
	$n = $e->handleDatagram($data, $now);
	$rows = array_merge($e->flushReady($now + 1), $e->flushReady($now + 100));
	usort($rows, function ($a, $b) {
		return strcmp($a['event_id'], $b['event_id']);
	});
	return array($n, $rows, $e);
}
$base = array('exporter_id' => 'lan', 'lan_networks' => array('192.168.10.0/24'),
    'default_view' => view_cfg('lan', 'LAN'));
$wan = array('exporter_id' => 'wan_fpt', 'lan_networks' => array('192.168.10.0/24'),
    'default_view' => view_cfg('wan', 'WAN_FPT', array('203.0.113.2')));
foreach (array('v9_lan' => array($base, $v9), 'ipfix_lan' => array($base, $ipfix),
    'v9_wan_other' => array($wan, $v9)) as $name => $c) {
	list($n, $rows, $e) = run_engine($c[0], $c[1], 1000.0);
	$want = $oracle['pipelines'][$name];
	t_eq($n, $want['accepted'], "$name accepted");
	t_eq(count($rows), count($want['rows']), "$name row count");
	foreach ($want['rows'] as $i => $w) {
		$g = isset($rows[$i]) ? $rows[$i] : array();
		t_eq(ks($g), ks($w), "$name row $i identical to Python");
	}
	t_eq($e->pairedCount, $want['paired'], "$name paired");
	t_eq($e->singleCount, $want['single'], "$name single");
	foreach ($want['counters'] as $k => $v) {
		t_eq($e->counters[$k], $v, "$name counter $k");
	}
}

/* ---- the invariants stated in the specification ------------------------ */
list($n, $rows) = run_engine($base, $v9, 1000.0);
$sent = $recv = 0;
foreach ($rows as $r) {
	$sent += $r['bytes_sent'];
	$recv += $r['bytes_received'];
}
t_eq($sent, 2445 + 2700 + 450 + 76, 'bytes_sent = client->remote total (ground truth)');
t_eq($recv, 28800 + 4700 + 76, 'bytes_received = remote->client total (ground truth)');
$paired = array_filter($rows, function ($r) {
	return $r['pairing_status'] === 'paired';
});
t_eq(count($paired), 3, 'three conversations paired');

/* replay is fully deduplicated */
$e = new FlowGuardEngine($base);
t_eq($e->handleDatagram($v9, 1.0), 7, 'first datagram: 7 legs');
t_eq($e->handleDatagram($v9, 2.0), 0, 'replayed datagram: 0 legs');
t_eq($e->counters['duplicate_legs'], 7, 'replay counted as duplicates');
t_eq($oracle['replay']['duplicate_legs'], 7, 'oracle agrees on replay');

/* dedupe window expires: same leg accepted again after the TTL */
$e = new FlowGuardEngine(array_merge($base, array('dedupe_ttl_s' => 10.0)));
$e->handleDatagram($v9, 1.0);
t_eq($e->handleDatagram($v9, 500.0), 7, 'dedupe entries expire after TTL');

/* ---- ifindex attribution (ADR-020) -------------------------------------- */
$multi = array('exporter_id' => 'pfsense', 'lan_networks' => array('192.168.10.0/24'),
    'views' => array(1 => view_cfg('lan', 'LAN'), 2 => view_cfg('wan', 'WAN_FPT', array('203.0.113.2'))));
$e = new FlowGuardEngine($multi);
t_eq($e->handleDatagram($v9, 1.0), 0, 'fixture has input_if=0: not attributed to any interface');
t_eq($e->counters['unmapped_ifindex'], 7, 'unmapped ifindex counted (7)');
$e = new FlowGuardEngine(array('exporter_id' => 'pfsense', 'lan_networks' => array('192.168.10.0/24')));
t_eq($e->handleDatagram($v9, 1.0), 0, 'no mapping at all: nothing attributed');

/* ---- pairing edge cases ------------------------------------------------- */
/* drive the pairing through the public API with synthetic IPFIX packets */
function ipfix_packet(array $flows, $exportSec, $withTemplate = true) {
	$tpl = pack('nn', 256, 9) . pack('nn', 8, 4) . pack('nn', 12, 4) . pack('nn', 7, 2) . pack('nn', 11, 2)
	    . pack('nn', 4, 1) . pack('nn', 1, 4) . pack('nn', 2, 4) . pack('nn', 152, 8) . pack('nn', 153, 8);
	$sets = '';
	if ($withTemplate) {
		$sets .= pack('nn', 2, 4 + strlen($tpl)) . $tpl;
	}
	$data = '';
	foreach ($flows as $f) {
		$data .= inet_pton($f[0]) . inet_pton($f[1]) . pack('nn', $f[2], $f[3]) . chr($f[4])
		    . pack('NN', $f[5], $f[6]) . pack('J', $f[7]) . pack('J', $f[8]);
	}
	$sets .= pack('nn', 256, 4 + strlen($data)) . $data;
	return pack('nnNNN', 10, 16 + strlen($sets), $exportSec, 0, 1) . $sets;
}
$t0 = 1700000000;
$cfg = array_merge($base, array('pairing_window_s' => 5.0, 'pair_tolerance_s' => 60.0));

$e = new FlowGuardEngine($cfg);
$pkt = ipfix_packet(array(
    array('192.168.10.5', '8.8.8.8', 40000, 53, 17, 100, 1, $t0 * 1000, $t0 * 1000 + 50),
    array('8.8.8.8', '192.168.10.5', 53, 40000, 17, 300, 1, $t0 * 1000 + 20, $t0 * 1000 + 60),
), $t0 + 1);
t_eq($e->handleDatagram($pkt, 10.0), 2, 'synthetic IPFIX: 2 legs');
$rows = $e->flushReady(10.5);
t_eq(count($rows), 1, 'both directions pair at once');
t_eq($rows[0]['pairing_status'], 'paired', 'paired status');
t_eq(array($rows[0]['bytes_sent'], $rows[0]['bytes_received']), array(100, 300), 'sent=c2r, received=r2c');
t_eq($rows[0]['flow_start_ms'], $t0 * 1000, 'pair start = earliest');
t_eq($rows[0]['flow_end_ms'], $t0 * 1000 + 60, 'pair end = latest');
t_eq($rows[0]['direction'], 'outbound', 'initiator = client (started first)');

$e = new FlowGuardEngine($cfg);
$e->handleDatagram(ipfix_packet(array(
    array('192.168.10.5', '8.8.8.8', 40001, 53, 17, 100, 1, $t0 * 1000, $t0 * 1000 + 50)), $t0 + 1), 10.0);
t_eq(count($e->flushReady(12.0)), 0, 'lonely leg waits inside the window');
$rows = $e->flushReady(15.1);
t_eq(count($rows), 1, 'lonely leg emitted after the window');
t_eq(array($rows[0]['pairing_status'], $rows[0]['bytes_sent'], $rows[0]['bytes_received']),
    array('single_direction', 100, 0), 'missing direction is 0, never invented');
t_eq($e->pendingLegs(), 0, 'nothing pending afterwards');

/* same 5-tuple reused 5 minutes later must NOT pair with the old leg */
$e = new FlowGuardEngine($cfg);
$e->handleDatagram(ipfix_packet(array(
    array('192.168.10.5', '8.8.8.8', 40002, 53, 17, 100, 1, $t0 * 1000, $t0 * 1000 + 50)), $t0 + 1), 10.0);
$e->handleDatagram(ipfix_packet(array(
    array('8.8.8.8', '192.168.10.5', 53, 40002, 17, 300, 1, ($t0 + 300) * 1000, ($t0 + 300) * 1000 + 50)), $t0 + 301, false), 11.0);
$rows = array_merge($e->flushReady(11.0), $e->flushReady(100.0));
$sent = $recv = 0;
$single = 0;
foreach ($rows as $r) {
	$sent += $r['bytes_sent'];
	$recv += $r['bytes_received'];
	$single += ($r['pairing_status'] === 'single_direction') ? 1 : 0;
}
t_eq(array($sent, $recv, $single), array(100, 300, 2), 'port reuse: no cross-period pairing, totals intact');

/* LAN to LAN and unrelated traffic are not client traffic */
$e = new FlowGuardEngine($cfg);
$e->handleDatagram(ipfix_packet(array(
    array('192.168.10.5', '192.168.10.9', 1000, 445, 6, 10, 1, $t0 * 1000, $t0 * 1000 + 5),
    array('1.1.1.1', '8.8.8.8', 1000, 53, 17, 10, 1, $t0 * 1000, $t0 * 1000 + 5)), $t0 + 1), 1.0);
$rows = $e->flushReady(1.0);
$dirs = array_map(function ($r) {
	return $r['direction'];
}, $rows);
sort($dirs);
t_eq($dirs, array('lan_to_lan', 'other'), 'lan_to_lan and other are emitted immediately and labelled');

/* pending-leg memory is bounded */
$e = new FlowGuardEngine(array_merge($cfg, array('max_pending_legs' => 5)));
$flows = array();
for ($i = 0; $i < 20; $i++) {
	$flows[] = array('192.168.10.5', '8.8.8.8', 41000 + $i, 53, 17, 10, 1, $t0 * 1000, $t0 * 1000 + 5);
}
$e->handleDatagram(ipfix_packet($flows, $t0 + 1), 1.0);
t_ok($e->pendingLegs() <= 6, 'pending legs bounded (' . $e->pendingLegs() . ')');
$rows = $e->flushReady(1.0, true);
t_eq($e->pendingLegs(), 0, 'force flush empties the buffer');

/* IPv6 client */
$e = new FlowGuardEngine(array_merge($base, array('lan_networks' => array('192.168.10.0/24', 'fd00:1::/64'))));
$p6 = pack('nn', 256, 9) . pack('nn', 27, 16) . pack('nn', 28, 16) . pack('nn', 7, 2) . pack('nn', 11, 2)
    . pack('nn', 4, 1) . pack('nn', 1, 4) . pack('nn', 2, 4) . pack('nn', 152, 8) . pack('nn', 153, 8);
$d6 = inet_pton('fd00:1::5') . inet_pton('2606:4700:4700::1111') . pack('nn', 5000, 443) . chr(6)
    . pack('NN', 77, 1) . pack('J', $t0 * 1000) . pack('J', $t0 * 1000 + 5);
$sets = pack('nn', 2, 4 + strlen($p6)) . $p6 . pack('nn', 256, 4 + strlen($d6)) . $d6;
$pk6 = pack('nnNNN', 10, 16 + strlen($sets), $t0 + 1, 0, 1) . $sets;
t_eq($e->handleDatagram($pk6, 1.0), 1, 'IPv6 leg accepted');
$rows = $e->flushReady(1.0, true);
t_eq(array($rows[0]['source_ip'], $rows[0]['destination_ip'], $rows[0]['direction']),
    array('fd00:1::5', '2606:4700:4700::1111', 'outbound'), 'IPv6 client attribution');

t_finish('engine');
