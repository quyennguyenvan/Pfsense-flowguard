<?php
/*
 * Storage tests (embedded SQLite, ADR-021/022): schema, permissions, idempotent
 * inserts, aggregates, atomicity, retention, size cap, read-only access, SQL
 * injection resistance, audit-log append-only discipline.
 */
require_once __DIR__ . '/lib.php';
require_once '/usr/local/pkg/flowguard/engine.inc';
require_once '/usr/local/pkg/flowguard/storage.inc';

$root = dirname(__DIR__);
$v9 = file_get_contents("$root/fixtures/softflowd110/v9_000.bin");
$tmp = sys_get_temp_dir() . '/fgstore_' . getmypid();
@mkdir($tmp, 0755, true);
$dbfile = "$tmp/data/flowguard.db";

function engine_rows($role, $iface, array $local, $data) {
	$e = new FlowGuardEngine(array('exporter_id' => 'pfsense', 'lan_networks' => array('192.168.10.0/24'),
	    'default_view' => array('interface' => $iface, 'role' => $role, 'local_addresses' => $local)));
	$e->handleDatagram($data, 1.0);
	return $e->flushReady(100.0);
}
function row($over = array()) {
	$base = array('event_id' => FlowGuardUuid::v5(uniqid('', true)), 'flow_start_ms' => 1700000000000,
	    'flow_end_ms' => 1700000005000, 'exporter_id' => 'pfsense', 'interface' => 'LAN', 'role' => 'lan',
	    'source_ip' => '192.168.10.5', 'source_port' => 40000, 'destination_ip' => '8.8.8.8',
	    'destination_port' => 53, 'protocol' => 17, 'direction' => 'outbound', 'pairing_status' => 'paired',
	    'bytes_sent' => 100, 'bytes_received' => 300, 'packets_sent' => 1, 'packets_received' => 2,
	    'tcp_flags' => 0, 'time_approx' => false, 'application_protocol' => 'Unknown');
	return array_merge($base, $over);
}

/* ---- creation, permissions, pragmas ------------------------------------- */
$s = FlowGuardStore::openWriter($dbfile);
t_eq(decoct(fileperms(dirname($dbfile)) & 0777), '700', 'data directory is 0700');
t_eq(decoct(fileperms($dbfile) & 0777), '600', 'database file is 0600');
$raw = $s->raw();
t_eq(strtolower($raw->querySingle('PRAGMA journal_mode')), 'wal', 'WAL mode');
t_eq((int)$raw->querySingle('PRAGMA auto_vacuum'), 2, 'auto_vacuum = INCREMENTAL');
t_eq((int)$raw->querySingle("SELECT value FROM schema_meta WHERE key='schema_version'"), 3, 'schema version 3');
$tables = array();
foreach ($s->all("SELECT name FROM sqlite_master WHERE type='table'") as $r) {
	$tables[] = $r['name'];
}
foreach (array('schema_meta', 'network_flows', 'hourly_flow_aggregates', 'daily_destination_aggregates',
    'interface_hourly_aggregates', 'host_inventory', 'destination_intelligence', 'security_alerts',
    'audit_log', 'system_health', 'blocked_ips') as $t) {
	t_ok(in_array($t, $tables, true), "table $t exists");
}
$s2 = FlowGuardStore::openWriter($dbfile);   /* re-open is idempotent */
$s2->close();
t_eq((int)$raw->querySingle("SELECT value FROM schema_meta WHERE key='schema_version'"), 3, 'schema version stays 3 after re-open');

/* ---- schema 1 database (written by 0.2.0) is upgraded by the short writer, version never lowered ---- */
$oldFile = "$tmp/old/flowguard.db";
$old = FlowGuardStore::openWriter($oldFile);
$old->raw()->exec('DROP TABLE blocked_ips');
$old->raw()->exec("UPDATE schema_meta SET value='1' WHERE key='schema_version'");
$old->close();
$sw = FlowGuardStore::openShortWriter($oldFile);
t_ok($sw !== null, 'short writer opens a 0.2.0 database');
t_eq($sw->activeBlocks(), array(), 'no block table yet: no active blocks, no error');
$sw->ensureBlockSchema();
t_ok($sw->addBlock('8.8.4.4', 'test', 'admin', '10.0.0.2', 1700000000000), 'block recorded after the table was created');
$sw->close();
$rd = FlowGuardStore::openReader($oldFile);
t_eq(array_keys($rd->activeBlocks()), array('8.8.4.4'), 'reader sees the active block');
$rd->close();

/* ---- schema 2 database (written by 0.3.0, with blocks in it) is upgraded in place: nothing is lost ---- */
$v2File = "$tmp/v2/flowguard.db";
$v2 = FlowGuardStore::openWriter($v2File);
$v2->raw()->exec('DROP TABLE blocked_ips');
$v2->raw()->exec("CREATE TABLE blocked_ips (
	id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('active','removed')),
	reason TEXT NOT NULL DEFAULT '', blocked_at_ms INTEGER NOT NULL, blocked_by TEXT NOT NULL, blocked_from TEXT NOT NULL DEFAULT '',
	removed_at_ms INTEGER, removed_by TEXT, removal_reason TEXT, states_killed INTEGER NOT NULL DEFAULT 0)");
$v2->raw()->exec("CREATE UNIQUE INDEX uq_blocked_active ON blocked_ips (ip) WHERE state = 'active'");
$v2->raw()->exec("INSERT INTO blocked_ips (ip, state, reason, blocked_at_ms, blocked_by, blocked_from) VALUES ('8.8.4.4', 'active', 'old block', 1700000000000, 'admin', '10.0.0.2')");
$v2->raw()->exec("INSERT INTO blocked_ips (ip, state, reason, blocked_at_ms, blocked_by, blocked_from, removed_at_ms, removed_by) VALUES ('1.0.0.1', 'removed', 'older', 1690000000000, 'admin', '10.0.0.2', 1690000100000, 'admin')");
$v2->raw()->exec("UPDATE schema_meta SET value='2' WHERE key='schema_version'");
$v2->close();
$sw = FlowGuardStore::openShortWriter($v2File);
t_eq(array_keys($sw->activeBlocks()), array('8.8.4.4'), '0.3.0 database: the web/short writer still reads the old blocks before the upgrade');
t_eq($sw->activeBlocks()['8.8.4.4']['expires_at_ms'], null, '... as permanent blocks (no expiry column yet)');
t_eq($sw->expiredBlocks(1900000000000), array(), '... and reports nothing expired');
$sw->ensureBlockSchema();
t_ok($sw->addBlock('9.9.9.9', 'temporary', 'admin', '10.0.0.2', 1700000500000, 0, 1700003600000), 'a temporary block can be added after the upgrade');
$sw->close();
$up = FlowGuardStore::openWriter($v2File);   /* the collector starts: schema 3 */
t_eq((int)$up->raw()->querySingle("SELECT value FROM schema_meta WHERE key='schema_version'"), 3, '0.3.0 database: schema version raised to 3');
$act = $up->activeBlocks();
$ips = array_keys($act);
sort($ips);
t_eq($ips, array('8.8.4.4', '9.9.9.9'), '0.3.0 database: the old block and the new one are both active');
t_eq(array($act['8.8.4.4']['expires_at_ms'], (int)$act['9.9.9.9']['expires_at_ms']), array(null, 1700003600000), 'old block stays permanent, new one expires');
t_eq($up->expiredBlocks(1700003600001), array('9.9.9.9'), 'only the temporary block expires');
t_eq((int)$up->raw()->querySingle("SELECT COUNT(*) FROM blocked_ips WHERE state='removed'"), 1, '0.3.0 database: the history row survived');
$up->close();

/* ---- block records and registry intelligence ---------------------------------------------------- */
t_ok($s->addBlock('1.1.1.1', 'scan', 'admin', '10.0.0.2', 1700000000000), 'addBlock new');
t_ok(!$s->addBlock('1.1.1.1', 'again', 'admin', '10.0.0.2', 1700000001000), 'addBlock twice: refused (one active row per address)');
t_eq(array_keys($s->activeBlocks()), array('1.1.1.1'), 'one active block');
t_eq($s->removeBlock('1.1.1.1', 'admin', 'ok now', 1700000002000), 1, 'removeBlock changes one row');
t_eq($s->removeBlock('1.1.1.1', 'admin', 'ok now', 1700000003000), 0, 'removeBlock on an inactive address changes nothing');
t_eq($s->activeBlocks(), array(), 'no active block after removal');
t_ok($s->addBlock('1.1.1.1', 'again', 'admin', '10.0.0.2', 1700000004000), 'an address can be blocked again after removal');
$hist = $s->blockHistory(10);
t_eq(count($hist), 1, 'history keeps the removed row');
t_eq($hist[0]['removal_reason'], 'ok now', 'history keeps why');
$s->removeBlock('1.1.1.1', 'admin', 'x', 1700000005000);
t_eq(count($s->blockHistory(10)), 2, 'history has both removed rows');
try {
	$s->raw()->exec("INSERT INTO blocked_ips (ip, state, blocked_at_ms, blocked_by) VALUES ('2.2.2.2','bogus',1,'x')");
	t_ok(false, 'bad block state is refused');
} catch (Throwable $e) {
	t_ok(true, 'bad block state is refused');
}
$now = 1700000000000;
$s->saveRdap('93.184.216.34', array('status' => 'ok', 'registry' => 'ARIN', 'country' => 'US', 'network_range' => '93.184.216.0/24',
    'organization' => 'Edgecast', 'abuse_contact' => 'abuse@example.net', 'name' => 'EDGECAST', 'handle' => 'NET-1', 'region' => 'CA', 'server' => 'rdap.arin.net'), $now);
$s->saveRdap('5.5.5.5', array('status' => 'error', 'message' => 'x'), $now);
$m = $s->intelligenceMap(array('93.184.216.34', '5.5.5.5', '6.6.6.6'), $now + 1000);
t_eq($m['93.184.216.34']['rdap']['country'], 'US', 'RDAP country cached');
t_eq($m['93.184.216.34']['rdap']['organization'], 'Edgecast', 'RDAP organisation cached');
t_eq(json_decode($m['93.184.216.34']['rdap']['payload_json'], true)['region'], 'CA', 'RDAP region kept in the payload');
t_eq($m['5.5.5.5']['rdap']['status'], 'error', 'a failed lookup is cached briefly');
t_ok(!isset($m['6.6.6.6']), 'unknown address has no intelligence');
$m2 = $s->intelligenceMap(array('93.184.216.34', '5.5.5.5'), $now + 2 * 3600000);
t_ok(isset($m2['93.184.216.34']) && !isset($m2['5.5.5.5']), 'errors expire after 1 h, answers last 30 days');
$m3 = $s->intelligenceMap(array('93.184.216.34'), $now + 31 * 86400000);
t_ok(!isset($m3['93.184.216.34']), 'answers expire after 30 days');
$s->saveRdap('93.184.216.34', array('status' => 'unavailable', 'message' => 'none'), $now + 5);
t_eq($s->intelligenceMap(array('93.184.216.34'), $now + 10)['93.184.216.34']['rdap']['status'], 'unavailable', 'a newer answer replaces the older');

/* ---- real fixture end to end -------------------------------------------- */
$rows = engine_rows('lan', 'LAN', array(), $v9);
list($ins, $dup) = $s->insertRows($rows, 1700000000000);
t_eq(array($ins, $dup), array(4, 0), 'fixture: 4 conversation rows inserted');
$tot = $s->one('SELECT SUM(bytes_sent) AS s, SUM(bytes_received) AS r, COUNT(*) AS n FROM network_flows');
t_eq(array((int)$tot['s'], (int)$tot['r'], (int)$tot['n']), array(5671, 33576, 4), 'raw totals equal ground truth');
$h = $s->one('SELECT SUM(sum_bytes_sent) AS s, SUM(sum_bytes_received) AS r, SUM(flow_count) AS n FROM hourly_flow_aggregates');
t_eq(array((int)$h['s'], (int)$h['r'], (int)$h['n']), array(5671, 33576, 4), 'hourly aggregate equals raw');
$d = $s->one('SELECT SUM(sum_bytes_sent) AS s, SUM(sum_bytes_received) AS r FROM daily_destination_aggregates');
t_eq(array((int)$d['s'], (int)$d['r']), array(5671, 33576), 'daily aggregate equals raw');
$hosts = $s->all('SELECT source_ip, total_flows FROM host_inventory ORDER BY source_ip');
t_eq(count($hosts), 3, 'three LAN hosts in inventory');

/* replay: nothing inserted, nothing double counted */
list($ins, $dup) = $s->insertRows($rows, 1700000001000);
t_eq(array($ins, $dup), array(0, 4), 'replayed rows ignored');
$h2 = $s->one('SELECT SUM(sum_bytes_sent) AS s, SUM(flow_count) AS n FROM hourly_flow_aggregates');
t_eq(array((int)$h2['s'], (int)$h2['n']), array(5671, 4), 'aggregates unchanged after replay');

/* WAN observation: stored, shown per interface, NEVER summed into host totals */
$wanRows = engine_rows('wan', 'WAN_FPT', array('203.0.113.2'), $v9);
$s->insertRows($wanRows, 1700000002000);
$h3 = $s->one('SELECT SUM(sum_bytes_sent) AS s, SUM(flow_count) AS n FROM hourly_flow_aggregates');
t_eq(array((int)$h3['s'], (int)$h3['n']), array(5671, 4), 'WAN rows do not change LAN host totals');
$ifs = $s->interfaceTotals(0);
$byIf = array();
foreach ($ifs as $r) {
	$byIf[$r['iface']] = $r;
}
t_ok(isset($byIf['LAN']) && isset($byIf['WAN_FPT']), 'both observation points reported separately');

/* lan_to_lan is stored but not a client total */
$s->insertRows(array(row(array('direction' => 'lan_to_lan', 'destination_ip' => '192.168.10.9',
    'bytes_sent' => 999999))), 1700000003000);
$h4 = $s->one('SELECT SUM(sum_bytes_sent) AS s FROM hourly_flow_aggregates');
t_eq((int)$h4['s'], 5671, 'lan_to_lan excluded from host totals');

/* application hint is a port hint, not proof */
$r = $s->one("SELECT application_hint FROM network_flows WHERE destination_port = 443 LIMIT 1");
t_eq($r['application_hint'], 'HTTPS', 'port 443/tcp hint');
t_eq(FlowGuardStore::portHint(6, 54321), 'Unknown', 'unknown port stays Unknown');

/* ---- atomicity: one bad row rolls the whole batch back ------------------ */
$before = (int)$s->raw()->querySingle('SELECT COUNT(*) FROM network_flows');
$threw = false;
try {
	$s->insertRows(array(row(array('source_ip' => '192.168.10.201')), row(array('direction' => 'sideways'))), 1700000004000);
} catch (Throwable $e) {
	$threw = true;
}
t_ok($threw, 'invalid row raises');
t_eq((int)$s->raw()->querySingle('SELECT COUNT(*) FROM network_flows'), $before, 'failed batch left nothing behind');
$s->insertRows(array(row(array('source_ip' => '192.168.10.200'))), 1700000005000);
t_eq((int)$s->raw()->querySingle('SELECT COUNT(*) FROM network_flows'), $before + 1, 'writer usable after rollback');

/* ---- read-only reader ---------------------------------------------------- */
$rd = FlowGuardStore::openReader($dbfile);
t_ok($rd !== null, 'reader opens');
$sum = $rd->summary(0);
t_ok((int)$sum['flows'] >= 4, 'reader sees committed data');
$threw = false;
try {
	$rd->insertRows(array(row()), 1);
} catch (LogicException $e) {
	$threw = true;
}
t_ok($threw, 'reader refuses to insert');
$threw = false;
try {
	$rd->raw()->exec('DELETE FROM network_flows');
} catch (Throwable $e) {
	$threw = true;
}
t_ok($threw, 'SQLite itself refuses writes on the reader connection');
t_eq(FlowGuardStore::openReader("$tmp/nope.db"), null, 'missing database -> null, no file created');
t_ok(!file_exists("$tmp/nope.db"), 'reader never creates a database');

/* ---- queries ---------------------------------------------------------------*/
$top = $rd->topHosts(0, 10);
t_eq($top[0]['ip'], '192.168.10.5', 'top host = 192.168.10.5');
t_eq((int)$top[0]['sent'], 2445 + 2700, 'top host sent');
t_eq((int)$top[0]['recv'], 28800 + 4700, 'top host received');
$dst = $rd->topDestinations(0, 10);
t_ok(count($dst) >= 3, 'top destinations listed');
t_eq($dst[0]['ip'], '203.0.113.10', 'top destination');
$lastRaw = $rd->raw()->querySingle("SELECT MAX(last_seen_ms) FROM hourly_flow_aggregates WHERE destination_ip = '203.0.113.10'");
t_eq((int)$dst[0]['last_ms'], (int)$lastRaw, 'top destination carries its last connect time');
$hd = $rd->hostDestinations('192.168.10.5', 0, 10);
t_eq((int)$hd[0]['port'], 443, 'host destination port');
$dh = $rd->destinationHosts('203.0.113.10', 0, 10);
t_eq($dh[0]['ip'], '192.168.10.5', 'destination hosts');

/* ---- SQL injection resistance ----------------------------------------------- */
$evil = "x' OR '1'='1";
t_eq(count($rd->flows(array('src' => $evil), 'time', true, 50, 0)), 0, 'injection in src matches nothing');
t_eq(count($rd->flows(array('src' => "'; DROP TABLE network_flows; --"), 'time', true, 50, 0)), 0, 'drop attempt harmless');
$all = $rd->flows(array(), 'bytes; DROP TABLE network_flows', true, 5000, -5);
t_ok(count($all) > 0 && count($all) <= 500, 'bad sort key falls back, limit clamped to 500');
t_ok((int)$s->raw()->querySingle('SELECT COUNT(*) FROM network_flows') > 0, 'table still exists');
$f = $rd->flows(array('src' => '192.168.10.5', 'port' => '443', 'proto' => '6', 'iface' => 'LAN'), 'bytes', true, 10, 0);
t_eq(count($f), 2, 'filters combine (src, port, proto, interface)');
t_ok($f[0]['bytes_sent'] + $f[0]['bytes_received'] >= $f[1]['bytes_sent'] + $f[1]['bytes_received'], 'sorted by bytes desc');
$rd->close();

/* ---- retention ------------------------------------------------------------- */
$now = 1700000000000;
$day = 86400000;
$s->insertRows(array(
    row(array('flow_start_ms' => $now - 40 * $day, 'flow_end_ms' => $now - 40 * $day + 1000, 'source_port' => 1)),
    row(array('flow_start_ms' => $now - 2 * $day, 'flow_end_ms' => $now - 2 * $day + 1000, 'source_port' => 2)),
    row(array('flow_start_ms' => $now - 400 * $day, 'flow_end_ms' => $now - 400 * $day + 1000, 'source_port' => 3)),
    row(array('flow_start_ms' => $now - 200 * $day, 'flow_end_ms' => $now - 200 * $day + 1000, 'source_port' => 4)),
), $now);
$m = $s->maintain($now, array('raw_days' => 7, 'hourly_days' => 90, 'daily_days' => 365, 'max_db_mb' => 500));
t_ok($m['raw_pruned'] >= 3, 'raw rows older than 7 days pruned (' . $m['raw_pruned'] . ')');
t_eq((int)$s->raw()->querySingle("SELECT COUNT(*) FROM network_flows WHERE flow_start_ms < " . ($now - 7 * $day)), 0, 'no raw row older than 7 days');
t_eq((int)$s->raw()->querySingle("SELECT COUNT(*) FROM hourly_flow_aggregates WHERE hour_ts < " . (intdiv($now, 1000) - 90 * 86400)), 0, 'hourly kept for 90 days only');
t_eq((int)$s->raw()->querySingle("SELECT COUNT(*) FROM daily_destination_aggregates WHERE day_ts < " . (intdiv($now, 1000) - 365 * 86400)), 0, 'daily kept for 365 days only');
t_ok((int)$s->raw()->querySingle("SELECT COUNT(*) FROM daily_destination_aggregates WHERE day_ts < " . (intdiv($now, 1000) - 90 * 86400)) >= 1, 'daily rows between 90 and 365 days survive');

/* ---- hard size cap ---------------------------------------------------------- */
$capdb = "$tmp/cap/flowguard.db";
$c = FlowGuardStore::openWriter($capdb);
$batch = array();
for ($i = 0; $i < 12000; $i++) {
	$batch[] = row(array('event_id' => FlowGuardUuid::v5("cap$i"), 'flow_start_ms' => $now - ($i % 5000) * 1000,
	    'flow_end_ms' => $now - ($i % 5000) * 1000 + 500, 'source_port' => 10000 + $i,
	    'destination_ip' => '8.8.' . ($i % 200) . '.' . ($i % 250)));
}
foreach (array_chunk($batch, 2000) as $chunk) {
	$c->insertRows($chunk, $now);
}
clearstatcache();
$beforeSize = $c->sizeBytes();
t_ok($beforeSize > 1048576, 'cap test database is larger than 1 MB (' . $beforeSize . ')');
$m = $c->maintain($now, array('raw_days' => 30, 'hourly_days' => 90, 'daily_days' => 365, 'max_db_mb' => 1));
clearstatcache();
t_ok($m['size_pruned'] > 0, 'size cap pruned raw rows (' . $m['size_pruned'] . ')');
t_ok($c->sizeBytes() <= 1048576, 'database is within max_db_mb after maintenance (' . $c->sizeBytes() . ')');
t_ok($c->rawRowCount() < 12000, 'oldest raw rows removed');
t_ok((int)$c->raw()->querySingle('SELECT COUNT(*) FROM hourly_flow_aggregates') > 0, 'aggregates survive raw pruning');
$c->close();

/* ---- disk policy truth table -------------------------------------------------- */
$GB = 1073741824;
t_eq(FlowGuardStore::diskPolicy(10 * $GB, 20 * $GB, 100, 500, false)['pause'], false, 'plenty of space: write');
t_eq(FlowGuardStore::diskPolicy(1 * $GB, 20 * $GB, 100, 500, false)['pause'], true, 'below 20%: pause');
t_eq(FlowGuardStore::diskPolicy(400 * 1048576, 1000 * $GB, 100, 500, false)['pause'], true, 'below 512 MB: pause');
t_eq(FlowGuardStore::diskPolicy(200 * 1048576, 1000 * 1048576, 100, 50, true)['pause'], false, 'RAM disk 200/1000 MB free = 20%: write');
t_eq(FlowGuardStore::diskPolicy(100 * 1048576, 1000 * 1048576, 100, 50, true)['pause'], true, 'RAM disk below 128 MB: pause');
t_eq(FlowGuardStore::diskPolicy(10 * $GB, 20 * $GB, 600 * 1048576, 500, false)['pause'], true, 'database at cap: pause');
t_eq(FlowGuardStore::diskPolicy(10 * $GB, 20 * $GB, 600 * 1048576, 0, false)['pause'], false, 'max_db_mb=0 disables the cap only');

/* ---- audit log: append-only discipline ----------------------------------------- */
$s->auditAppend(array('event_id' => FlowGuardUuid::v5('a1'), 'occurred_at_ms' => $now, 'actor' => 'admin',
    'actor_ip' => '10.0.0.2', 'action' => 'mode_change', 'mode' => 'readonly', 'reason' => 'test'));
$a = $s->auditRows(10);
t_eq(count($a), 1, 'audit entry stored');
t_eq($a[0]['firewall_result'], 'not_applicable', 'audit defaults');
$src = file_get_contents('/usr/local/pkg/flowguard/storage.inc');
t_ok(!preg_match('/UPDATE\s+audit_log|DELETE\s+FROM\s+audit_log|DROP\s+TABLE\s+audit_log/i', $src), 'storage code has no audit_log UPDATE/DELETE');
$m = $s->maintain($now + 400 * $day, array('raw_days' => 1, 'hourly_days' => 1, 'daily_days' => 1, 'max_db_mb' => 500));
t_eq(count($s->auditRows(10)), 1, 'audit_log survives every retention policy');

/* ---- health, identity ------------------------------------------------------------ */
$s->setHealth('collector', 'ok', 'fine', array('legs' => 5), $now);
$s->setHealth('collector', 'degraded', 'x', array('legs' => 6), $now + 1);
$hr = $s->healthRows();
t_eq(array(count($hr), $hr[0]['status']), array(1, 'degraded'), 'health upsert');
$s->insertRows(array(row(array('event_id' => FlowGuardUuid::v5('id1'), 'source_ip' => '192.168.10.77'))), $now);
$s->updateHostIdentity('192.168.10.77', 'aa:bb:cc:dd:ee:ff', 'laptop');
$s->updateHostIdentity('192.168.10.77', '', '');
$hr = $s->hostRow('192.168.10.77');
t_eq(array($hr['mac_address'], $hr['hostname']), array('aa:bb:cc:dd:ee:ff', 'laptop'), 'identity stored and not erased by empty values');

$s->close();

/* cleanup */
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) {
	$f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
}
@rmdir($tmp);
t_finish('storage');
