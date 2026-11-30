<?php
/*
 * burnin_probe.php - one sample of FlowGuard's own health, as CSV fields, for burnin_monitor.sh.
 * Reads the database READ-ONLY. Prints:
 *   collector_status,rows_written,write_errors,rows_dropped_paused,pending_legs,memory_bytes,storage_paused,datagrams,health_age_s
 * Prints "NA,NA,..." if the database or the health rows are not there (the monitor keeps going).
 *   php burnin_probe.php /var/db/flowguard/flowguard.db
 * Part of FlowGuard (pfSense package) staging tools. Changes nothing.
 */
if (PHP_SAPI !== 'cli') {
	exit(1);
}
$na = 'NA,NA,NA,NA,NA,NA,NA,NA,NA';
$path = isset($argv[1]) ? $argv[1] : '/var/db/flowguard/flowguard.db';
if (!is_file($path) || !class_exists('SQLite3')) {
	echo $na, "\n";
	exit(0);
}
try {
	$db = new SQLite3($path, SQLITE3_OPEN_READONLY);
	$db->busyTimeout(3000);
	$rows = array();
	$r = $db->query("SELECT component, status, metrics_json, checked_at_ms FROM system_health WHERE component IN ('collector', 'storage')");
	while ($r && ($x = $r->fetchArray(SQLITE3_ASSOC))) {
		$rows[$x['component']] = array($x['status'], json_decode($x['metrics_json'], true), (int)$x['checked_at_ms']);
	}
	$db->close();
} catch (Throwable $e) {
	echo $na, "\n";
	exit(0);
}
if (!isset($rows['collector'])) {
	echo $na, "\n";
	exit(0);
}
list($status, $m, $checkedMs) = $rows['collector'];
$c = is_array($m) && isset($m['counters']) && is_array($m['counters']) ? $m['counters'] : array();
$n = function ($k) use ($c) {
	return isset($c[$k]) ? (int)$c[$k] : 'NA';
};
$paused = isset($rows['storage'][1]['paused']) ? ($rows['storage'][1]['paused'] ? 1 : 0) : 'NA';
echo implode(',', array(preg_replace('/[^a-z]/', '', (string)$status), $n('rows_written'), $n('write_errors'), $n('rows_dropped_paused'),
    is_array($m) && isset($m['pending_legs']) ? (int)$m['pending_legs'] : 'NA',
    is_array($m) && isset($m['memory_bytes']) ? (int)$m['memory_bytes'] : 'NA', $paused, $n('datagrams'), max(0, (int)(time() - $checkedMs / 1000)))), "\n";
