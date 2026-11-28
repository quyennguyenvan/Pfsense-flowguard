<?php
/*
 * Tests of the staging/release tools (scripts/staging, scripts/release): the burn-in monitor and its report, and the
 * threshold-tuning helper. These tools run on the staging pfSense by the operator; here they are proven against
 * synthetic data. The shell monitor is exercised with a stand-in ps(1) because the test image has none; its real
 * behaviour on FreeBSD (ps/sysctl/df output) is part of the staging run itself.
 */
require_once __DIR__ . '/lib.php';
$repo = getenv('REPO') ?: dirname(__DIR__, 2);
$tmp = sys_get_temp_dir() . '/fgtools_' . getmypid();
@mkdir($tmp, 0700, true);
require_once "$repo/scripts/staging/burnin_report.php";
require_once "$repo/scripts/staging/tune_thresholds.php";

/* ------------------------------------------------------------- burn-in report: synthetic runs */
function fg_t_csv(array $over = array(), $hours = 24, $interval = 60) {
	$n = (int)($hours * 3600 / $interval) + 1;
	$lines = array(implode(',', FG_BURNIN_COLUMNS));
	for ($i = 0; $i < $n; $i++) {
		$row = array('epoch' => 1700000000 + $i * $interval, 'time_utc' => 'x', 'pid' => '4242', 'rss_kb' => 40000 + $i % 50,
		    'cpu_pct' => '1.5', 'load1' => '0.30', 'db_bytes' => 10485760 + $i * 1000, 'wal_bytes' => 0, 'disk_free_kb' => 5000000,
		    'collector_status' => 'ok', 'rows_written' => $i * 10, 'write_errors' => 0, 'rows_dropped_paused' => 0,
		    'pending_legs' => 5, 'memory_bytes' => 6291456, 'storage_paused' => 0, 'datagrams' => $i * 4, 'health_age_s' => 20);
		foreach ($over as $k => $f) {
			if (is_callable($f)) {
				$row[$k] = $f($i, $n);
			}
		}
		$lines[] = implode(',', $row);
	}
	return implode("\n", $lines) . "\n";
}
function fg_t_eval($csv, array $o = array()) {
	$rows = fg_burnin_parse($csv);
	return is_string($rows) ? $rows : fg_burnin_evaluate($rows, $o + array('interval' => 60, 'max_db_mb' => 500, 'min_hours' => 24));
}
function fg_t_level($r, $name) {
	foreach ($r['checks'] as $c) {
		if ($c[1] === $name) {
			return $c[0];
		}
	}
	return null;
}

$r = fg_t_eval(fg_t_csv());
t_eq($r['verdict'], 'PASS', 'a healthy 24 h run passes');
foreach (array('coverage', 'duration', 'alive', 'restarts', 'collecting', 'health fresh', 'write errors', 'status', 'memory', 'cpu', 'disk') as $c) {
	t_eq(fg_t_level($r, $c), 'PASS', "healthy run: $c");
}
t_eq(fg_t_level($r, 'database'), 'INFO', 'database growth is reported as information');

$r = fg_t_eval(fg_t_csv(array(), 10));
t_eq($r['verdict'], 'FAIL', 'a 10 hour run fails the 24 h duration criterion');
t_eq(fg_t_level($r, 'duration'), 'FAIL', '... on duration');
t_eq(fg_t_eval(fg_t_csv(array(), 10), array('min_hours' => 8))['verdict'], 'PASS', 'the minimum can be lowered for a trial run');

$r = fg_t_eval(fg_t_csv(array('pid' => function ($i, $n) { return $i < $n / 2 ? '4242' : '4300'; })));
t_eq(fg_t_level($r, 'restarts'), 'FAIL', 'a changed process id is a restart');
t_eq($r['verdict'], 'FAIL', 'a restart fails the run');

$r = fg_t_eval(fg_t_csv(array('write_errors' => function ($i, $n) { return $i > 100 ? 3 : 0; })));
t_eq(fg_t_level($r, 'write errors'), 'FAIL', 'write errors that increased fail the run');
$r = fg_t_eval(fg_t_csv(array('collector_status' => function ($i, $n) { return $i === 500 ? 'degraded' : 'ok'; })));
t_eq(fg_t_level($r, 'status'), 'FAIL', 'a single degraded sample fails the run');
$r = fg_t_eval(fg_t_csv(array('storage_paused' => function ($i, $n) { return $i === 700 ? '1' : '0'; })));
t_eq(fg_t_level($r, 'status'), 'FAIL', 'paused writes fail the run');
$r = fg_t_eval(fg_t_csv(array('rss_kb' => function ($i, $n) { return $i === 900 ? 120 * 1024 : 40000; })));
t_eq(fg_t_level($r, 'memory'), 'FAIL', 'a 120 MiB peak fails the memory limit');
$r = fg_t_eval(fg_t_csv(array('cpu_pct' => function ($i, $n) { return '15.0'; })));
t_eq(fg_t_level($r, 'cpu'), 'FAIL', 'an average CPU of 15% fails');
$r = fg_t_eval(fg_t_csv(array('cpu_pct' => function ($i, $n) { return $i % 10 === 0 ? '60.0' : '1.0'; })));
t_eq(fg_t_level($r, 'cpu'), 'PASS', 'a low average with short peaks passes the hard criterion');
t_eq(fg_t_level($r, 'cpu peaks'), 'WARN', '... but warns about the p95');
t_eq($r['verdict'], 'PASS with warnings', 'warnings do not fail the run');
$r = fg_t_eval(fg_t_csv(array('rss_kb' => function ($i, $n) { return 30000 + (int)($i / $n * 30000); })));
t_eq(fg_t_level($r, 'memory trend'), 'WARN', 'steady memory growth (about +100%) warns about a leak');
t_eq(fg_t_level($r, 'memory'), 'PASS', '... while staying under the hard limit');
$r = fg_t_eval(fg_t_csv(array('disk_free_kb' => function ($i, $n) { return $i === 10 ? 100 * 1024 : 5000000; })));
t_eq(fg_t_level($r, 'disk'), 'FAIL', 'free space below 200 MiB fails');
$r = fg_t_eval(fg_t_csv(array('rows_written' => function ($i, $n) { return 0; })));
t_eq(fg_t_level($r, 'collecting'), 'FAIL', 'no rows written at all fails ("alive but collecting nothing")');
$r = fg_t_eval(fg_t_csv(array('health_age_s' => function ($i, $n) { return $i === 300 ? 600 : 20; })));
t_eq(fg_t_level($r, 'health fresh'), 'FAIL', 'a stale health record while the daemon ran fails (hung daemon)');
$r = fg_t_eval(fg_t_csv(array('db_bytes' => function ($i, $n) { return 10485760 + $i * 200000; })));
t_eq(fg_t_level($r, 'database size'), 'WARN', 'a database growing past the cap warns');

/* missing samples (the monitor itself was stopped for a while) */
$lines = explode("\n", trim(fg_t_csv()));
$kept = array_merge(array($lines[0]), array_filter(array_slice($lines, 1), function ($l) {
	static $i = 0;
	return ++$i % 4 !== 0 && $i % 4 !== 1;
}));
t_eq(fg_t_level(fg_t_eval(implode("\n", $kept) . "\n"), 'coverage'), 'FAIL', 'half of the samples missing fails coverage');
/* a truncated last line (power loss) is skipped, not fatal */
$csv = fg_t_csv() . "1700099999,2024,42";
t_eq(fg_t_eval($csv)['verdict'], 'PASS', 'a truncated last line is ignored');
/* unusable files */
t_ok(is_string(fg_t_eval("epoch,foo\n1,2\n")), 'a foreign header is rejected');
t_ok(is_string(fg_t_eval(implode(',', FG_BURNIN_COLUMNS) . "\n")), 'a header only is rejected');
/* NA values from a daemon that was never up */
$r = fg_t_eval(fg_t_csv(array('pid' => function () { return 'NA'; }, 'rss_kb' => function () { return 'NA'; }, 'cpu_pct' => function () { return 'NA'; })));
t_eq($r['verdict'], 'FAIL', 'a daemon that was never running fails');
t_eq(fg_t_level($r, 'alive'), 'FAIL', '... on alive');

/* the command line: exit codes */
function fg_t_run(array $cmd, array $env = array()) {
	$p = proc_open($cmd, array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, $env + array('PATH' => getenv('PATH')));
	$out = stream_get_contents($pipes[1]);
	$err = stream_get_contents($pipes[2]);
	return array(proc_close($p), $out, $err);
}
file_put_contents("$tmp/good.csv", fg_t_csv());
file_put_contents("$tmp/bad.csv", fg_t_csv(array('write_errors' => function ($i) { return $i > 5 ? 1 : 0; })));
list($rc, $out) = fg_t_run(array('php', "$repo/scripts/staging/burnin_report.php", "$tmp/good.csv"));
t_eq($rc, 0, 'cli: exit 0 on PASS');
t_ok(strpos($out, 'VERDICT: PASS') !== false && strpos($out, 'does not replace the staging tests') !== false, 'cli: prints the verdict and the caveat');
list($rc, $out) = fg_t_run(array('php', "$repo/scripts/staging/burnin_report.php", "$tmp/bad.csv"));
t_eq($rc, 1, 'cli: exit 1 on FAIL');
t_ok(strpos($out, '[FAIL] write errors') !== false, 'cli: names the failed check');
list($rc, , $err) = fg_t_run(array('php', "$repo/scripts/staging/burnin_report.php", "$tmp/missing.csv"));
t_eq($rc, 2, 'cli: exit 2 for a missing file');
list($rc) = fg_t_run(array('php', "$repo/scripts/staging/burnin_report.php", "$tmp/good.csv", '--interval', 'abc'));
t_eq($rc, 2, 'cli: exit 2 for a bad option value');
list($rc) = fg_t_run(array('php', "$repo/scripts/staging/burnin_report.php", "$tmp/good.csv", '--bogus'));
t_eq($rc, 2, 'cli: exit 2 for an unknown option');

/* ------------------------------------------------------------- burn-in probe + monitor (shell) */
require_once '/usr/local/pkg/flowguard/storage.inc';
@mkdir("$tmp/db", 0700, true);
$st = FlowGuardStore::openWriter("$tmp/db/flowguard.db");
$nowMs = time() * 1000;
$st->setHealth('collector', 'ok', 'collecting', array('counters' => array('rows_written' => 321, 'write_errors' => 0, 'rows_dropped_paused' => 0, 'datagrams' => 99),
    'pending_legs' => 7, 'memory_bytes' => 4194304), $nowMs - 12000);
$st->setHealth('storage', 'ok', 'within limits', array('paused' => false), $nowMs);
$st->close();
list($rc, $out) = fg_t_run(array('php', "$repo/scripts/staging/burnin_probe.php", "$tmp/db/flowguard.db"));
$f = explode(',', trim($out));
t_eq($rc, 0, 'probe: exit 0');
t_eq(array_slice($f, 0, 8), array('ok', '321', '0', '0', '7', '4194304', '0', '99'), 'probe: reads the health counters');
t_ok((int)$f[8] >= 12 && (int)$f[8] <= 20, 'probe: reports the age of the health record', $out);
list($rc, $out) = fg_t_run(array('php', "$repo/scripts/staging/burnin_probe.php", "$tmp/none.db"));
t_eq(trim($out), 'NA,NA,NA,NA,NA,NA,NA,NA,NA', 'probe: NA fields when the database is missing');
$ro = new SQLite3("$tmp/db/flowguard.db", SQLITE3_OPEN_READONLY);
t_eq($ro->querySingle("SELECT COUNT(*) FROM system_health"), 2, 'probe left the database alone');
$ro->close();

/* argument checks */
$mon = "$repo/scripts/staging/burnin_monitor.sh";
list($rc) = fg_t_run(array('sh', $mon, '-d', 'x', '-o', "$tmp/m0"));
t_eq($rc, 2, 'monitor: non-numeric duration refused');
list($rc) = fg_t_run(array('sh', $mon, '-i', '2', '-o', "$tmp/m0"));
t_eq($rc, 2, 'monitor: interval under 5 s refused');
/* a real short run: SIGTERM after a few samples, still writes the CSV and the report */
file_put_contents("$tmp/pid", getmypid() . "\n");
$env = array('FG_PID_FILE' => "$tmp/pid", 'FG_DB' => "$tmp/db/flowguard.db", 'FG_PHP' => 'php', 'FG_DISK_PATH' => $tmp,
    'PATH' => __DIR__ . '/stubs/bin:' . getenv('PATH'));
$p = proc_open(array('sh', $mon, '-d', '5', '-i', '5', '-o', "$tmp/m1"), array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, $env);
sleep(13);
proc_terminate($p, 15);
$out = stream_get_contents($pipes[1]);
$err = stream_get_contents($pipes[2]);
proc_close($p);
$csv = is_file("$tmp/m1/burnin.csv") ? file("$tmp/m1/burnin.csv", FILE_IGNORE_NEW_LINES) : array();
t_ok(count($csv) >= 3, 'monitor: wrote the header and at least 2 samples', count($csv) . ' lines; ' . $err);
t_eq($csv[0] ?? '', implode(',', FG_BURNIN_COLUMNS), 'monitor: the header matches what the report expects');
$cells = isset($csv[1]) ? explode(',', $csv[1]) : array();
t_eq(count($cells), count(FG_BURNIN_COLUMNS), 'monitor: every sample has all columns');
t_eq(array($cells[2] ?? '', $cells[3] ?? '', $cells[4] ?? ''), array((string)getmypid(), '40960', '1.5'), 'monitor: pid, rss and cpu come from the pid file and ps');
t_eq($cells[9] ?? '', 'ok', 'monitor: the health fields are filled in');
t_ok(strpos($out, 'VERDICT:') !== false, 'monitor: the report is produced after an early stop');
t_ok(is_file("$tmp/m1/report.txt") && is_file("$tmp/m1/events.log"), 'monitor: report.txt and events.log exist');
t_eq(substr(sprintf('%o', fileperms("$tmp/m1")), -3), '700', 'monitor: the output directory is private');
list($rc, , $err) = fg_t_run(array('sh', $mon, '-d', '5', '-i', '5', '-o', "$tmp/m1"), $env);
t_eq($rc, 2, 'monitor: refuses to append to an earlier run');
/* a daemon that is not running: logged, NA fields */
file_put_contents("$tmp/pid", "999999\n");
$p = proc_open(array('sh', $mon, '-d', '1', '-i', '5', '-o', "$tmp/m2"), array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, $env);
sleep(7);
proc_terminate($p, 15);
stream_get_contents($pipes[1]);
stream_get_contents($pipes[2]);
proc_close($p);
$ev = is_file("$tmp/m2/events.log") ? file_get_contents("$tmp/m2/events.log") : '';
t_ok(strpos($ev, 'daemon pid 999999 is not running') !== false, 'monitor: a dead daemon is logged', $ev);
$csv2 = is_file("$tmp/m2/burnin.csv") ? file("$tmp/m2/burnin.csv", FILE_IGNORE_NEW_LINES) : array();
t_ok(isset($csv2[1]) && explode(',', $csv2[1])[2] === 'NA', 'monitor: pid is NA when the daemon is not running');

/* ------------------------------------------------------------- threshold tuning */
$H = 3600;
$t0 = time() - 11 * 86400;
$t0 -= $t0 % $H;
$by = array();
/* a quiet host: ~20 MiB and ~10 destinations every hour for 10 days, with one 400 MiB / 300 destination hour */
for ($h = 0; $h < 240; $h++) {
	$by['192.168.1.10'][$t0 + $h * $H] = array(20 * FG_TUNE_MIB, 10);
}
$by['192.168.1.10'][$t0 + 200 * $H] = array(400 * FG_TUNE_MIB, 300);
/* a noisy host: 300 MiB every hour: never a spike relative to itself */
for ($h = 0; $h < 240; $h++) {
	$by['192.168.1.20'][$t0 + $h * $H] = array(300 * FG_TUNE_MIB, 40);
}
/* a new host with only 3 hours: never judged (needs 6 hours of history) */
for ($h = 0; $h < 3; $h++) {
	$by['192.168.1.30'][$t0 + (230 + $h) * $H] = array(900 * FG_TUNE_MIB, 900);
}
$prep = fg_tune_prepare($by);
$hosts = array_unique(array_column($prep, 0));
sort($hosts);
t_eq($hosts, array('192.168.1.10', '192.168.1.20'), 'tuning: a host with less than 6 hours of history is never judged');
$ev = fg_tune_replay($prep, 50 * FG_TUNE_MIB, 5, 200, 5);
t_eq(count($ev['spike']), 1, 'tuning: exactly the one real spike fires the volume rule');
t_eq(array($ev['spike'][0][0], $ev['spike'][0][1]), array('192.168.1.10', $t0 + 200 * $H), 'tuning: ... attributed to the right host and hour');
t_eq(count($ev['fanout']), 1, 'tuning: exactly the one fan-out fires the destination rule');
t_eq(count(fg_tune_replay($prep, 500 * FG_TUNE_MIB, 5, 200, 5)['spike']), 0, 'tuning: a higher minimum silences it');
t_eq(count(fg_tune_replay($prep, 50 * FG_TUNE_MIB, 25, 200, 5)['spike']), 0, 'tuning: a higher factor silences it (400/20 = 20x)');
/* the replay equals the production rule on the same data: compare with FlowGuardDetect over a real store */
require_once '/usr/local/pkg/flowguard/detection.inc';
$ds = FlowGuardStore::openWriter("$tmp/db/detect.db");
$raw = new SQLite3("$tmp/db/detect.db");
$raw->busyTimeout(3000);
$last = $t0 + 200 * $H;
$nowMs2 = ($last + $H + 600) * 1000;
foreach ($by['192.168.1.10'] as $hts => $v) {
	if ($hts > $last || $hts < $last - 24 * $H) {
		continue;
	}
	for ($d = 0; $d < $v[1]; $d++) {
		$raw->exec(sprintf("INSERT INTO hourly_flow_aggregates (hour_ts, source_ip, destination_ip, protocol, destination_port, flow_count, sum_bytes_sent,
			sum_bytes_received, sum_packets_sent, sum_packets_received, first_seen_ms, last_seen_ms) VALUES (%d, '192.168.1.10', '8.8.%d.%d', 6, 443, 1, %d, 0, 1, 0, 0, 0)",
		    $hts, intdiv($d, 250), $d % 250 + 1, intdiv($v[0], $v[1])));
	}
}
t_eq(FlowGuardDetect::run($ds, $nowMs2), 2, 'tuning: the production rules fire on the same synthetic hour (both rules)');
$raw->close();
$ds->close();

$days = fg_tune_days($by);
t_ok($days > 9 && $days < 10.1, 'tuning: history length in days', (string)$days);
$grid = fg_tune_grid($prep, 'spike', array(10 * FG_TUNE_MIB, 50 * FG_TUNE_MIB, 500 * FG_TUNE_MIB), array(3, 5, 25), $days);
t_eq(count($grid), 9, 'tuning: the grid has one row per combination');
t_eq(array($grid[0][0], $grid[0][1]), array(10 * FG_TUNE_MIB, 3), 'tuning: grid ordered from most to least sensitive');
t_eq(fg_tune_pick($grid, 0.0), array(10 * FG_TUNE_MIB, 25, 0, 0.0), 'tuning: with a target of zero alerts it suggests the most sensitive silent setting');
t_eq(fg_tune_pick($grid, 100.0)[0], 10 * FG_TUNE_MIB, 'tuning: with a generous target it suggests the most sensitive candidate');
t_eq(fg_tune_pick(array(array(1, 1, 50, 50.0)), 1.0), null, 'tuning: no candidate within the target gives no suggestion');
$pc = fg_tune_percentiles($by, 0);
t_eq($pc['max'], 900 * FG_TUNE_MIB, 'tuning: percentiles report the maximum');
t_eq($pc['p50'], 300 * FG_TUNE_MIB, 'tuning: and the median');

/* the CLI, against a database file, read-only */
@unlink("$tmp/db/tune.db");
$tdb = new SQLite3("$tmp/db/tune.db");
$tdb->exec('CREATE TABLE hourly_flow_aggregates (hour_ts INTEGER, source_ip TEXT, destination_ip TEXT, sum_bytes_sent INTEGER)');
foreach ($by as $ip => $hrs) {
	foreach ($hrs as $hts => $v) {
		for ($d = 0; $d < $v[1]; $d++) {
			$tdb->exec(sprintf("INSERT INTO hourly_flow_aggregates VALUES (%d, '%s', '10.9.%d.%d', %d)", $hts, $ip, intdiv($d, 250), $d % 250, intdiv($v[0], $v[1])));
		}
	}
}
$tdb->close();
$before = md5_file("$tmp/db/tune.db");
list($rc, $out) = fg_t_run(array('php', "$repo/scripts/staging/tune_thresholds.php", "$tmp/db/tune.db", '--days', '30', '--target', '1'));
t_eq($rc, 0, 'tuning cli: exit 0');
t_ok(strpos($out, 'SUGGESTION: SPIKE_MIN_BYTES') !== false && strpos($out, 'SUGGESTION: FANOUT_MIN') !== false, 'tuning cli: prints a suggestion for each rule');
t_ok(strpos($out, 'Nothing was changed') !== false, 'tuning cli: says nothing was changed');
t_ok(strpos($out, '<- current setting') !== false, 'tuning cli: marks the current setting in the grid');
t_eq(md5_file("$tmp/db/tune.db"), $before, 'tuning cli: the database file is untouched');
list($rc) = fg_t_run(array('php', "$repo/scripts/staging/tune_thresholds.php", "$tmp/db/none.db"));
t_eq($rc, 2, 'tuning cli: exit 2 for a missing database');
list($rc) = fg_t_run(array('php', "$repo/scripts/staging/tune_thresholds.php", "$tmp/db/tune.db", '--bogus'));
t_eq($rc, 2, 'tuning cli: exit 2 for an unknown option');

/* cleanup */
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) {
	$f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
}
@rmdir($tmp);
t_finish('tools');
