<?php
/*
 * Settings, runtime-configuration and pfSense glue tests (fake pfSense functions).
 * Reproduces the real firewall topology from the project: LAN=re0, WAN_FPT=igb1,
 * WAN_VIETTEL=igb0 (CGNAT address), with softflowd exporting all three.
 */
require_once __DIR__ . '/lib.php';
set_include_path(__DIR__ . '/stubs' . PATH_SEPARATOR . get_include_path());
require_once 'pfsense_fake.php';
require_once '/usr/local/pkg/flowguard.inc';

function fake_topology() {
	$F = &$GLOBALS['FAKE'];
	$F['ifdescr'] = array('wan' => 'WAN_FPT', 'lan' => 'LAN', 'opt1' => 'WAN_VIETTEL');
	$F['ifinfo'] = array(
		'lan' => array('real' => 're0', 'ipv4' => '192.168.50.254', 'subnet4' => '24'),
		'wan' => array('real' => 'igb1', 'ipv4' => '192.168.1.17', 'subnet4' => '24'),
		'opt1' => array('real' => 'igb0', 'ipv4' => '100.100.0.216', 'subnet4' => '22', 'ipv6' => false, 'subnet6' => false),
	);
	$F['config'] = array('installedpackages' => array(
		'softflowd' => array('config' => array(array('enable' => 'enabled', 'host' => '127.0.0.1', 'port' => '2055',
		    'interface' => 'lan,wan,opt1', 'version' => '9', 'biflows' => ''))),
		'flowguard' => array('config' => array(array('enable' => 'on', 'listen_port' => '2055',
		    'lan_interfaces' => 'lan', 'wan_interfaces' => 'wan,opt1', 'raw_days' => '7', 'hourly_days' => '90',
		    'daily_days' => '365', 'max_db_mb' => '500', 'extra_lan_networks' => '192.168.60.0/24'))),
	));
	$F['log'] = $F['calls'] = $F['rcfiles'] = $F['unlinked'] = $F['infobox'] = array();
	$F['running'] = false;
	$F['booting'] = false;
}

/* ---- validation --------------------------------------------------------- */
t_eq(flowguard_validate_settings(array()), array(), 'defaults are valid');
$bad = array(
	array('listen_port' => '80'), array('listen_port' => '70000'), array('listen_port' => 'abc'),
	array('listen_port' => '2055; rm -rf /'), array('raw_days' => '0'), array('raw_days' => '31'),
	array('hourly_days' => '3'), array('daily_days' => '2000'), array('max_db_mb' => '5'),
	array('max_db_mb' => '999999'), array('max_db_mb' => '-1'), array('lan_interfaces' => 'lan;x'),
	array('wan_interfaces' => '../etc'), array('lan_interfaces' => 'lan', 'wan_interfaces' => 'lan'),
	array('extra_lan_networks' => '10.0.0.0/33'), array('extra_lan_networks' => 'not-an-ip'),
	array('extra_lan_networks' => '10.0.0.1'), array('enable' => 'maybe'),
	array('lan_interfaces' => 'loopback'), array('wan_interfaces' => 'wan,loopback'),
);
foreach ($bad as $i => $post) {
	t_ok(count(flowguard_validate_settings($post)) >= 1, "invalid settings rejected #$i " . json_encode($post));
}
$good = array('listen_port' => '2055', 'raw_days' => '30', 'hourly_days' => '365', 'daily_days' => '1825',
    'max_db_mb' => '20', 'lan_interfaces' => 'lan,opt2', 'wan_interfaces' => 'wan', 'extra_lan_networks' => '10.1.0.0/24, fd00::/8');
t_eq(flowguard_validate_settings($good), array(), 'boundary values accepted');
$errs = flowguard_validate_settings(array('extra_lan_networks' => '<script>/24'));
t_ok($errs && strpos($errs[0], '<script>') === false, 'validation message does not echo raw markup');
t_eq(flowguard_post_to_settings(array('lan_interfaces' => array('lan', 'opt2'), 'x' => 'y')), array('lan_interfaces' => 'lan,opt2', 'x' => 'y'), 'multi-select arrays become comma lists');
$ie = array();
flowguard_validate_form(array('listen_port' => '1', 'lan_interfaces' => array('lan')), $ie);
t_ok(count($ie) === 1, 'validation hook fills $input_errors');

/* ---- runtime configuration for the real topology --------------------------- */
fake_topology();
list($cfg, $warn) = flowguard_current_runtime();
t_eq($warn, array(), 'correct setup produces no warnings: ' . json_encode($warn));
t_eq($cfg['lan_networks'], array('192.168.50.254/24', '192.168.60.0/24'), 'LAN networks = interface subnet + extra');
t_eq(array_keys($cfg['views']), array(1, 2, 3), 'softflowd interface indexes 1..3');
t_eq($cfg['views'][1], array('interface' => 'LAN', 'friendly' => 'lan', 'real' => 're0', 'role' => 'lan', 'local_addresses' => array()), 'index 1 = LAN');
t_eq($cfg['views'][2]['role'] . '/' . $cfg['views'][2]['interface'] . '/' . implode(',', $cfg['views'][2]['local_addresses']), 'wan/WAN_FPT/192.168.1.17', 'index 2 = WAN_FPT with its address');
t_eq($cfg['views'][3]['interface'] . '/' . implode(',', $cfg['views'][3]['local_addresses']), 'WAN_VIETTEL/100.100.0.216', 'index 3 = WAN_VIETTEL (CGNAT address kept as local)');
t_ok(flowguard_runtime_config_valid($cfg), 'runtime config passes its own validity check');
t_eq($cfg['listen_host'], '127.0.0.1', 'collector listens on loopback only');
t_ok(json_decode(json_encode($cfg), true) == $cfg, 'runtime config survives a JSON round trip (5 and 5.0 are the same number)');

/* the engine really attributes with this config */
require_once '/usr/local/pkg/flowguard/engine.inc';
$eng = new FlowGuardEngine(json_decode(json_encode($cfg), true));
t_ok($eng instanceof FlowGuardEngine, 'engine accepts the generated config');

/* index numbering follows Netgate's sync_package_softflowd (skips empty/unresolvable) */
fake_topology();
$GLOBALS['FAKE']['config']['installedpackages']['softflowd']['config'][0]['interface'] = 'lan,,ghost,opt1';
$GLOBALS['FAKE']['ifdescr']['ghost'] = 'GHOST';   /* exists but has no real device */
list($cfg2) = flowguard_current_runtime();
t_eq(array_keys($cfg2['views']), array(1, 2), 'empty and device-less entries do not consume an index');
t_eq($cfg2['views'][2]['interface'], 'WAN_VIETTEL', 'second usable interface gets index 2');

/* warnings */
function warnings_for($mut) {
	fake_topology();
	$mut($GLOBALS['FAKE']);
	list($c, $w) = flowguard_current_runtime();
	return implode(' | ', $w);
}
t_ok(strpos(warnings_for(function (&$F) {
	unset($F['config']['installedpackages']['softflowd']);
}), 'not configured') !== false, 'warning: softflowd missing');
t_ok(strpos(warnings_for(function (&$F) {
	$F['config']['installedpackages']['softflowd']['config'][0]['enable'] = 'off';
}), 'disabled') !== false, 'warning: softflowd disabled');
t_ok(strpos(warnings_for(function (&$F) {
	$F['config']['installedpackages']['softflowd']['config'][0]['host'] = '10.0.0.5';
}), '127.0.0.1:2055') !== false, 'warning: softflowd exports elsewhere');
t_ok(strpos(warnings_for(function (&$F) {
	$F['config']['installedpackages']['softflowd']['config'][0]['port'] = '9995';
}), '127.0.0.1:2055') !== false, 'warning: softflowd port mismatch');
t_ok(strpos(warnings_for(function (&$F) {
	$F['config']['installedpackages']['softflowd']['config'][0]['version'] = '5';
}), 'version') !== false, 'warning: NetFlow v5 unsupported');
t_ok(strpos(warnings_for(function (&$F) {
	$F['config']['installedpackages']['softflowd']['config'][0]['biflows'] = 'on';
}), 'bi-flows') !== false, 'warning: bi-flows');
t_ok(strpos(warnings_for(function (&$F) {
	$F['config']['installedpackages']['softflowd']['config'][0]['interface'] = 'lan';
}), "'WAN_FPT' (wan) is selected in FlowGuard but not exported") !== false, 'warning: WAN not exported by softflowd (names the interface by its description)');
t_ok(strpos(warnings_for(function (&$F) {
	$F['config']['installedpackages']['flowguard']['config'][0]['lan_interfaces'] = '';
}), 'No LAN interface selected') !== false, 'warning: no LAN interface');
t_ok(strpos(warnings_for(function (&$F) {
	$F['ifinfo']['wan']['ipv4'] = false;
}), "WAN interface 'wan' has no address") !== false, 'warning: WAN without address');
t_ok(strpos(warnings_for(function (&$F) {
	$F['config']['system'] = array('use_mfs_tmpvar' => '');
}), 'RAM disks') !== false, 'warning: RAM disk');
fake_topology();
$GLOBALS['FAKE']['config']['system'] = array('use_mfs_tmpvar' => '');
list($cr) = flowguard_current_runtime();
t_eq(array($cr['max_db_mb'], $cr['ram_disk']), array(50, true), 'RAM disk caps the database at 50 MB');

/* ---- rc script commands ------------------------------------------------------ */
$start = flowguard_rc_start_command();
t_ok(strpos($start, '/usr/sbin/daemon') === 0 && strpos($start, '-r') !== false, 'rc start uses daemon(8) with restart');
t_ok(strpos($start, 'nice -n 10') !== false, 'collector runs at low priority');
t_ok(strpos($start, 'flowguardd.php') !== false, 'rc start runs flowguardd.php');
t_ok(strpos(flowguard_rc_stop_command(), 'pkill -TERM -F /var/run/flowguardd.supervisor.pid') !== false, 'rc stop signals the supervisor only');
t_ok(!preg_match('/[`$;|&]/', preg_replace('/ >\/dev\/null 2>&1; \/bin\/sleep 1\z/', '', flowguard_rc_stop_command())), 'rc stop has no shell metacharacters beyond the fixed tail');

/* ---- sync: enabled, disabled, booting ------------------------------------------ */
@mkdir('/usr/local/etc', 0755, true);
fake_topology();
flowguard_sync();
t_ok(is_file(FLOWGUARD_RUNTIME_FILE), 'sync wrote the runtime file');
t_eq(decoct(fileperms(FLOWGUARD_RUNTIME_FILE) & 0777), '600', 'runtime file is 0600');
t_eq(decoct(fileperms(FLOWGUARD_ETC_DIR) & 0777), '700', 'config directory is 0700');
t_ok(flowguard_runtime_config_valid(json_decode(file_get_contents(FLOWGUARD_RUNTIME_FILE), true)), 'runtime file is valid JSON config');
t_ok(isset($GLOBALS['FAKE']['rcfiles']['flowguard.sh']), 'sync wrote the rc script');
t_eq($GLOBALS['FAKE']['calls'], array('start:flowguard'), 'not running -> start');
fake_topology();
$GLOBALS['FAKE']['running'] = true;
flowguard_sync();
t_eq($GLOBALS['FAKE']['calls'], array('restart:flowguard'), 'running -> restart');
fake_topology();
$GLOBALS['FAKE']['booting'] = true;
flowguard_sync();
t_eq($GLOBALS['FAKE']['calls'], array(), 'during boot nothing is started by sync (rc.start_packages does it)');
fake_topology();
$GLOBALS['FAKE']['config']['installedpackages']['flowguard']['config'][0]['enable'] = '';
flowguard_sync();
t_eq($GLOBALS['FAKE']['calls'], array('stop:flowguard'), 'disabled -> stop');
t_ok(in_array('/usr/local/etc/rc.d/flowguard.sh', $GLOBALS['FAKE']['unlinked'], true), 'disabled -> rc script removed');
fake_topology();
unset($GLOBALS['FAKE']['config']['installedpackages']['flowguard']);
flowguard_sync();
t_eq($GLOBALS['FAKE']['calls'], array('stop:flowguard'), 'never configured -> stays off (default is disabled)');

/* ---- install / deinstall -------------------------------------------------------------- */
foreach (array(FLOWGUARD_DB_DIR) as $d) {
	if (is_dir($d)) {
		foreach (glob("$d/*") as $f) {
			@unlink($f);
		}
		@rmdir($d);
	}
}
fake_topology();
flowguard_install();
t_eq(decoct(fileperms(FLOWGUARD_DB_DIR) & 0777), '700', 'install creates the data directory 0700');
file_put_contents(FLOWGUARD_DB_DIR . '/flowguard.db', 'precious');
file_put_contents(FLOWGUARD_ETC_DIR . '/user-note.txt', 'keep');
file_put_contents(FLOWGUARD_DB_DIR . '/geoip.db', 'geo');
file_put_contents(FLOWGUARD_ABUSE_KEY_FILE, "secretkey\n");
flowguard_sync();
$GLOBALS['FAKE']['log'] = array();
flowguard_deinstall();
$dlog = implode("\n", $GLOBALS['FAKE']['log']);
t_ok(is_file(FLOWGUARD_DB_DIR . '/geoip.db'), 'deinstall keeps the GeoIP database');
t_ok(is_file(FLOWGUARD_ABUSE_KEY_FILE), 'deinstall does not delete the reputation key file (it is the administrator\'s)');
t_ok(strpos($dlog, FLOWGUARD_ABUSE_KEY_FILE) !== false && strpos($dlog, 'FLOWGUARD_BLOCKNETS') !== false && strpos($dlog, 'FLOWGUARD_BLOCKLIST') !== false,
    'the uninstall log tells the administrator what stays behind (key file, both aliases)');
t_ok(strpos($dlog, 'secretkey') === false, 'the uninstall log never contains the key');
t_ok(is_file(FLOWGUARD_DB_DIR . '/flowguard.db'), 'deinstall keeps the collected database');
t_ok(is_file(FLOWGUARD_ETC_DIR . '/user-note.txt'), 'deinstall keeps administrator files');
t_ok(!is_file(FLOWGUARD_RUNTIME_FILE), 'deinstall removes the generated runtime file');
t_ok(in_array('stop:flowguard', $GLOBALS['FAKE']['calls'], true), 'deinstall stops the service');
@unlink(FLOWGUARD_DB_DIR . '/flowguard.db');
@unlink(FLOWGUARD_ETC_DIR . '/user-note.txt');
@unlink(FLOWGUARD_DB_DIR . '/geoip.db');
@unlink(FLOWGUARD_ABUSE_KEY_FILE);

/* ---- the info box shown above the settings form ------------------------------------------ */
fake_topology();
ob_start();
flowguard_display_info();
$o = ob_get_clean();
t_ok(strpos($o, '1: LAN (lan)') !== false && strpos($o, '2: WAN_FPT (wan)') !== false, 'info box lists the interface indexes');
t_ok(strpos($o, 'not running') !== false, 'info box shows daemon state');

/* ---- only one place can change the firewall (ADR-024) ------------------------------------------
 * write_config / filter_configure / config_set_path / config_del_path may appear only inside
 * flowguard_blocklist_env() in flowguard.inc. blocklist.inc reaches them through injected callables,
 * so it cannot call pfSense directly; no other file may use them or spawn a shell. */
$root = dirname(__DIR__, 2) . '/pfsense-package/pfSense-pkg-flowguard/files';
$offenders = array();
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
$files = 0;
function fg_scrub($code) {
	/* strip comments and strings that merely mention these names */
	$noc = preg_replace('#/\*.*?\*/#s', '', $code);
	$noc = preg_replace('#^\s*//.*$#m', '', $noc);
	$noc = preg_replace("/'(?:[^'\\\\]|\\\\.)*'/s", "''", $noc);
	return preg_replace('/"(?:[^"\\\\]|\\\\.)*"/s', '""', $noc);
}
$envBodyHits = 0;
foreach ($it as $f) {
	if (!preg_match('/\.(php|inc)\z/', $f->getFilename())) {
		continue;
	}
	$files++;
	$code = file_get_contents($f->getPathname());
	$noc = fg_scrub($code);
	if ($f->getFilename() === 'flowguard.inc') {
		if (preg_match('/function flowguard_blocklist_env\(\)\s*\{.*?\n\}\n/s', $noc, $mm)) {
			$envBodyHits = preg_match_all('/\b(write_config|filter_configure|config_set_path|config_del_path)\s*\(/', $mm[0]);
			$noc = str_replace($mm[0], '', $noc);
		}
	}
	if (preg_match_all('/\b(write_config|filter_configure\w*|mark_subsystem_dirty|config_set_path|config_del_path|shell_exec|passthru|system|popen|eval|mwexec\w*)\s*\(/', $noc, $m)) {
		$offenders[] = $f->getFilename() . ': ' . implode(',', array_unique($m[1]));
	}
	/* proc_open() only where a helper process is started with a fixed argument array (see below) */
	if (preg_match_all('/\bproc_open\s*\(/', $noc) && !in_array($f->getFilename(), array('flowguard.inc', 'flowguardd.php', 'resolver.inc'), true)) {
		$offenders[] = $f->getFilename() . ': proc_open';
	}
	/* exec() only in flowguard.inc, where the arguments are fixed (see below) */
	if (preg_match_all('/(?<!->)\bexec\s*\(/', $noc) && $f->getFilename() !== 'flowguard.inc') {
		$offenders[] = $f->getFilename() . ': exec';
	}
}
t_eq($offenders, array(), 'firewall-changing and shell functions appear nowhere outside flowguard_blocklist_env() (' . $files . ' files scanned)');
t_eq($envBodyHits, 4, 'flowguard_blocklist_env() holds the four config functions (set, del, write, reload)');
$flowguardInc = file_get_contents("$root/usr/local/pkg/flowguard.inc");
preg_match_all('/exec\(([^;]*)\);/', preg_replace('#/\*.*?\*/#s', '', $flowguardInc), $ex);
t_eq(count($ex[1]), 2, 'exactly two exec() calls in flowguard.inc');
t_ok(strpos($ex[1][0], "'/bin/ps -p ' . \$pid") !== false && strpos($flowguardInc, '$pid = (int)@file_get_contents') !== false, 'the first runs ps with an integer pid only');
t_ok(strpos($ex[1][1], "FLOWGUARD_PFCTL . ' ' . implode(' ', array_map('escapeshellarg', \$args))") !== false, 'the second runs pfctl with every argument escaped');
/* blocklist.inc only ever passes fixed flags and validated addresses to pfctl */
$bl = file_get_contents("$root/usr/local/pkg/flowguard/blocklist.inc");
preg_match_all("/c\('pfctl', ([^;]*)\);/", $bl, $pf);
t_eq(count($pf[1]), 2, 'blocklist.inc calls pfctl in exactly two places (' . count($pf[1]) . ')');
foreach ($pf[1] as $argsText) {
	t_ok(preg_match('/\A(array\(array\(|\$args|array\(\')/', $argsText) === 1 || strpos($argsText, "'-t'") !== false || strpos($argsText, '$args') !== false, 'pfctl call uses fixed flags or the loop variable: ' . substr($argsText, 0, 50));
}

/* helper processes: no shell (argument arrays), fixed strings and constants only */
$daemonPhp = file_get_contents("$root/usr/local/libexec/flowguardd.php");
preg_match_all('/proc_open\(([^;]*)\);/', fg_scrub_keep($flowguardInc), $po1);
preg_match_all('/proc_open\(([^;]*)\);/', fg_scrub_keep($daemonPhp), $po2);
t_eq(count($po1[1]), 1, 'exactly one proc_open() in flowguard.inc (the GeoIP job)');
t_ok(strpos($po1[1][0], "array(FLOWGUARD_DAEMON_BIN, '-cf', FLOWGUARD_PHP_CLI, '-f', FLOWGUARD_JOB_SCRIPT, '--', \$job)") !== false, 'it starts daemon(8) with an argument array: no shell string');
t_eq(count($po2[1]), 2, 'exactly two proc_open() calls in flowguardd.php (expiry and telegram)');
t_ok(strpos($po2[1][0], "array(FLOWGUARD_PHP_CLI, '-f', FLOWGUARD_JOB_SCRIPT, '--', 'expire')") !== false, 'the first starts the expiry helper with a fixed job name');
t_ok(strpos($po2[1][1], "array(FLOWGUARD_PHP_CLI, '-f', FLOWGUARD_JOB_SCRIPT, '--', 'telegram')") !== false, 'the second starts the telegram helper with a fixed job name');
$resolverInc = file_get_contents("$root/usr/local/pkg/flowguard/resolver.inc");
preg_match_all('/proc_open\(([^;]*)\);/', fg_scrub_keep($resolverInc), $po3);
t_ok(count($po3[1]) === 1 && strpos($po3[1][0], "array('/usr/sbin/arp', '-an')") !== false, 'the one proc_open() in resolver.inc runs arp -an with an argument array');
t_ok(strpos($flowguardInc, "\$job !== 'geoip'") !== false, 'flowguard_spawn_job() only ever starts the geoip job');
$jobPhp = file_get_contents("$root/usr/local/libexec/flowguard_job.php");
t_ok(strpos($jobPhp, "if (PHP_SAPI !== 'cli')") !== false, 'the job script refuses to run from the web');
t_ok(preg_match('/flowguard_job.php/', file_get_contents("$root/usr/local/www/packages/flowguard/intel.php")) === 0, 'web pages never name the job script (only flowguard_spawn_job() does)');

t_finish('glue');
function fg_scrub_keep($code) {
	/* like fg_scrub but keeps strings (we want to read the argument text) */
	$noc = preg_replace('#/\*.*?\*/#s', '', $code);
	return preg_replace('#^\s*//.*$#m', '', $noc);
}
