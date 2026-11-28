<?php
/*
 * flowguard_job.php
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Helper process started by the FlowGuard pages and by flowguardd. Command line only.
 *
 *   php flowguard_job.php geoip     download and install the DB-IP country database
 *                                   (started by the "Update GeoIP database" button)
 *   php flowguard_job.php expire    lift temporary blocks whose time is up
 *                                   (started by flowguardd)
 *
 * Exit status: 0 done, 1 failed, 2 bad usage, 5 already running.
 * Firewall changes happen only through /usr/local/pkg/flowguard/blocklist.inc.
 */

if (PHP_SAPI !== 'cli') {
	exit(2);
}
ini_set('memory_limit', '256M');
ini_set('display_errors', 'stderr');
set_time_limit(0);
umask(0077);

$job = isset($argv[1]) ? $argv[1] : '';

if ($job === 'geoip') {
	require_once('/usr/local/pkg/flowguard/jobs.inc');
	exit(FlowGuardJobs::runGeoip(FLOWGUARD_GEO_FILE, array('FlowGuardGeo', 'phpFetchToFile'), array('FlowGuardRdap', 'phpResolve'), time()));
}

if ($job === 'expire') {
	require_once('/usr/local/pkg/flowguard.inc');
	require_once('/usr/local/pkg/flowguard/blocklist.inc');
	try {
		$store = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
		$nowMs = (int)(microtime(true) * 1000);
		$store->ensureBlockSchema();
		$due = $store->expiredBlocks($nowMs);
		if (!$due) {
			exit(0);
		}
		$bl = new FlowGuardBlocklist(flowguard_blocklist_env());
		$res = $bl->unblock($store, $due, array('name' => 'FlowGuard (expiry)', 'ip' => ''), $nowMs, 'Expired');
		$msg = 'FlowGuard: ' . count($res['applied']) . ' temporary block(s) expired' .
		    ($res['error'] !== null ? '; error: ' . $res['error'] : ($res['verified'] ? '' : '; the packet filter was slow to reload'));
		if (function_exists('log_error')) {
			log_error($msg);
		}
		fwrite(STDERR, $msg . "\n");
		exit($res['error'] === null ? 0 : 1);
	} catch (Throwable $t) {
		fwrite(STDERR, 'FlowGuard expiry helper failed: ' . $t->getMessage() . "\n");
		exit(1);
	}
}

fwrite(STDERR, "usage: flowguard_job.php geoip|expire\n");
exit(2);
