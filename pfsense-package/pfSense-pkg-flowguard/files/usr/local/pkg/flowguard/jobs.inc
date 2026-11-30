<?php
/*
 * jobs.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Background jobs that must not run inside a web request (a web request is cut
 * off after a minute or so): today only the GeoIP database update. The page
 * starts /usr/local/libexec/flowguard_job.php <job> as a separate process (see
 * flowguard_spawn_job() in flowguard.inc) and polls the small status file this
 * module keeps. One job of a kind runs at a time (flock). Pure PHP; the network
 * fetch is injected so tests need no network.
 */

require_once('/usr/local/pkg/flowguard/settings.inc');
require_once('/usr/local/pkg/flowguard/geoip.inc');

final class FlowGuardJobs {
	/** Known jobs: name => true. A job name is never taken from a request except through this list. */
	public static function known($name) {
		return $name === 'geoip' || $name === 'expire' || $name === 'telegram';
	}

	private static function file($name, $ext) {
		if (!preg_match('/\A[a-z]{1,12}\z/', $name)) {
			throw new InvalidArgumentException('bad job name');
		}
		return rtrim(FLOWGUARD_JOB_DIR, '/') . '/job_' . $name . '.' . $ext;
	}

	/** True while another process holds the job's lock. */
	public static function running($name) {
		$fh = @fopen(self::file($name, 'lock'), 'c');
		if ($fh === false) {
			return false;
		}
		$free = flock($fh, LOCK_EX | LOCK_NB);
		if ($free) {
			flock($fh, LOCK_UN);
		}
		fclose($fh);
		return !$free;
	}

	/** array(state: idle|running|ok|error, message, started, finished). */
	public static function status($name) {
		$raw = @file_get_contents(self::file($name, 'json'));
		$s = $raw === false ? null : json_decode($raw, true);
		if (!is_array($s) || !isset($s['state'])) {
			return array('state' => 'idle', 'message' => '', 'started' => null, 'finished' => null);
		}
		$out = array('state' => (string)$s['state'], 'message' => isset($s['message']) ? (string)$s['message'] : '',
		    'started' => isset($s['started']) ? (int)$s['started'] : null, 'finished' => isset($s['finished']) ? (int)$s['finished'] : null);
		if ($out['state'] === 'running' && !self::running($name)) {
			$out['state'] = 'error';
			$out['message'] = 'the update did not finish (the process ended unexpectedly)';
		}
		return $out;
	}

	private static function write($name, array $s) {
		$f = self::file($name, 'json');
		$tmp = $f . '.tmp' . getmypid();
		if (@file_put_contents($tmp, json_encode($s)) !== false) {
			@chmod($tmp, 0600);
			@rename($tmp, $f);
		}
	}

	/**
	 * Run the GeoIP update in this process. Returns an exit status: 0 ok, 1 failed, 5 already running.
	 * $minRows exists for tests.
	 */
	public static function runGeoip($path, $fetch, $resolve, $nowSec, $minRows = FlowGuardGeo::MIN_ROWS) {
		$dir = dirname(self::file('geoip', 'lock'));
		if (!is_dir($dir)) {
			@mkdir($dir, 0700, true);
		}
		$lock = @fopen(self::file('geoip', 'lock'), 'c');
		if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
			return 5;
		}
		self::write('geoip', array('state' => 'running', 'message' => 'downloading', 'started' => $nowSec, 'finished' => null));
		try {
			$r = FlowGuardGeo::update($path, $fetch, $resolve, $nowSec, $minRows);
		} catch (Throwable $t) {
			$r = array('ok' => false, 'message' => 'unexpected error: ' . $t->getMessage());
		}
		self::write('geoip', array('state' => $r['ok'] ? 'ok' : 'error', 'message' => substr($r['message'], 0, 300),
		    'started' => $nowSec, 'finished' => time()));
		flock($lock, LOCK_UN);
		fclose($lock);
		return $r['ok'] ? 0 : 1;
	}
}
