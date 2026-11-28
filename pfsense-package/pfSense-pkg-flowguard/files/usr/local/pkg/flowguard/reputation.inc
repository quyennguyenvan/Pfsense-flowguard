<?php
/*
 * reputation.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Optional IP reputation from AbuseIPDB (Phase 6, ADR-025). Off unless the
 * administrator stores a free API key on the Intelligence page.
 *
 *   - ON DEMAND ONLY: a look-up happens when an administrator presses
 *     "Check reputation" for chosen destinations. Nothing runs in the background and
 *     nothing is looked up automatically, so no address leaves the firewall unasked.
 *   - ONLY PUBLIC addresses are ever sent (the same rule as blocking).
 *   - The key lives in a root-only file (/usr/local/etc/flowguard/abuseipdb.key, 0600),
 *     never in config.xml, never in the database, never in a log, an audit entry, a
 *     page or a backup made by this package; the page shows at most its last 4 characters.
 *   - Only api.abuseipdb.com over https is contacted; redirects are never followed.
 *   - A local daily counter stops FlowGuard before the free limit (1000 checks a day).
 *   - The score is "abuse confidence" as reported by AbuseIPDB's community: an input
 *     for a human, never a verdict, never an automatic block.
 * The HTTP call is injected so tests need no network. Verified against
 * https://docs.abuseipdb.com/#check-endpoint (GET /api/v2/check).
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');
require_once('/usr/local/pkg/flowguard/netguard.inc');
require_once('/usr/local/pkg/flowguard/intelligence.inc');

final class FlowGuardAbuse {
	const HOST = 'api.abuseipdb.com';
	const URL = 'https://api.abuseipdb.com/api/v2/check';
	const MAX_AGE_DAYS = 90;
	const DAILY_SOFT_LIMIT = 900;		/* free plan: 1000 a day; keep a margin */
	const MAX_PER_REQUEST = 10;

	private $http;
	private $guard;
	private $keyFile;

	/** $http(url, headers) -> array(status, headers, body) or null;  $resolve(host) -> list of address strings */
	public function __construct($http, $resolve, $keyFile) {
		$this->http = $http;
		$this->guard = new FlowGuardUrlGuard($resolve, array(self::HOST));
		$this->keyFile = $keyFile;
	}

	/* ------------------------------------------------------------- key file */

	/** Why a key is not acceptable, or null. AbuseIPDB keys are 80 hexadecimal characters; we accept 20-128 alphanumerics. */
	public static function keyProblem($key) {
		if (!is_string($key) || !preg_match('/\A[A-Za-z0-9]{20,128}\z/', $key)) {
			return 'the key must be 20 to 128 letters and digits only (copy it from your AbuseIPDB account page)';
		}
		return null;
	}

	/** array(present, problem|null, last4|null). Never returns the key. */
	public function keyState() {
		$k = $this->readKey($why);
		return array('present' => $k !== null, 'problem' => $why, 'last4' => $k === null ? null : substr($k, -4));
	}

	private function readKey(&$why = null) {
		$why = null;
		$f = $this->keyFile;
		if (!file_exists($f) && !is_link($f)) {
			return null;
		}
		if (is_link($f) || !is_file($f)) {
			$why = 'the key file is not a regular file';
			return null;
		}
		if ((fileperms($f) & 0077) !== 0) {
			$why = 'the key file is readable by other users (it must be mode 0600); store the key again';
			return null;
		}
		if (filesize($f) > 300) {
			$why = 'the key file is too large';
			return null;
		}
		$k = trim((string)@file_get_contents($f));
		if (self::keyProblem($k) !== null) {
			$why = 'the key file does not contain a valid key';
			return null;
		}
		return $k;
	}

	/** Store a key atomically with mode 0600. Returns an error text or null. */
	public static function storeKey($file, $key) {
		$key = is_string($key) ? trim($key) : '';
		$why = self::keyProblem($key);
		if ($why !== null) {
			return $why;
		}
		$dir = dirname($file);
		if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
			return 'cannot create ' . $dir;
		}
		$tmp = $file . '.tmp' . getmypid();
		$old = umask(0077);
		$fh = @fopen($tmp, 'xb');
		umask($old);
		if ($fh === false) {
			return 'cannot write the key file';
		}
		$ok = fwrite($fh, $key . "\n") === strlen($key) + 1;
		fclose($fh);
		@chmod($tmp, 0600);
		if (!$ok || !@rename($tmp, $file)) {
			@unlink($tmp);
			return 'cannot write the key file';
		}
		return null;
	}

	/** Delete the key file. Returns true if there is no key afterwards. */
	public static function removeKey($file) {
		if (is_file($file) || is_link($file)) {
			return @unlink($file);
		}
		return true;
	}

	/* --------------------------------------------------------------- check */

	private static function clean($v, $max) {
		return is_string($v) ? substr(trim(preg_replace('/[\x00-\x20\x7f]+/', ' ', $v)), 0, $max) : '';
	}

	/**
	 * Look up one public address. Returns array(
	 *   'status' => 'ok'|'error'|'limited', 'message' => string,
	 *   and when ok: 'score' (0-100), 'total_reports', 'last_reported', 'country', 'usage_type', 'isp', 'domain',
	 *   'is_tor', 'whitelisted', 'remaining' (calls left today according to AbuseIPDB, or null)).
	 * The caller enforces the local daily counter (usageToday).
	 */
	public function check($ip) {
		$p = is_string($ip) ? FlowGuardNet::parse($ip) : null;
		if ($p === null || FlowGuardNet::classify($p) !== FlowGuardNet::PUBLIC_) {
			return array('status' => 'error', 'message' => 'only public Internet addresses can be checked');
		}
		$key = $this->readKey($why);
		if ($key === null) {
			return array('status' => 'error', 'message' => $why !== null ? $why : 'no AbuseIPDB key is stored (Services > FlowGuard > Intelligence)');
		}
		$url = self::URL . '?ipAddress=' . rawurlencode(FlowGuardNet::text($p)) . '&maxAgeInDays=' . self::MAX_AGE_DAYS;
		$problem = $this->guard->problem($url);
		if ($problem !== null) {
			return array('status' => 'error', 'message' => 'refused: ' . $problem);
		}
		$r = call_user_func($this->http, $url, array('Key' => $key, 'Accept' => 'application/json'));
		if (!is_array($r)) {
			return array('status' => 'error', 'message' => 'AbuseIPDB could not be reached');
		}
		list($status, $headers, $body) = $r;
		if ($status === 429) {
			$ra = isset($headers['retry-after']) && ctype_digit($headers['retry-after']) ? (int)$headers['retry-after'] : null;
			return array('status' => 'limited', 'message' => 'AbuseIPDB daily limit reached' . ($ra !== null ? '; try again in about ' . ceil($ra / 60) . ' minutes' : ''));
		}
		if ($status === 401 || $status === 403) {
			return array('status' => 'error', 'message' => 'AbuseIPDB rejected the key (HTTP ' . $status . '): check or replace it');
		}
		if ($status !== 200) {
			return array('status' => 'error', 'message' => 'AbuseIPDB answered with HTTP status ' . (int)$status);
		}
		$j = json_decode((string)$body, true);
		if (!is_array($j) || !isset($j['data']) || !is_array($j['data']) || !isset($j['data']['abuseConfidenceScore']) || !is_int($j['data']['abuseConfidenceScore'])) {
			return array('status' => 'error', 'message' => 'AbuseIPDB sent an answer FlowGuard could not read');
		}
		$d = $j['data'];
		$cc = isset($d['countryCode']) && is_string($d['countryCode']) && preg_match('/\A[A-Z]{2}\z/', $d['countryCode']) ? $d['countryCode'] : '';
		$last = isset($d['lastReportedAt']) && is_string($d['lastReportedAt']) ? self::clean($d['lastReportedAt'], 40) : '';
		$rem = isset($headers['x-ratelimit-remaining']) && ctype_digit($headers['x-ratelimit-remaining']) ? (int)$headers['x-ratelimit-remaining'] : null;
		return array('status' => 'ok', 'message' => '', 'score' => max(0, min(100, $d['abuseConfidenceScore'])),
		    'total_reports' => isset($d['totalReports']) && is_int($d['totalReports']) ? max(0, $d['totalReports']) : 0,
		    'last_reported' => $last, 'country' => $cc, 'usage_type' => self::clean(isset($d['usageType']) ? $d['usageType'] : '', 80),
		    'isp' => self::clean(isset($d['isp']) ? $d['isp'] : '', 120), 'domain' => self::clean(isset($d['domain']) ? $d['domain'] : '', 120),
		    'is_tor' => !empty($d['isTor']), 'whitelisted' => !empty($d['isWhitelisted']), 'remaining' => $rem);
	}
}
