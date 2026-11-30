<?php
/*
 * GeoIP (DB-IP Lite), AbuseIPDB and background-job tests (geoip.inc, reputation.inc, jobs.inc, netguard.inc).
 * No network: downloads, HTTP and DNS are injected; the DB-IP file is a small canned csv.gz in the real format
 * ("start,end,CC", no header, no quotes). This proves parsing, validation, the atomic swap, the host allowlist,
 * the key-file handling and the response parsing. It does NOT prove that the firewall's PHP can reach
 * download.db-ip.com or api.abuseipdb.com (staging T19, T20).
 */
require_once __DIR__ . '/lib.php';
$tmp = sys_get_temp_dir() . '/fgrep_' . getmypid();
@mkdir($tmp, 0700, true);
define('FLOWGUARD_JOB_DIR', $tmp);
require_once '/usr/local/pkg/flowguard/settings.inc';
require_once '/usr/local/pkg/flowguard/storage.inc';
require_once '/usr/local/pkg/flowguard/jobs.inc';
require_once '/usr/local/pkg/flowguard/reputation.inc';

/* ---- netguard: host allowlist ---------------------------------------------------------------------------------------------- */
$pub = function ($h) { return array('203.0.114.1' === $h ? '1.2.3.4' : '93.184.216.34'); };
$g = new FlowGuardUrlGuard($pub, array('download.db-ip.com'));
t_eq($g->problem('https://download.db-ip.com/free/x.gz'), null, 'allowlisted host passes');
t_eq($g->problem('https://evil.example/free/x.gz'), 'host is not on the allowlist', 'any other host is refused');
t_eq($g->problem('https://download.db-ip.com.evil.example/x'), 'host is not on the allowlist', 'look-alike host is refused');
t_eq($g->problem('http://download.db-ip.com/x'), 'only https is allowed', 'http is refused');
t_eq($g->problem('https://download.db-ip.com:8443/x'), 'only port 443 is allowed', 'other ports are refused');
t_eq($g->problem('https://u:p@download.db-ip.com/x'), 'credentials in a URL are not allowed', 'credentials are refused');
$priv = new FlowGuardUrlGuard(function ($h) { return array('10.1.1.1'); }, array('download.db-ip.com'));
t_eq($priv->problem('https://download.db-ip.com/x'), 'the host resolves to a non-public address', 'a name that resolves to a private address is refused (DNS rebinding / poisoning)');
$none = new FlowGuardUrlGuard(function ($h) { return array(); });
t_eq($none->problem('https://example.com/x'), 'the host name does not resolve', 'unresolvable name is refused');

/* ---- GeoIP database --------------------------------------------------------------------------------------------------------- */
$CSV = implode("\n", array(
    '1.0.0.0,1.0.0.255,AU', '1.0.1.0,1.0.3.255,CN', '8.8.8.0,8.8.8.255,US', '9.9.9.0,9.9.9.255,ZZ', '81.2.69.0,81.2.69.255,gb',
    '2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US', '2a00:1450::,2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff,IE',
    '"5.5.5.0","5.5.5.255","DE"', '')) ;
function gzfile_with($path, $text) {
	file_put_contents($path, gzencode($text));
}
$gz = "$tmp/in.csv.gz";
gzfile_with($gz, $CSV);
$db = "$tmp/geoip.db";
$r = FlowGuardGeo::install($db, $gz, '2026-11', 1790000000, 3);
t_ok($r['ok'] && $r['rows_v4'] === 6 && $r['rows_v6'] === 2, 'install: 6 IPv4 and 2 IPv6 ranges read (quotes tolerated, lower-case code upper-cased)', json_encode($r));
t_eq(decoct(fileperms($db) & 0777), '644', 'database file mode');
$geo = FlowGuardGeo::open($db);
t_ok($geo !== null, 'database opens read-only');
t_eq($geo->lookup('1.0.0.0'), 'AU', 'first address of a range');
t_eq($geo->lookup('1.0.0.255'), 'AU', 'last address of a range');
t_eq($geo->lookup('1.0.1.0'), 'CN', 'next range');
t_eq($geo->lookup('1.0.3.255'), 'CN', 'end of a multi-block range');
t_eq($geo->lookup('1.0.4.0'), null, 'gap between ranges: unknown, not the previous country');
t_eq($geo->lookup('0.255.255.255'), null, 'below the first range');
t_eq($geo->lookup('200.200.200.200'), null, 'above the last range');
t_eq($geo->lookup('8.8.8.8'), 'US', 'a public address');
t_eq($geo->lookup('9.9.9.9'), null, 'ZZ means unknown');
t_eq($geo->lookup('81.2.69.160'), 'GB', 'lower-case code normalised');
t_eq($geo->lookup('5.5.5.5'), 'DE', 'quoted CSV fields');
t_eq($geo->lookup('2001:4860:4860::8888'), 'US', 'IPv6');
t_eq($geo->lookup('2a00:1450:4001::1'), 'IE', 'IPv6 second range');
t_eq($geo->lookup('2a00:1451::1'), null, 'IPv6 outside any range');
t_eq($geo->lookup('::ffff:8.8.8.8'), 'US', 'IPv4-mapped IPv6 is looked up as IPv4');
foreach (array('10.0.0.1', '192.168.1.1', '127.0.0.1', '100.64.0.1', 'fd00::1', 'zzz', '', '1.2.3') as $x) {
	t_eq($geo->lookup($x), null, "never a country for: '$x'");
}
$m = $geo->meta();
t_eq(array($m['month'], $m['fetched_at'], $m['rows_v4'], $m['rows_v6'], $m['skipped']), array('2026-11', '1790000000', '6', '2', '0'), 'metadata');
t_ok(strpos($m['source'], 'CC BY 4.0') !== false && strpos($m['source'], 'db-ip.com') !== false, 'the source records the licence and attribution');
$geo->close();
t_eq(FlowGuardGeo::open("$tmp/nope.db"), null, 'no database: open() gives null');
file_put_contents("$tmp/junk.db", 'not sqlite');
t_eq(FlowGuardGeo::open("$tmp/junk.db"), null, 'a damaged file gives null, not an exception');
file_put_contents("$tmp/other.db", '');
$o = new SQLite3("$tmp/other.db");
$o->exec('CREATE TABLE t (x)');
$o->close();
t_eq(FlowGuardGeo::open("$tmp/other.db"), null, 'a foreign SQLite file is not accepted');

/* bad input never replaces a good database */
$good = file_get_contents($db);
gzfile_with($gz, "1.0.0.0,1.0.0.255,AU\n");
$r = FlowGuardGeo::install($db, $gz, '2026-12', 1, 3);
t_ok(!$r['ok'] && strpos($r['message'], 'only 1 ranges') !== false && file_get_contents($db) === $good, 'too few ranges: refused, the good database is untouched');
t_ok(!is_file("$db.new"), 'the temporary file is removed');
$bad = str_repeat("garbage line\n", 150) . str_repeat("1.0.0.0,1.0.0.255,AU\n", 3);
gzfile_with($gz, $bad);
$r = FlowGuardGeo::install($db, $gz, '2026-12', 1, 3);
t_ok(!$r['ok'] && strpos($r['message'], 'too many unreadable') !== false && file_get_contents($db) === $good, 'mostly unreadable file: refused');
gzfile_with($gz, "3.0.0.9,3.0.0.1,US\n1.0.0.0,2001:db8::1,US\n1.0.0.0,1.0.0.255,USA\n1.0.0.0,1.0.0.255,U1\n1.0.0.0,1.0.0.255\nx,y,US\n");
$r = FlowGuardGeo::install("$tmp/g2.db", $gz, '2026-12', 1, 0);
t_ok($r['ok'] && $r['rows_v4'] === 0 && $r['rows_v6'] === 0, 'reversed ranges, mixed families, bad codes and short lines are all skipped', json_encode($r));
file_put_contents($gz, '');
$r = FlowGuardGeo::install($db, $gz, '2026-12', 1, 3);
t_ok(!$r['ok'] && file_get_contents($db) === $good, 'an empty download is refused');
$r = FlowGuardGeo::install($db, "$tmp/missing.gz", '2026-12', 1, 3);
t_ok(!$r['ok'] && file_get_contents($db) === $good, 'a missing file is refused');

/* ---- the download ----------------------------------------------------------------------------------------------------------- */
class Dl {
	public $urls = array();
	public $routes = array();
	public $body;
	public function fetch($url, $dest, $max) {
		$this->urls[] = $url;
		$r = array_key_exists($url, $this->routes) ? $this->routes[$url] : array(404, array());
		if ($r === null) {
			return null;
		}
		if ($r[0] === 200) {
			file_put_contents($dest, $this->body);
		}
		return $r;
	}
}
gzfile_with($gz, $CSV);
$dl = new Dl();
$dl->body = file_get_contents($gz);
$fetch = array($dl, 'fetch');
$res = function ($h) { return array('93.184.216.34'); };
$now = gmmktime(12, 0, 0, 11, 28, 2026);
$u1 = 'https://download.db-ip.com/free/dbip-country-lite-2026-11.csv.gz';
$u0 = 'https://download.db-ip.com/free/dbip-country-lite-2026-10.csv.gz';
@unlink($db);
$dl->routes[$u1] = array(200, array());
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok($r['ok'] && $r['month'] === '2026-11' && $dl->urls === array($u1), 'update: current month downloaded', json_encode($r));
t_ok(!is_file("$db.download"), 'the download file is removed');
$dl->urls = array();
$dl->routes = array($u0 => array(200, array()));
@unlink($db);
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok($r['ok'] && $r['month'] === '2026-10' && $dl->urls === array($u1, $u0), 'update: falls back to last month when this month is not published yet (404)');
$dl->urls = array();
$dl->routes = array();
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok(!$r['ok'] && strpos($r['message'], 'has not published') !== false && $dl->urls === array($u1, $u0), 'update: both months missing gives a clear message');
$dl->routes = array($u1 => array(500, array()), $u0 => array(500, array()));
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok(!$r['ok'] && strpos($r['message'], 'HTTP status 500') !== false, 'update: server error reported');
$dl->routes = array($u1 => null, $u0 => null);
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok(!$r['ok'] && strpos($r['message'], 'download failed') !== false, 'update: no connection reported');
/* redirects: followed by hand, each hop re-checked */
$dl->urls = array();
$dl->routes = array($u1 => array(302, array('location' => 'https://download.db-ip.com/other/x.gz')), 'https://download.db-ip.com/other/x.gz' => array(200, array()));
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok($r['ok'] && $dl->urls === array($u1, 'https://download.db-ip.com/other/x.gz'), 'a redirect within the allowlisted host is followed');
$dl->urls = array();
$dl->routes = array($u1 => array(302, array('location' => 'https://evil.example/x.gz')), $u0 => array(404, array()));
@unlink($db);
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok(!$r['ok'] && !in_array('https://evil.example/x.gz', $dl->urls, true) && !is_file($db), 'a redirect to another host is refused and never requested');
$dl->urls = array();
$dl->routes = array($u1 => array(302, array('location' => 'http://download.db-ip.com/x.gz')), $u0 => array(404, array()));
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok(!$r['ok'] && !in_array('http://download.db-ip.com/x.gz', $dl->urls, true), 'a redirect to plain http is refused');
$dl->urls = array();
$dl->routes = array($u1 => array(302, array('location' => $u1)), $u0 => array(404, array()));
$r = FlowGuardGeo::update($db, $fetch, $res, $now, 3);
t_ok(!$r['ok'] && count(array_keys($dl->urls, $u1, true)) === 4, 'a redirect loop stops after 3 hops');
$dl->urls = array();
$dl->routes = array($u1 => array(200, array()));
$r = FlowGuardGeo::update($db, $fetch, function ($h) { return array('169.254.169.254'); }, $now, 3);
t_ok(!$r['ok'] && $dl->urls === array() && strpos($r['message'], 'non-public') !== false, 'a host that resolves to a non-public address is never contacted');
t_ok(is_callable(array('FlowGuardGeo', 'phpFetchToFile')), 'production download helper present');

/* ---- background job status ------------------------------------------------------------------------------------------------- */
t_eq(FlowGuardJobs::status('geoip')['state'], 'idle', 'job: idle before the first run');
t_ok(FlowGuardJobs::known('geoip') && FlowGuardJobs::known('expire') && !FlowGuardJobs::known('rm') && !FlowGuardJobs::known('../x'), 'only known job names');
try {
	FlowGuardJobs::running('../etc');
	t_ok(false, 'a job name cannot contain a path');
} catch (InvalidArgumentException $e) {
	t_ok(true, 'a job name cannot contain a path');
}
$dl->routes = array($u1 => array(200, array()));
@unlink($db);
$rc = FlowGuardJobs::runGeoip($db, $fetch, $res, $now, 3);
$s = FlowGuardJobs::status('geoip');
t_ok($rc === 0 && $s['state'] === 'ok' && strpos($s['message'], 'installed 8 ranges') === 0 && is_file($db), 'job: runs to the end and records "ok"', json_encode($s));
t_eq(FlowGuardJobs::running('geoip'), false, 'job: lock released afterwards');
$dl->routes = array();
$rc = FlowGuardJobs::runGeoip($db, $fetch, $res, $now, 3);
$s = FlowGuardJobs::status('geoip');
t_ok($rc === 1 && $s['state'] === 'error' && $s['message'] !== '', 'job: failure recorded as "error" with a message');
$held = fopen("$tmp/job_geoip.lock", 'c');
flock($held, LOCK_EX);
t_eq(FlowGuardJobs::runGeoip($db, $fetch, $res, $now, 3), 5, 'job: a second run while one is active exits with 5');
t_eq(FlowGuardJobs::running('geoip'), true, 'job: running() sees the lock');
file_put_contents("$tmp/job_geoip.json", json_encode(array('state' => 'running', 'message' => 'downloading', 'started' => 1)));
t_eq(FlowGuardJobs::status('geoip')['state'], 'running', 'job: a live run shows as running');
flock($held, LOCK_UN);
fclose($held);
t_eq(FlowGuardJobs::status('geoip')['state'], 'error', 'job: "running" with no live process is reported as failed, not stuck');
file_put_contents("$tmp/job_geoip.json", 'garbage');
t_eq(FlowGuardJobs::status('geoip')['state'], 'idle', 'job: a damaged status file reads as idle');

/* ---- AbuseIPDB: key file --------------------------------------------------------------------------------------------------- */
$KEY = str_repeat('ab12', 20);
$kf = "$tmp/etc/abuseipdb.key";
t_ok(FlowGuardAbuse::keyProblem('short') !== null && FlowGuardAbuse::keyProblem("abc\ndef" . str_repeat('a', 30)) !== null && FlowGuardAbuse::keyProblem('a b' . str_repeat('c', 30)) !== null
    && FlowGuardAbuse::keyProblem(str_repeat('a', 129)) !== null && FlowGuardAbuse::keyProblem(null) !== null && FlowGuardAbuse::keyProblem($KEY) === null, 'key format check');
t_eq(FlowGuardAbuse::storeKey($kf, 'bad key!'), FlowGuardAbuse::keyProblem('bad key!'), 'a bad key is not stored');
t_eq(is_file($kf), false, 'and no file is created');
t_eq(FlowGuardAbuse::storeKey($kf, "  $KEY \n"), null, 'a valid key is stored (surrounding whitespace trimmed)');
t_eq(decoct(fileperms($kf) & 0777), '600', 'key file is 0600');
t_eq(decoct(fileperms(dirname($kf)) & 0777), '700', 'key directory is 0700 when created');
t_eq(file_get_contents($kf), "$KEY\n", 'key file content');
t_eq(glob("$kf.tmp*"), array(), 'no temporary file left behind');
$net = new class {
	public $calls = array();
	public $reply;
	public function http($url, $headers = array()) {
		$this->calls[] = array($url, $headers);
		return $this->reply;
	}
};
$ab = new FlowGuardAbuse(array($net, 'http'), function ($h) { return array('104.26.0.1'); }, $kf);
$ks = $ab->keyState();
t_eq($ks, array('present' => true, 'problem' => null, 'last4' => substr($KEY, -4)), 'key state shows only the last 4 characters');
t_ok(strpos(json_encode($ks), $KEY) === false, 'the key is not in the key state');
chmod($kf, 0644);
$ks = $ab->keyState();
t_ok(!$ks['present'] && strpos($ks['problem'], 'readable by other users') !== false, 'a group/world-readable key file is refused');
chmod($kf, 0600);
$lnk = "$tmp/etc/link.key";
symlink($kf, $lnk);
$abl = new FlowGuardAbuse(array($net, 'http'), function ($h) { return array('104.26.0.1'); }, $lnk);
t_ok(!$abl->keyState()['present'] && strpos($abl->keyState()['problem'], 'not a regular file') !== false, 'a symlink is refused');
file_put_contents($kf, "not a key\n");
chmod($kf, 0600);
t_ok(!$ab->keyState()['present'], 'a key file with junk is refused');
FlowGuardAbuse::storeKey($kf, $KEY);

/* ---- AbuseIPDB: the check -------------------------------------------------------------------------------------------------- */
$body = json_encode(array('data' => array('ipAddress' => '118.25.6.39', 'isPublic' => true, 'ipVersion' => 4, 'isWhitelisted' => false,
    'abuseConfidenceScore' => 100, 'countryCode' => 'CN', 'usageType' => 'Data Center/Web Hosting/Transit', 'isp' => "Tencent\x1b Cloud\nComputing",
    'domain' => 'tencent.com', 'isTor' => false, 'totalReports' => 1, 'numDistinctUsers' => 1, 'lastReportedAt' => '2018-12-20T20:55:14+00:00')));
$net->reply = array(200, array('x-ratelimit-remaining' => '998'), $body);
$r = $ab->check('118.25.6.39');
t_eq(array($r['status'], $r['score'], $r['total_reports'], $r['country'], $r['usage_type'], $r['domain'], $r['is_tor'], $r['whitelisted'], $r['remaining']),
    array('ok', 100, 1, 'CN', 'Data Center/Web Hosting/Transit', 'tencent.com', false, false, 998), 'check: fields parsed');
t_eq($r['isp'], 'Tencent Cloud Computing', 'check: control characters removed from text fields');
t_eq($r['last_reported'], '2018-12-20T20:55:14+00:00', 'check: last report time');
t_eq($net->calls[0][0], 'https://api.abuseipdb.com/api/v2/check?ipAddress=118.25.6.39&maxAgeInDays=90', 'check: documented endpoint and parameters');
t_eq($net->calls[0][1], array('Key' => $KEY, 'Accept' => 'application/json'), 'check: Key and Accept headers');
$net->calls = array();
foreach (array('10.0.0.1', '192.168.1.5', '127.0.0.1', '100.64.0.1', 'fd00::1', 'nonsense', '8.8.8.8/32', '') as $x) {
	$r = $ab->check($x);
	t_eq($r['status'], 'error', "check refuses to send: '$x'");
}
t_eq($net->calls, array(), 'private and invalid addresses never leave the firewall');
$r = $ab->check('2001:4860:4860::8888');
t_eq($net->calls[0][0], 'https://api.abuseipdb.com/api/v2/check?ipAddress=2001%3A4860%3A4860%3A%3A8888&maxAgeInDays=90', 'IPv6 address is URL-encoded');
$net->calls = array();
$net->reply = array(429, array('retry-after' => '3600'), '{}');
$r = $ab->check('8.8.8.8');
t_ok($r['status'] === 'limited' && strpos($r['message'], '60 minutes') !== false, 'HTTP 429 maps to "limited" with the wait time');
$net->reply = array(401, array(), '{}');
$r = $ab->check('8.8.8.8');
t_ok($r['status'] === 'error' && strpos($r['message'], 'rejected the key') !== false, 'HTTP 401: key rejected');
$net->reply = array(500, array(), '{}');
t_ok($ab->check('8.8.8.8')['status'] === 'error', 'HTTP 500: error');
$net->reply = array(302, array('location' => 'https://evil.example/'), '');
t_ok($ab->check('8.8.8.8')['status'] === 'error' && count($net->calls) === 4, 'a redirect is never followed');
$net->reply = null;
t_ok($ab->check('8.8.8.8')['status'] === 'error', 'no connection: error');
foreach (array('not json', '{}', '{"data":[]}', '{"data":{"abuseConfidenceScore":"100"}}', '{"data":{"abuseConfidenceScore":1.5}}') as $b) {
	$net->reply = array(200, array(), $b);
	t_eq($ab->check('8.8.8.8')['status'], 'error', 'unreadable answer: ' . substr($b, 0, 40));
}
$net->reply = array(200, array(), json_encode(array('data' => array('abuseConfidenceScore' => 250, 'countryCode' => '<b>', 'totalReports' => -5, 'isp' => str_repeat('x', 500)))));
$r = $ab->check('8.8.8.8');
t_ok($r['status'] === 'ok' && $r['score'] === 100 && $r['country'] === '' && $r['total_reports'] === 0 && strlen($r['isp']) === 120, 'out-of-range values are clamped or dropped');
/* the key never appears in any message */
$all = array();
foreach (array(array(429, array(), '{}'), array(401, array(), '{}'), array(500, array(), '{}'), array(302, array(), ''), null, array(200, array(), 'x')) as $rep) {
	$net->reply = $rep;
	$all[] = json_encode($ab->check('8.8.8.8'));
}
t_ok(strpos(implode(' ', $all), $KEY) === false, 'the key never appears in an error message');
FlowGuardAbuse::removeKey($kf);
t_eq(is_file($kf), false, 'key removed');
$r = $ab->check('8.8.8.8');
t_ok($r['status'] === 'error' && strpos($r['message'], 'no AbuseIPDB key') !== false, 'check without a key says so');
t_eq(FlowGuardAbuse::removeKey($kf), true, 'removing a missing key is fine');
$abBad = new FlowGuardAbuse(array($net, 'http'), function ($h) { return array('10.9.9.9'); }, $kf);
FlowGuardAbuse::storeKey($kf, $KEY);
$net->calls = array();
t_ok($abBad->check('8.8.8.8')['status'] === 'error' && $net->calls === array(), 'if the API host resolved to a private address nothing is sent');
t_ok(is_callable(array('FlowGuardRdap', 'phpHttp')), 'production HTTP helper present');
t_eq(FlowGuardRdap::headerLines(array('Key' => "a\r\nX-Evil: 1", 'bad name' => 'x', 'N' => 5)), "Key: aX-Evil: 1\r\n", 'header injection is impossible (line breaks removed, bad names dropped)');

/* ---- storage: reputation cache, usage counter ------------------------------------------------------------------------------ */
$st = FlowGuardStore::openWriter("$tmp/db/flowguard.db");
$NOW = 1790000000000;
$st->saveReputation('118.25.6.39', array('status' => 'ok', 'score' => 80, 'total_reports' => 3, 'country' => 'CN', 'isp' => 'Tencent', 'last_reported' => 'x', 'is_tor' => false, 'whitelisted' => false), $NOW);
$st->saveReputation('8.8.8.8', array('status' => 'ok', 'score' => 0), $NOW);
$st->saveReputation('1.1.1.1', array('status' => 'ok', 'score' => 30), $NOW);
$st->saveReputation('9.9.9.9', array('status' => 'error', 'message' => 'x'), $NOW);
$map = $st->intelligenceMap(array('118.25.6.39', '8.8.8.8', '1.1.1.1', '9.9.9.9', '4.4.4.4'), $NOW + 1000);
t_eq(array((int)$map['118.25.6.39']['abuse']['reputation_score'], $map['118.25.6.39']['abuse']['threat_class'], $map['118.25.6.39']['abuse']['country']), array(80, 'high', 'CN'), 'reputation cached and read back');
t_eq(array($map['8.8.8.8']['abuse']['threat_class'], $map['1.1.1.1']['abuse']['threat_class']), array('low', 'medium'), 'score bands low / medium / high');
t_eq(array($map['9.9.9.9']['abuse']['status'], $map['9.9.9.9']['abuse']['reputation_score']), array('error', null), 'an error is cached too (1 hour) without a score');
t_ok(!isset($map['4.4.4.4']), 'unknown address: no entry');
$map = $st->intelligenceMap(array('118.25.6.39', '9.9.9.9'), $NOW + 3600001);
t_ok(!isset($map['9.9.9.9']) && isset($map['118.25.6.39']), 'errors expire after 1 hour, good answers after 24 hours');
$map = $st->intelligenceMap(array('118.25.6.39'), $NOW + 86400001);
t_ok(!isset($map['118.25.6.39']), 'a good answer expires after 24 hours');
$p = json_decode($st->one("SELECT payload_json AS p FROM destination_intelligence WHERE ip='118.25.6.39' AND provider='abuseipdb'")['p'], true);
t_eq($p['total_reports'], 3, 'extra fields kept in the payload');
t_eq($st->usageToday('abuseipdb', $NOW), 0, 'usage counter starts at 0');
$st->usageBump('abuseipdb', $NOW);
$st->usageBump('abuseipdb', $NOW + 1000);
t_eq($st->usageToday('abuseipdb', $NOW + 2000), 2, 'usage counter counts');
t_eq($st->usageToday('abuseipdb', $NOW + 86400000), 0, 'usage counter resets on the next UTC day');
$st->usageBump('abuseipdb', $NOW + 86400000);
t_eq($st->usageToday('abuseipdb', $NOW + 86400000), 1, 'and starts again');
$st->close();

/* tidy */
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) {
	$f->isDir() && !$f->isLink() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
}
@rmdir($tmp);
t_finish('reputation');
