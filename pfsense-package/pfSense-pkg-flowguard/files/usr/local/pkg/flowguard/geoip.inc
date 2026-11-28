<?php
/*
 * geoip.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Country look-up for public IP addresses from the free DB-IP "IP to Country Lite"
 * database (Phase 6, ADR-025).
 *
 *   - Nothing is downloaded until an administrator presses "Update GeoIP database"
 *     on the Intelligence page. FlowGuard never fetches it by itself.
 *   - The only host contacted is download.db-ip.com (https, public addresses only,
 *     redirects followed by hand and re-checked, size capped).
 *   - The database is converted into a small SQLite file (/var/db/flowguard/geoip.db),
 *     built next to the live one and swapped in only if it passes sanity checks, so a
 *     bad or truncated download can never replace a good database.
 *   - Look-ups are local: no address ever leaves the firewall.
 *   - "Country" is DB-IP's estimate of where the address is used. It can be wrong,
 *     and it is NOT the same as the registration country shown by RDAP.
 *
 * Data: IP Geolocation by DB-IP (https://db-ip.com), licensed CC BY 4.0. The
 * attribution must stay visible wherever the data is shown (ui.inc / intel.php).
 * Pure PHP + sqlite3 + zlib; the network fetch is injected so tests need no network.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');
require_once('/usr/local/pkg/flowguard/netguard.inc');
require_once('/usr/local/pkg/flowguard/intelligence.inc');

final class FlowGuardGeo {
	const HOST = 'download.db-ip.com';
	const URL_FORMAT = 'https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz';
	const ATTRIBUTION_URL = 'https://db-ip.com';
	const MAX_DOWNLOAD = 33554432;		/* 32 MiB; the file is about 5 MB */
	const MAX_UNPACKED = 268435456;		/* 256 MiB of CSV text, a bomb guard */
	const MIN_ROWS = 100000;			/* a real database has several hundred thousand ranges */
	const MAX_ROWS = 3000000;
	const FETCH_TIMEOUT = 120;

	/** @var SQLite3 */
	private $db;

	private function __construct(SQLite3 $db) {
		$this->db = $db;
	}

	/** Open an installed database read-only, or null if there is none (or it is damaged). */
	public static function open($path) {
		if (!is_file($path) || is_link($path)) {
			return null;
		}
		try {
			$db = new SQLite3($path, SQLITE3_OPEN_READONLY);
			$db->busyTimeout(2000);
			if (!@$db->querySingle("SELECT 1 FROM sqlite_master WHERE name = 'geo_v4'")) {
				$db->close();
				return null;
			}
			return new FlowGuardGeo($db);
		} catch (Throwable $t) {
			return null;
		}
	}

	public function close() {
		$this->db->close();
	}

	/** Metadata of the installed database: source, month, fetched_at, rows_v4, rows_v6 (strings/ints). */
	public function meta() {
		$out = array();
		$r = $this->db->query("SELECT key, value FROM geo_meta");
		while ($r && ($row = $r->fetchArray(SQLITE3_ASSOC))) {
			$out[$row['key']] = $row['value'];
		}
		return $out;
	}

	/** Two-letter country code for a public address, or null (unknown, private, or not in the database). */
	public function lookup($ip) {
		$p = FlowGuardNet::parse($ip);
		if ($p === null || FlowGuardNet::classify($p) !== FlowGuardNet::PUBLIC_) {
			return null;
		}
		if (strlen($p) === 4) {
			$n = unpack('N', $p)[1];
			$st = $this->db->prepare("SELECT end_ip, cc FROM geo_v4 WHERE start_ip <= :i ORDER BY start_ip DESC LIMIT 1");
			$st->bindValue(':i', $n, SQLITE3_INTEGER);
			$row = $st->execute()->fetchArray(SQLITE3_ASSOC);
			if (!$row || (int)$row['end_ip'] < $n) {
				return null;
			}
		} else {
			$st = $this->db->prepare("SELECT end_ip, cc FROM geo_v6 WHERE start_ip <= :i ORDER BY start_ip DESC LIMIT 1");
			$st->bindValue(':i', $p, SQLITE3_BLOB);
			$row = $st->execute()->fetchArray(SQLITE3_ASSOC);
			if (!$row || strcmp((string)$row['end_ip'], $p) < 0) {
				return null;
			}
		}
		return $row['cc'] === 'ZZ' ? null : $row['cc'];
	}

	/* ------------------------------------------------------------- update */

	/**
	 * Download and install the database.
	 *   $fetch(url, destFile, maxBytes) -> array(status, headers) and writes the body to destFile
	 *   $resolve(host) -> list of address strings
	 * Returns array('ok' => bool, 'message' => string, 'rows_v4' =>, 'rows_v6' =>, 'month' => string).
	 * $minRows exists so tests can use a tiny database; production always uses MIN_ROWS.
	 */
	public static function update($path, $fetch, $resolve, $nowSec, $minRows = self::MIN_ROWS) {
		$guard = new FlowGuardUrlGuard($resolve, array(self::HOST));
		$tmp = $path . '.download';
		$months = array(gmdate('Y-m', $nowSec), gmdate('Y-m', strtotime('first day of last month', $nowSec)));
		$got = null;
		$problem = 'the database could not be downloaded';
		foreach ($months as $month) {
			$url = sprintf(self::URL_FORMAT, $month);
			for ($hop = 0; $hop <= 3; $hop++) {
				$why = $guard->problem($url);
				if ($why !== null) {
					$problem = 'refused to fetch ' . substr($url, 0, 120) . ': ' . $why;
					break;
				}
				@unlink($tmp);
				try {
					$r = call_user_func($fetch, $url, $tmp, self::MAX_DOWNLOAD);
				} catch (Throwable $t) {
					$r = null;
				}
				if (!is_array($r)) {
					$problem = 'the download failed (no connection, or the server did not answer)';
					break;
				}
				list($status, $headers) = $r;
				if ($status >= 300 && $status < 400 && isset($headers['location'])) {
					$url = $headers['location'];
					continue;
				}
				if ($status === 200 && is_file($tmp) && filesize($tmp) > 0) {
					$got = $month;
				} elseif ($status === 404) {
					$problem = 'DB-IP has not published ' . $month . ' yet';
				} else {
					$problem = 'DB-IP answered with HTTP status ' . (int)$status;
				}
				break;
			}
			if ($got !== null) {
				break;
			}
		}
		if ($got === null) {
			@unlink($tmp);
			return array('ok' => false, 'message' => $problem, 'rows_v4' => 0, 'rows_v6' => 0, 'month' => '');
		}
		$res = self::install($path, $tmp, $got, $nowSec, $minRows);
		@unlink($tmp);
		return $res;
	}

	/** Convert a downloaded csv.gz into the SQLite file and swap it in. Public for tests. */
	public static function install($path, $gzFile, $month, $nowSec, $minRows = self::MIN_ROWS) {
		$fail = function ($m) {
			return array('ok' => false, 'message' => $m, 'rows_v4' => 0, 'rows_v6' => 0, 'month' => '');
		};
		if (!function_exists('gzopen')) {
			return $fail('PHP zlib support is missing; cannot read the database');
		}
		$fh = @gzopen($gzFile, 'rb');
		if (!$fh) {
			return $fail('the downloaded file is not readable');
		}
		$dir = dirname($path);
		if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
			gzclose($fh);
			return $fail('cannot create ' . $dir);
		}
		$new = $path . '.new';
		foreach (array($new, $new . '-journal', $new . '-wal', $new . '-shm') as $f) {
			@unlink($f);
		}
		try {
			$db = new SQLite3($new);
			$db->exec('PRAGMA journal_mode = OFF');
			$db->exec('PRAGMA synchronous = OFF');
			$db->exec("CREATE TABLE geo_v4 (start_ip INTEGER PRIMARY KEY, end_ip INTEGER NOT NULL, cc TEXT NOT NULL) WITHOUT ROWID");
			$db->exec("CREATE TABLE geo_v6 (start_ip BLOB PRIMARY KEY, end_ip BLOB NOT NULL, cc TEXT NOT NULL) WITHOUT ROWID");
			$db->exec("CREATE TABLE geo_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID");
			$i4 = $db->prepare("INSERT OR REPLACE INTO geo_v4 VALUES (:s, :e, :c)");
			$i6 = $db->prepare("INSERT OR REPLACE INTO geo_v6 VALUES (:s, :e, :c)");
			$db->exec('BEGIN');
			$n4 = 0;
			$n6 = 0;
			$bad = 0;
			$bytes = 0;
			while (($line = gzgets($fh, 4096)) !== false) {
				$bytes += strlen($line);
				if ($bytes > self::MAX_UNPACKED || $n4 + $n6 > self::MAX_ROWS) {
					throw new RuntimeException('the database is larger than expected');
				}
				$line = trim($line);
				if ($line === '') {
					continue;
				}
				$f = explode(',', str_replace('"', '', $line));
				if (count($f) !== 3) {
					$bad++;
					continue;
				}
				$a = FlowGuardNet::parse(trim($f[0]));
				$b = FlowGuardNet::parse(trim($f[1]));
				$cc = strtoupper(trim($f[2]));
				if ($a === null || $b === null || strlen($a) !== strlen($b) || !preg_match('/\A[A-Z]{2}\z/', $cc) || strcmp($a, $b) > 0) {
					$bad++;
					continue;
				}
				if (strlen($a) === 4) {
					$i4->bindValue(':s', unpack('N', $a)[1], SQLITE3_INTEGER);
					$i4->bindValue(':e', unpack('N', $b)[1], SQLITE3_INTEGER);
					$i4->bindValue(':c', $cc, SQLITE3_TEXT);
					$i4->execute();
					$n4++;
				} else {
					$i6->bindValue(':s', $a, SQLITE3_BLOB);
					$i6->bindValue(':e', $b, SQLITE3_BLOB);
					$i6->bindValue(':c', $cc, SQLITE3_TEXT);
					$i6->execute();
					$n6++;
				}
			}
			gzclose($fh);
			if ($n4 + $n6 < $minRows) {
				throw new RuntimeException('the file has only ' . ($n4 + $n6) . ' ranges (expected hundreds of thousands): not installed');
			}
			if ($bad > 100 && $bad * 100 > ($n4 + $n6)) {
				throw new RuntimeException('too many unreadable lines (' . $bad . '): not installed');
			}
			$meta = array('source' => 'DB-IP IP to Country Lite (CC BY 4.0, https://db-ip.com)', 'month' => $month,
			    'fetched_at' => (string)$nowSec, 'rows_v4' => (string)$n4, 'rows_v6' => (string)$n6, 'skipped' => (string)$bad);
			$m = $db->prepare("INSERT INTO geo_meta VALUES (:k, :v)");
			foreach ($meta as $k => $v) {
				$m->bindValue(':k', $k);
				$m->bindValue(':v', $v);
				$m->execute();
			}
			$db->exec('COMMIT');
			if ($db->querySingle('PRAGMA integrity_check') !== 'ok') {
				throw new RuntimeException('the new database failed its integrity check');
			}
			$db->close();
		} catch (Throwable $t) {
			if (is_resource($fh)) {
				@gzclose($fh);
			}
			if (isset($db)) {
				@$db->close();
			}
			foreach (array($new, $new . '-journal') as $f) {
				@unlink($f);
			}
			return $fail($t->getMessage());
		}
		@chmod($new, 0644);
		if (!@rename($new, $path)) {
			@unlink($new);
			return $fail('could not move the new database into place');
		}
		return array('ok' => true, 'message' => 'installed ' . ($n4 + $n6) . ' ranges (' . $month . ')', 'rows_v4' => $n4, 'rows_v6' => $n6, 'month' => $month);
	}

	/* ---------------------------------------------------- production wiring */

	/** The real download to a file. Never follows redirects. Returns array(status, headers) or null. */
	public static function phpFetchToFile($url, $dest, $maxBytes) {
		$ctx = stream_context_create(array(
		    'http' => array('method' => 'GET', 'timeout' => self::FETCH_TIMEOUT, 'follow_location' => 0, 'max_redirects' => 0,
		        'ignore_errors' => true, 'protocol_version' => 1.1,
		        'header' => "Accept: */*\r\nUser-Agent: FlowGuard-pfSense\r\nConnection: close\r\n"),
		    'ssl' => FlowGuardRdap::sslOptions()));
		$in = @fopen($url, 'rb', false, $ctx);
		if ($in === false) {
			return null;
		}
		stream_set_timeout($in, self::FETCH_TIMEOUT);
		$meta = stream_get_meta_data($in);
		$status = null;
		$headers = array();
		foreach (isset($meta['wrapper_data']) && is_array($meta['wrapper_data']) ? $meta['wrapper_data'] : array() as $line) {
			if (!is_string($line)) {
				continue;
			}
			if (preg_match('#\AHTTP/\S+\s+(\d{3})#', $line, $m)) {
				$status = (int)$m[1];
				$headers = array();
			} elseif (($pos = strpos($line, ':')) !== false) {
				$headers[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
			}
		}
		if ($status !== 200) {
			fclose($in);
			return $status === null ? null : array($status, $headers);
		}
		$out = @fopen($dest, 'wb');
		if ($out === false) {
			fclose($in);
			return null;
		}
		@chmod($dest, 0600);
		$total = 0;
		while (!feof($in)) {
			$chunk = fread($in, 65536);
			if ($chunk === false || $chunk === '') {
				if (stream_get_meta_data($in)['timed_out']) {
					fclose($in);
					fclose($out);
					@unlink($dest);
					return null;
				}
				break;
			}
			$total += strlen($chunk);
			if ($total > $maxBytes) {
				fclose($in);
				fclose($out);
				@unlink($dest);
				return array(413, array());
			}
			fwrite($out, $chunk);
		}
		fclose($in);
		fclose($out);
		return array(200, $headers);
	}
}
