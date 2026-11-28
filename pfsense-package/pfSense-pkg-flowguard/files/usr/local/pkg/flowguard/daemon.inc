<?php
/*
 * daemon.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * The brain of flowguardd (ADR-023): takes datagrams, runs the engine, writes
 * rows to SQLite in batches, enforces the disk guard (ADR-022), runs
 * maintenance and reports health. It owns no socket and no signal handler, so
 * tests can drive it with a fake clock and fake disk figures.
 */

require_once('/usr/local/pkg/flowguard/engine.inc');
require_once('/usr/local/pkg/flowguard/storage.inc');
require_once('/usr/local/pkg/flowguard/resolver.inc');
require_once('/usr/local/pkg/flowguard/detection.inc');

final class FlowGuardDaemon {
	public $counters = array(
		'datagrams' => 0, 'rejected_peer' => 0, 'rows_written' => 0, 'rows_duplicate' => 0,
		'rows_dropped_paused' => 0, 'write_errors' => 0, 'maintenance_runs' => 0, 'alerts_created' => 0,
	);

	private $cfg;
	private $store;
	private $engine;
	private $diskFn;
	private $startSec;
	private $lastMaint = 0.0;
	private $lastHealth = 0.0;
	private $lastIdent = 0.0;
	private $lastDetectHour = 0;
	private $paused = false;
	private $pauseReasons = array();
	private $lastWriteError = '';
	private $peerLogged = 0.0;
	private $expiryHook = null;
	private $lastExpiry = 0.0;

	/**
	 * $diskFn: callable(path) => array(free_bytes, total_bytes); defaults to the
	 * real filesystem. Tests inject fake figures.
	 */
	public function __construct(array $cfg, FlowGuardStore $store, $now, $diskFn = null) {
		$this->cfg = $cfg;
		$this->store = $store;
		$this->engine = new FlowGuardEngine($cfg);
		$this->startSec = $now;
		$this->diskFn = $diskFn !== null ? $diskFn : array('FlowGuardDaemon', 'realDisk');
	}

	public static function realDisk($path) {
		$dir = is_dir($path) ? $path : dirname($path);
		return array((float)@disk_free_space($dir), (float)@disk_total_space($dir));
	}

	/**
	 * Temporary blocks (Phase 7): every 30 s the daemon checks whether any block has expired and calls
	 * $hook(expiredCount). The hook only STARTS the expiry helper (a separate process); the daemon never
	 * changes the firewall itself. $hook is also called with 0 so it can reap a finished helper.
	 */
	public function setExpiryHook($hook) {
		$this->expiryHook = $hook;
	}

	public function isPaused() {
		return $this->paused;
	}

	public function pauseReasons() {
		return $this->pauseReasons;
	}

	public function engine() {
		return $this->engine;
	}

	/** One UDP datagram. Only loopback is accepted (softflowd on this firewall). */
	public function ingest($data, $peerHost, $now) {
		$this->counters['datagrams']++;
		if ($peerHost !== FLOWGUARD_LISTEN_HOST) {
			$this->counters['rejected_peer']++;
			return 0;
		}
		return $this->engine->handleDatagram($data, $now);
	}

	/** Write what is ready. Call about once per second. */
	public function tick($now, $force = false) {
		$rows = $this->engine->flushReady($now, $force);
		$nowMs = (int)($now * 1000);

		$d = call_user_func($this->diskFn, $this->cfg['db_file']);
		$pol = FlowGuardStore::diskPolicy($d[0], $d[1], $this->store->sizeBytes(),
		    (int)$this->cfg['max_db_mb'], !empty($this->cfg['ram_disk']));
		$this->paused = $pol['pause'];
		$this->pauseReasons = $pol['reasons'];

		if ($rows) {
			if ($this->paused) {
				$this->counters['rows_dropped_paused'] += count($rows);
			} else {
				try {
					list($ins, $dup) = $this->store->insertRows($rows, $nowMs);
					$this->counters['rows_written'] += $ins;
					$this->counters['rows_duplicate'] += $dup;
				} catch (Throwable $e) {
					$this->counters['write_errors']++;
					$this->lastWriteError = substr($e->getMessage(), 0, 200);
				}
			}
		}

		if ($now - $this->lastMaint >= 60.0 || ($this->paused && $now - $this->lastMaint >= 10.0)) {
			$this->lastMaint = $now;
			$this->maintenance($nowMs);
		}
		if ($now - $this->lastIdent >= 300.0) {
			$this->lastIdent = $now;
			$this->learnIdentities();
		}
		/* anomaly rules: once per hour, shortly after the hour has completed */
		$hourNow = intdiv((int)$now, 3600);
		if ($hourNow !== $this->lastDetectHour && ((int)$now % 3600) >= 120) {
			$this->lastDetectHour = $hourNow;
			try {
				$this->counters['alerts_created'] += FlowGuardDetect::run($this->store, $nowMs);
			} catch (Throwable $e) {
				$this->lastWriteError = 'detection: ' . substr($e->getMessage(), 0, 180);
			}
		}
		if ($this->expiryHook !== null && $now - $this->lastExpiry >= 30.0) {
			$this->lastExpiry = $now;
			try {
				call_user_func($this->expiryHook, count($this->store->expiredBlocks($nowMs)));
			} catch (Throwable $e) {
				$this->lastWriteError = 'expiry: ' . substr($e->getMessage(), 0, 180);
			}
		}
		if ($now - $this->lastHealth >= 10.0) {
			$this->lastHealth = $now;
			$this->writeHealth($nowMs);
		}
	}

	private function maintenance($nowMs) {
		try {
			$this->store->maintain($nowMs, array('raw_days' => $this->cfg['raw_days'],
			    'hourly_days' => $this->cfg['hourly_days'], 'daily_days' => $this->cfg['daily_days'],
			    'max_db_mb' => $this->cfg['max_db_mb']));
			$this->counters['maintenance_runs']++;
		} catch (Throwable $e) {
			$this->counters['write_errors']++;
			$this->lastWriteError = 'maintenance: ' . substr($e->getMessage(), 0, 180);
		}
	}

	public function learnIdentities() {
		try {
			$hosts = $this->store->all('SELECT DISTINCT source_ip FROM host_inventory ORDER BY last_seen_ms DESC LIMIT 2000');
			$ips = array();
			foreach ($hosts as $h) {
				$ips[] = $h['source_ip'];
			}
			$ids = flowguard_identities($ips, flowguard_parse_arp(flowguard_read_arp_table()),
			    flowguard_parse_dhcpd_leases(flowguard_read_dhcp_leases()));
			foreach ($ids as $ip => $id) {
				$this->store->updateHostIdentity($ip, (string)$id[0], (string)$id[1]);
			}
		} catch (Throwable $e) {
			$this->lastWriteError = 'identity: ' . substr($e->getMessage(), 0, 180);
		}
	}

	public function writeHealth($nowMs) {
		$ds = $this->engine->decoderStats();
		$ec = $this->engine->counters;
		$m = array('counters' => $this->counters + $ec, 'decoder' => $ds,
		    'pending_legs' => $this->engine->pendingLegs(), 'paired' => $this->engine->pairedCount,
		    'single' => $this->engine->singleCount, 'memory_bytes' => memory_get_usage(true),
		    'uptime_s' => (int)($nowMs / 1000 - $this->startSec), 'last_error' => $this->lastWriteError);
		$status = 'ok';
		$detail = 'collecting';
		if ($ec['unmapped_ifindex'] > 0 && $this->counters['rows_written'] === 0) {
			$status = 'degraded';
			$detail = 'flows arrive but the interface index is not mapped (check softflowd interface order)';
		}
		if ($this->counters['write_errors'] > 0 && $this->lastWriteError !== '') {
			$status = 'degraded';
			$detail = 'write error: ' . $this->lastWriteError;
		}
		if ($this->paused) {
			$status = 'degraded';
			$detail = 'writes paused: ' . implode('; ', $this->pauseReasons);
		}
		try {
			$this->store->setHealth('collector', $status, $detail, $m, $nowMs);
			$d = call_user_func($this->diskFn, $this->cfg['db_file']);
			$this->store->setHealth('storage', $this->paused ? 'degraded' : 'ok',
			    $this->paused ? implode('; ', $this->pauseReasons) : 'within limits',
			    array('db_bytes' => $this->store->sizeBytes(), 'max_db_mb' => $this->cfg['max_db_mb'],
			    'disk_free' => $d[0], 'disk_total' => $d[1], 'paused' => $this->paused), $nowMs);
		} catch (Throwable $e) {
			$this->lastWriteError = 'health: ' . substr($e->getMessage(), 0, 180);
		}
	}

	/** Final flush at shutdown: everything still waiting is written. */
	public function shutdown($now) {
		$this->tick($now, true);
		try {
			$this->store->setHealth('collector', 'down', 'stopped', array(), (int)($now * 1000));
		} catch (Throwable $e) {
		}
	}
}
