<?php
/*
 * storage.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Embedded SQLite 3 storage (ADR-021, ADR-022, docs/DATA_MODEL.md, schema v1).
 * One writer (flowguardd) and many readers (WebGUI pages, dashboard widget).
 * Pure PHP + the sqlite3 extension; no pfSense function is called.
 *
 * Safety properties (all covered by tests/php/storage_test.php):
 *  - every value reaches SQL through bound parameters; ORDER BY columns come
 *    from fixed whitelists;
 *  - network_flows.event_id is UNIQUE and aggregates are updated only when the
 *    row was really inserted, so replayed rows never double count;
 *  - aggregates cover observation_role='lan' with direction outbound/inbound
 *    only (WAN observations are never summed into host totals, ADR-011);
 *  - raw rows are pruned by age, then by size cap (ADR-022); audit_log is
 *    never deleted or updated by this code.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');

final class FlowGuardStore {
	const SCHEMA_VERSION = 3;

	/** @var SQLite3 */
	private $db;
	private $path;
	private $readonly;
	private $stmts = array();

	/* Well-known TCP/UDP ports -> a hint, NOT proof of the application. */
	private static $portHints = array(
		'6/20' => 'FTP-data', '6/21' => 'FTP', '6/22' => 'SSH', '6/23' => 'Telnet', '6/25' => 'SMTP',
		'6/53' => 'DNS', '17/53' => 'DNS', '6/80' => 'HTTP', '6/110' => 'POP3', '6/143' => 'IMAP',
		'17/123' => 'NTP', '6/443' => 'HTTPS', '17/443' => 'QUIC/HTTP3', '6/465' => 'SMTPS',
		'6/587' => 'SMTP-submission', '6/853' => 'DNS-over-TLS', '6/993' => 'IMAPS', '6/995' => 'POP3S',
		'6/3389' => 'RDP', '17/5353' => 'mDNS', '17/1900' => 'SSDP', '17/67' => 'DHCP', '17/68' => 'DHCP',
		'17/51820' => 'WireGuard', '6/8080' => 'HTTP-alt', '6/8443' => 'HTTPS-alt',
	);

	public static function portHint($protocol, $port) {
		$k = $protocol . '/' . $port;
		if (isset(self::$portHints[$k])) {
			return self::$portHints[$k];
		}
		if ($protocol === 1) {
			return 'ICMP';
		}
		if ($protocol === 58) {
			return 'ICMPv6';
		}
		return 'Unknown';
	}

	private function __construct($db, $path, $readonly) {
		$this->db = $db;
		$this->path = $path;
		$this->readonly = $readonly;
	}

	/** Open for the single writer. Creates the directory (0700) and files (0600). */
	public static function openWriter($path) {
		$dir = dirname($path);
		if (!is_dir($dir)) {
			if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
				throw new RuntimeException("cannot create $dir");
			}
		}
		@chmod($dir, 0700);
		$old = umask(0077);
		try {
			$db = new SQLite3($path, SQLITE3_OPEN_READWRITE | SQLITE3_OPEN_CREATE);
		} finally {
			umask($old);
		}
		$db->enableExceptions(true);
		$db->busyTimeout(5000);
		/* auto_vacuum must be set before the first table exists */
		$db->exec('PRAGMA auto_vacuum = INCREMENTAL');
		$db->exec('PRAGMA journal_mode = WAL');
		$db->exec('PRAGMA synchronous = NORMAL');
		$db->exec('PRAGMA foreign_keys = ON');
		$db->exec('PRAGMA temp_store = MEMORY');
		$db->exec('PRAGMA wal_autocheckpoint = 1000');
		$s = new self($db, $path, false);
		$s->initSchema();
		foreach (array($path, $path . '-wal', $path . '-shm') as $f) {
			if (file_exists($f)) {
				@chmod($f, 0600);
			}
		}
		return $s;
	}

	/**
	 * Short-lived writer for WebGUI actions (acknowledge an alert, store a reverse
	 * DNS answer). Never creates the database or the schema; waits for the daemon.
	 */
	public static function openShortWriter($path) {
		if (!is_file($path)) {
			return null;
		}
		$db = new SQLite3($path, SQLITE3_OPEN_READWRITE);
		$db->enableExceptions(true);
		$db->busyTimeout(5000);
		return new self($db, $path, false);
	}

	/** Open read-only (WebGUI). Returns null if the database does not exist yet. */
	public static function openReader($path) {
		if (!is_file($path)) {
			return null;
		}
		$db = new SQLite3($path, SQLITE3_OPEN_READONLY);
		$db->enableExceptions(true);
		$db->busyTimeout(3000);
		return new self($db, $path, true);
	}

	public function close() {
		$this->stmts = array();
		$this->db->close();
	}

	public function path() {
		return $this->path;
	}

	/* -------------------------------------------------------------- schema */

	private function initSchema() {
		$this->db->exec('BEGIN');
		$this->db->exec("CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID");
		$this->db->exec("CREATE TABLE IF NOT EXISTS network_flows (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			event_id TEXT NOT NULL UNIQUE,
			ingest_time_ms INTEGER NOT NULL,
			flow_start_ms INTEGER NOT NULL,
			flow_end_ms INTEGER NOT NULL,
			duration_ms INTEGER NOT NULL,
			exporter_id TEXT NOT NULL,
			observation_interface TEXT NOT NULL,
			observation_role TEXT NOT NULL CHECK (observation_role IN ('lan','wan','other')),
			source_ip TEXT NOT NULL,
			source_port INTEGER NOT NULL,
			destination_ip TEXT NOT NULL,
			destination_port INTEGER NOT NULL,
			protocol INTEGER NOT NULL,
			direction TEXT NOT NULL CHECK (direction IN ('outbound','inbound','lan_to_lan','other')),
			pairing_status TEXT NOT NULL CHECK (pairing_status IN ('single_direction','paired')),
			bytes_sent INTEGER NOT NULL,
			bytes_received INTEGER NOT NULL,
			packets_sent INTEGER NOT NULL,
			packets_received INTEGER NOT NULL,
			tcp_flags INTEGER NOT NULL DEFAULT 0,
			application_hint TEXT NOT NULL DEFAULT 'Unknown',
			time_approx INTEGER NOT NULL DEFAULT 0)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_flows_start ON network_flows (flow_start_ms DESC)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_flows_src_start ON network_flows (source_ip, flow_start_ms DESC)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_flows_dst_start ON network_flows (destination_ip, flow_start_ms DESC)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_flows_iface_start ON network_flows (observation_interface, flow_start_ms DESC)");

		foreach (array('hourly_flow_aggregates' => 'hour_ts', 'daily_destination_aggregates' => 'day_ts') as $t => $ts) {
			$maxbps = ($t === 'daily_destination_aggregates') ? 'max_bps INTEGER NOT NULL DEFAULT 0,' : '';
			$this->db->exec("CREATE TABLE IF NOT EXISTS $t (
				$ts INTEGER NOT NULL,
				source_ip TEXT NOT NULL,
				destination_ip TEXT NOT NULL,
				protocol INTEGER NOT NULL,
				destination_port INTEGER NOT NULL,
				flow_count INTEGER NOT NULL DEFAULT 0,
				sum_bytes_sent INTEGER NOT NULL DEFAULT 0,
				sum_bytes_received INTEGER NOT NULL DEFAULT 0,
				sum_packets_sent INTEGER NOT NULL DEFAULT 0,
				sum_packets_received INTEGER NOT NULL DEFAULT 0,
				$maxbps
				first_seen_ms INTEGER NOT NULL,
				last_seen_ms INTEGER NOT NULL,
				PRIMARY KEY (source_ip, $ts, destination_ip, protocol, destination_port)) WITHOUT ROWID");
		}
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_hourly_ts ON hourly_flow_aggregates (hour_ts DESC)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_hourly_dst ON hourly_flow_aggregates (destination_ip, hour_ts DESC)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_daily_ts ON daily_destination_aggregates (day_ts DESC)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_daily_dst ON daily_destination_aggregates (destination_ip, day_ts DESC)");

		$this->db->exec("CREATE TABLE IF NOT EXISTS interface_hourly_aggregates (
			hour_ts INTEGER NOT NULL,
			observation_interface TEXT NOT NULL,
			observation_role TEXT NOT NULL,
			direction TEXT NOT NULL,
			flow_count INTEGER NOT NULL DEFAULT 0,
			sum_bytes_sent INTEGER NOT NULL DEFAULT 0,
			sum_bytes_received INTEGER NOT NULL DEFAULT 0,
			sum_packets_sent INTEGER NOT NULL DEFAULT 0,
			sum_packets_received INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (observation_interface, hour_ts, direction)) WITHOUT ROWID");

		$this->db->exec("CREATE TABLE IF NOT EXISTS host_inventory (
			source_ip TEXT NOT NULL,
			observation_interface TEXT NOT NULL,
			mac_address TEXT,
			hostname TEXT,
			first_seen_ms INTEGER NOT NULL,
			last_seen_ms INTEGER NOT NULL,
			total_bytes_sent INTEGER NOT NULL DEFAULT 0,
			total_bytes_received INTEGER NOT NULL DEFAULT 0,
			total_flows INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (source_ip, observation_interface)) WITHOUT ROWID");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_hosts_last_seen ON host_inventory (last_seen_ms DESC)");

		$this->db->exec("CREATE TABLE IF NOT EXISTS destination_intelligence (
			ip TEXT NOT NULL,
			provider TEXT NOT NULL,
			fetched_at_ms INTEGER NOT NULL,
			expires_at_ms INTEGER NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('ok','unavailable','error','disabled')),
			registry TEXT, country TEXT, network_range TEXT, organization TEXT,
			asn INTEGER, asn_org TEXT, abuse_contact TEXT, reverse_dns TEXT,
			reputation_score INTEGER, threat_class TEXT,
			confidence TEXT NOT NULL DEFAULT 'unknown',
			payload_json TEXT NOT NULL DEFAULT '{}',
			PRIMARY KEY (ip, provider)) WITHOUT ROWID");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_intel_expires ON destination_intelligence (expires_at_ms)");

		$this->db->exec("CREATE TABLE IF NOT EXISTS security_alerts (
			alert_id TEXT PRIMARY KEY,
			created_at_ms INTEGER NOT NULL,
			updated_at_ms INTEGER NOT NULL,
			rule_name TEXT NOT NULL,
			severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
			source_ip TEXT NOT NULL,
			destination_ip TEXT,
			observed_behavior TEXT NOT NULL,
			baseline_json TEXT NOT NULL DEFAULT '{}',
			evidence_json TEXT NOT NULL DEFAULT '{}',
			recommended_steps TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','closed')))");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_alerts_created ON security_alerts (created_at_ms DESC)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_alerts_src ON security_alerts (source_ip, created_at_ms DESC)");

		$this->db->exec("CREATE TABLE IF NOT EXISTS audit_log (
			event_id TEXT PRIMARY KEY,
			occurred_at_ms INTEGER NOT NULL,
			actor TEXT NOT NULL,
			actor_ip TEXT NOT NULL,
			action TEXT NOT NULL,
			mode TEXT NOT NULL,
			source_ip TEXT, destination_ip TEXT, block_scope TEXT,
			reason TEXT NOT NULL DEFAULT '',
			intelligence_json TEXT NOT NULL DEFAULT '{}',
			previous_state_json TEXT NOT NULL DEFAULT '{}',
			new_state_json TEXT NOT NULL DEFAULT '{}',
			firewall_result TEXT NOT NULL CHECK (firewall_result IN ('not_applicable','success','failed','verify_failed')),
			expires_at_ms INTEGER,
			rollback_status TEXT NOT NULL CHECK (rollback_status IN ('not_needed','succeeded','failed')),
			config_hash_before TEXT NOT NULL DEFAULT '',
			config_hash_after TEXT NOT NULL DEFAULT '')");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log (occurred_at_ms DESC)");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_audit_dst ON audit_log (destination_ip, occurred_at_ms DESC)");

		$this->db->exec("CREATE TABLE IF NOT EXISTS system_health (
			component TEXT PRIMARY KEY,
			checked_at_ms INTEGER NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('ok','degraded','down')),
			detail TEXT NOT NULL DEFAULT '',
			metrics_json TEXT NOT NULL DEFAULT '{}') WITHOUT ROWID");

		$this->createBlockSchema();

		/* schemas 2 and 3 only add tables/columns: raise the stored version, never lower it */
		$st = $this->db->prepare("INSERT INTO schema_meta (key, value) VALUES ('schema_version', :v)
			ON CONFLICT (key) DO UPDATE SET value = CASE WHEN CAST(value AS INTEGER) < :n THEN :v ELSE value END");
		$st->bindValue(':v', (string)self::SCHEMA_VERSION, SQLITE3_TEXT);
		$st->bindValue(':n', self::SCHEMA_VERSION, SQLITE3_INTEGER);
		$st->execute();
		$this->db->exec('COMMIT');

		$v = (int)$this->db->querySingle("SELECT value FROM schema_meta WHERE key='schema_version'");
		if ($v > self::SCHEMA_VERSION) {
			throw new RuntimeException("database schema $v is newer than this FlowGuard (" . self::SCHEMA_VERSION . ')');
		}
	}

	/** Blocked addresses (Phase 7). Idempotent; also called by the short writer for databases created by 0.2.0. */
	private function createBlockSchema() {
		$this->db->exec("CREATE TABLE IF NOT EXISTS blocked_ips (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ip TEXT NOT NULL,
			state TEXT NOT NULL CHECK (state IN ('active','removed')),
			reason TEXT NOT NULL DEFAULT '',
			blocked_at_ms INTEGER NOT NULL,
			blocked_by TEXT NOT NULL,
			blocked_from TEXT NOT NULL DEFAULT '',
			removed_at_ms INTEGER,
			removed_by TEXT,
			removal_reason TEXT,
			states_killed INTEGER NOT NULL DEFAULT 0,
			expires_at_ms INTEGER)");
		/* schema 3: temporary blocks. Databases created by 0.2.0/0.3.0 lack the column. */
		if (!$this->hasBlockExpiry()) {
			$this->db->exec("ALTER TABLE blocked_ips ADD COLUMN expires_at_ms INTEGER");
		}
		$this->db->exec("CREATE UNIQUE INDEX IF NOT EXISTS uq_blocked_active ON blocked_ips (ip) WHERE state = 'active'");
		$this->db->exec("CREATE INDEX IF NOT EXISTS idx_blocked_state ON blocked_ips (state, blocked_at_ms DESC)");
	}

	/** Short writers never create the schema, except this one additive table. */
	public function ensureBlockSchema() {
		if ($this->readonly) {
			return;
		}
		$this->createBlockSchema();
	}

	/* ----------------------------------------------------------- low level */

	private function prep($name, $sql) {
		if (!isset($this->stmts[$name])) {
			$this->stmts[$name] = $this->db->prepare($sql);
		}
		$this->stmts[$name]->reset();
		$this->stmts[$name]->clear();
		return $this->stmts[$name];
	}

	private static function bindAll(SQLite3Stmt $st, array $params) {
		foreach ($params as $k => $v) {
			if (is_int($v)) {
				$st->bindValue(':' . $k, $v, SQLITE3_INTEGER);
			} elseif ($v === null) {
				$st->bindValue(':' . $k, null, SQLITE3_NULL);
			} else {
				$st->bindValue(':' . $k, (string)$v, SQLITE3_TEXT);
			}
		}
	}

	/** Run a SELECT and return all rows. */
	public function all($sql, array $params = array()) {
		$st = $this->db->prepare($sql);
		self::bindAll($st, $params);
		$res = $st->execute();
		$rows = array();
		while (($r = $res->fetchArray(SQLITE3_ASSOC)) !== false) {
			$rows[] = $r;
		}
		$res->finalize();
		$st->close();
		return $rows;
	}

	public function one($sql, array $params = array()) {
		$r = $this->all($sql, $params);
		return $r ? $r[0] : null;
	}

	/* ------------------------------------------------------------- writing */

	/**
	 * Insert paired rows and update the aggregates in ONE transaction.
	 * Returns array(inserted, duplicates).
	 */
	public function insertRows(array $rows, $nowMs) {
		if ($this->readonly) {
			throw new LogicException('read-only connection');
		}
		if (!$rows) {
			return array(0, 0);
		}
		$ins = $this->prep('ins', "INSERT INTO network_flows (event_id, ingest_time_ms, flow_start_ms,
			flow_end_ms, duration_ms, exporter_id, observation_interface, observation_role, source_ip, source_port,
			destination_ip, destination_port, protocol, direction, pairing_status, bytes_sent, bytes_received,
			packets_sent, packets_received, tcp_flags, application_hint, time_approx)
			VALUES (:event_id, :ingest, :fs, :fe, :dur, :exp, :iface, :role, :sip, :sport, :dip, :dport, :proto,
			:dir, :pair, :bs, :br, :ps, :pr, :flags, :hint, :approx)
			ON CONFLICT (event_id) DO NOTHING");
		$inserted = 0;
		$dups = 0;
		$this->db->exec('BEGIN IMMEDIATE');
		try {
			foreach ($rows as $r) {
				$hint = $r['application_protocol'];
				if ($hint === 'Unknown') {
					$hint = self::portHint($r['protocol'], $r['destination_port']);
				}
				$ins->reset();
				$ins->clear();
				self::bindAll($ins, array(
					'event_id' => $r['event_id'], 'ingest' => (int)$nowMs,
					'fs' => $r['flow_start_ms'], 'fe' => $r['flow_end_ms'],
					'dur' => max(0, $r['flow_end_ms'] - $r['flow_start_ms']),
					'exp' => $r['exporter_id'], 'iface' => $r['interface'], 'role' => $r['role'],
					'sip' => $r['source_ip'], 'sport' => $r['source_port'],
					'dip' => $r['destination_ip'], 'dport' => $r['destination_port'],
					'proto' => $r['protocol'], 'dir' => $r['direction'], 'pair' => $r['pairing_status'],
					'bs' => $r['bytes_sent'], 'br' => $r['bytes_received'],
					'ps' => $r['packets_sent'], 'pr' => $r['packets_received'],
					'flags' => $r['tcp_flags'], 'hint' => $hint, 'approx' => $r['time_approx'] ? 1 : 0,
				));
				$ins->execute();
				if ($this->db->changes() !== 1) {
					$dups++;
					continue;
				}
				$inserted++;
				$this->rollup($r);
			}
			$this->db->exec('COMMIT');
		} catch (Throwable $e) {
			@$this->db->exec('ROLLBACK');
			/* a failed statement keeps its error until reset: drop all cached ones */
			foreach ($this->stmts as $st) {
				try {
					$st->close();
				} catch (Throwable $ignored) {
				}
			}
			$this->stmts = array();
			throw $e;
		}
		return array($inserted, $dups);
	}

	private function rollup(array $r) {
		$startS = intdiv($r['flow_start_ms'], 1000);
		$hour = $startS - ($startS % 3600);
		$day = $startS - ($startS % 86400);
		$dur = max(1, intdiv($r['flow_end_ms'] - $r['flow_start_ms'], 1000));

		/* per-interface view: every observation point, kept apart (never summed) */
		$st = $this->prep('if_up', "INSERT INTO interface_hourly_aggregates (hour_ts, observation_interface,
			observation_role, direction, flow_count, sum_bytes_sent, sum_bytes_received, sum_packets_sent,
			sum_packets_received) VALUES (:h, :i, :role, :d, 1, :bs, :br, :ps, :pr)
			ON CONFLICT (observation_interface, hour_ts, direction) DO UPDATE SET
			flow_count = flow_count + 1,
			sum_bytes_sent = sum_bytes_sent + excluded.sum_bytes_sent,
			sum_bytes_received = sum_bytes_received + excluded.sum_bytes_received,
			sum_packets_sent = sum_packets_sent + excluded.sum_packets_sent,
			sum_packets_received = sum_packets_received + excluded.sum_packets_received");
		self::bindAll($st, array('h' => $hour, 'i' => $r['interface'], 'role' => $r['role'],
		    'd' => $r['direction'], 'bs' => $r['bytes_sent'], 'br' => $r['bytes_received'],
		    'ps' => $r['packets_sent'], 'pr' => $r['packets_received']));
		$st->execute();

		/* host / destination totals: LAN observation of real client traffic only */
		if ($r['role'] !== 'lan' || ($r['direction'] !== 'outbound' && $r['direction'] !== 'inbound')) {
			return;
		}
		$common = array('sip' => $r['source_ip'], 'dip' => $r['destination_ip'], 'proto' => $r['protocol'],
		    'dport' => $r['destination_port'], 'bs' => $r['bytes_sent'], 'br' => $r['bytes_received'],
		    'ps' => $r['packets_sent'], 'pr' => $r['packets_received'],
		    'fs' => $r['flow_start_ms'], 'fe' => $r['flow_end_ms']);

		$st = $this->prep('hour_up', "INSERT INTO hourly_flow_aggregates (hour_ts, source_ip, destination_ip,
			protocol, destination_port, flow_count, sum_bytes_sent, sum_bytes_received, sum_packets_sent,
			sum_packets_received, first_seen_ms, last_seen_ms)
			VALUES (:h, :sip, :dip, :proto, :dport, 1, :bs, :br, :ps, :pr, :fs, :fe)
			ON CONFLICT (source_ip, hour_ts, destination_ip, protocol, destination_port) DO UPDATE SET
			flow_count = flow_count + 1,
			sum_bytes_sent = sum_bytes_sent + excluded.sum_bytes_sent,
			sum_bytes_received = sum_bytes_received + excluded.sum_bytes_received,
			sum_packets_sent = sum_packets_sent + excluded.sum_packets_sent,
			sum_packets_received = sum_packets_received + excluded.sum_packets_received,
			first_seen_ms = MIN(first_seen_ms, excluded.first_seen_ms),
			last_seen_ms = MAX(last_seen_ms, excluded.last_seen_ms)");
		self::bindAll($st, $common + array('h' => $hour));
		$st->execute();

		/* max_bps: the highest average rate of any single flow that day */
		$bps = intdiv(($r['bytes_sent'] + $r['bytes_received']) * 8, $dur);
		$st = $this->prep('day_up', "INSERT INTO daily_destination_aggregates (day_ts, source_ip, destination_ip,
			protocol, destination_port, flow_count, sum_bytes_sent, sum_bytes_received, sum_packets_sent,
			sum_packets_received, max_bps, first_seen_ms, last_seen_ms)
			VALUES (:d, :sip, :dip, :proto, :dport, 1, :bs, :br, :ps, :pr, :bps, :fs, :fe)
			ON CONFLICT (source_ip, day_ts, destination_ip, protocol, destination_port) DO UPDATE SET
			flow_count = flow_count + 1,
			sum_bytes_sent = sum_bytes_sent + excluded.sum_bytes_sent,
			sum_bytes_received = sum_bytes_received + excluded.sum_bytes_received,
			sum_packets_sent = sum_packets_sent + excluded.sum_packets_sent,
			sum_packets_received = sum_packets_received + excluded.sum_packets_received,
			max_bps = MAX(max_bps, excluded.max_bps),
			first_seen_ms = MIN(first_seen_ms, excluded.first_seen_ms),
			last_seen_ms = MAX(last_seen_ms, excluded.last_seen_ms)");
		self::bindAll($st, $common + array('d' => $day, 'bps' => $bps));
		$st->execute();

		$st = $this->prep('host_up', "INSERT INTO host_inventory (source_ip, observation_interface, first_seen_ms,
			last_seen_ms, total_bytes_sent, total_bytes_received, total_flows)
			VALUES (:sip, :iface, :fs, :fe, :bs, :br, 1)
			ON CONFLICT (source_ip, observation_interface) DO UPDATE SET
			first_seen_ms = MIN(first_seen_ms, excluded.first_seen_ms),
			last_seen_ms = MAX(last_seen_ms, excluded.last_seen_ms),
			total_bytes_sent = total_bytes_sent + excluded.total_bytes_sent,
			total_bytes_received = total_bytes_received + excluded.total_bytes_received,
			total_flows = total_flows + 1");
		self::bindAll($st, array('sip' => $r['source_ip'], 'iface' => $r['interface'],
		    'fs' => $r['flow_start_ms'], 'fe' => $r['flow_end_ms'],
		    'bs' => $r['bytes_sent'], 'br' => $r['bytes_received']));
		$st->execute();
	}

	/** Record MAC / hostname learned from ARP or DHCP (never overwrites with empty). */
	public function updateHostIdentity($ip, $mac, $hostname) {
		$st = $this->prep('host_id', "UPDATE host_inventory SET
			mac_address = COALESCE(:mac, mac_address), hostname = COALESCE(:host, hostname)
			WHERE source_ip = :ip");
		self::bindAll($st, array('mac' => ($mac === '' ? null : $mac), 'host' => ($hostname === '' ? null : $hostname), 'ip' => $ip));
		$st->execute();
	}

	/** Cache a reverse DNS answer (provider 'rdns'). $name null = no answer. */
	public function saveReverseDns($ip, $name, $nowMs) {
		$ok = ($name !== null);
		$ttl = $ok ? 30 * 86400000 : 86400000;
		$st = $this->prep('rdns', "INSERT INTO destination_intelligence (ip, provider, fetched_at_ms, expires_at_ms,
			status, reverse_dns, confidence) VALUES (:ip, 'rdns', :t, :e, :s, :n, :c)
			ON CONFLICT (ip, provider) DO UPDATE SET fetched_at_ms = excluded.fetched_at_ms,
			expires_at_ms = excluded.expires_at_ms, status = excluded.status,
			reverse_dns = excluded.reverse_dns, confidence = excluded.confidence");
		self::bindAll($st, array('ip' => $ip, 't' => (int)$nowMs, 'e' => (int)$nowMs + $ttl,
		    's' => $ok ? 'ok' : 'unavailable', 'n' => $name, 'c' => $ok ? 'low' : 'unknown'));
		$st->execute();
	}

	public function reverseDns($ip) {
		return $this->one("SELECT reverse_dns, status, fetched_at_ms FROM destination_intelligence
			WHERE ip = :ip AND provider = 'rdns'", array('ip' => $ip));
	}

	/** Insert an alert once (the id is deterministic). Returns true if it was new. */
	public function addAlert(array $a) {
		$st = $this->prep('alert_ins', "INSERT INTO security_alerts (alert_id, created_at_ms, updated_at_ms, rule_name,
			severity, source_ip, destination_ip, observed_behavior, baseline_json, evidence_json, recommended_steps)
			VALUES (:id, :t, :t, :rule, :sev, :sip, :dip, :obs, :base, :ev, :rec) ON CONFLICT (alert_id) DO NOTHING");
		self::bindAll($st, array('id' => $a['alert_id'], 't' => (int)$a['created_at_ms'], 'rule' => $a['rule_name'],
		    'sev' => $a['severity'], 'sip' => $a['source_ip'], 'dip' => isset($a['destination_ip']) ? $a['destination_ip'] : null,
		    'obs' => $a['observed_behavior'], 'base' => json_encode($a['baseline']), 'ev' => json_encode($a['evidence']),
		    'rec' => $a['recommended_steps']));
		$st->execute();
		return $this->db->changes() === 1;
	}

	public function setAlertStatus($alertId, $status, $nowMs) {
		if (!in_array($status, array('open', 'acknowledged', 'closed'), true)) {
			throw new InvalidArgumentException('bad alert status');
		}
		$st = $this->prep('alert_st', 'UPDATE security_alerts SET status = :s, updated_at_ms = :t WHERE alert_id = :id');
		self::bindAll($st, array('s' => $status, 't' => (int)$nowMs, 'id' => $alertId));
		$st->execute();
		return $this->db->changes();
	}

	public function setHealth($component, $status, $detail, array $metrics, $nowMs) {
		$st = $this->prep('health', "INSERT INTO system_health (component, checked_at_ms, status, detail, metrics_json)
			VALUES (:c, :t, :s, :d, :m)
			ON CONFLICT (component) DO UPDATE SET checked_at_ms = excluded.checked_at_ms,
			status = excluded.status, detail = excluded.detail, metrics_json = excluded.metrics_json");
		self::bindAll($st, array('c' => $component, 't' => (int)$nowMs, 's' => $status,
		    'd' => substr($detail, 0, 500), 'm' => json_encode($metrics)));
		$st->execute();
	}

	/* ----------------------------------------- registry (RDAP) intelligence */

	/** Cache one RDAP answer (provider 'rdap'). $r comes from FlowGuardRdap::lookup(). */
	public function saveRdap($ip, array $r, $nowMs) {
		$status = isset($r['status']) ? $r['status'] : 'error';
		if (!in_array($status, array('ok', 'unavailable', 'error'), true)) {
			$status = 'error';
		}
		$ttl = array('ok' => 30 * 86400000, 'unavailable' => 7 * 86400000, 'error' => 3600000);
		$extra = array();
		foreach (array('name', 'handle', 'type', 'region', 'server', 'message') as $k) {
			if (isset($r[$k]) && $r[$k] !== '') {
				$extra[$k] = $r[$k];
			}
		}
		$st = $this->prep('rdap_save', "INSERT INTO destination_intelligence (ip, provider, fetched_at_ms, expires_at_ms,
			status, registry, country, network_range, organization, abuse_contact, confidence, payload_json)
			VALUES (:ip, 'rdap', :t, :e, :s, :reg, :cc, :rng, :org, :abuse, :conf, :json)
			ON CONFLICT (ip, provider) DO UPDATE SET fetched_at_ms = excluded.fetched_at_ms,
			expires_at_ms = excluded.expires_at_ms, status = excluded.status, registry = excluded.registry,
			country = excluded.country, network_range = excluded.network_range, organization = excluded.organization,
			abuse_contact = excluded.abuse_contact, confidence = excluded.confidence, payload_json = excluded.payload_json");
		self::bindAll($st, array('ip' => $ip, 't' => (int)$nowMs, 'e' => (int)$nowMs + $ttl[$status], 's' => $status,
		    'reg' => isset($r['registry']) ? $r['registry'] : null, 'cc' => isset($r['country']) ? $r['country'] : null,
		    'rng' => isset($r['network_range']) ? $r['network_range'] : null,
		    'org' => isset($r['organization']) ? $r['organization'] : null,
		    'abuse' => isset($r['abuse_contact']) ? $r['abuse_contact'] : null,
		    'conf' => $status === 'ok' ? 'medium' : 'unknown', 'json' => json_encode($extra)));
		$st->execute();
	}

	/** Cache one AbuseIPDB answer (provider 'abuseipdb') from FlowGuardAbuse::check(). TTL 24 h, errors 1 h. */
	public function saveReputation($ip, array $r, $nowMs) {
		$ok = isset($r['status']) && $r['status'] === 'ok';
		$score = $ok && isset($r['score']) ? max(0, min(100, (int)$r['score'])) : null;
		$extra = array();
		foreach (array('total_reports', 'last_reported', 'usage_type', 'isp', 'domain', 'is_tor', 'whitelisted', 'message') as $k) {
			if (isset($r[$k]) && $r[$k] !== '') {
				$extra[$k] = $r[$k];
			}
		}
		$class = $score === null ? null : ($score >= 75 ? 'high' : ($score >= 25 ? 'medium' : 'low'));
		$st = $this->prep('rep_save', "INSERT INTO destination_intelligence (ip, provider, fetched_at_ms, expires_at_ms,
			status, country, organization, reputation_score, threat_class, confidence, payload_json)
			VALUES (:ip, 'abuseipdb', :t, :e, :s, :cc, :org, :sc, :tc, :conf, :json)
			ON CONFLICT (ip, provider) DO UPDATE SET fetched_at_ms = excluded.fetched_at_ms,
			expires_at_ms = excluded.expires_at_ms, status = excluded.status, country = excluded.country,
			organization = excluded.organization, reputation_score = excluded.reputation_score,
			threat_class = excluded.threat_class, confidence = excluded.confidence, payload_json = excluded.payload_json");
		self::bindAll($st, array('ip' => $ip, 't' => (int)$nowMs, 'e' => (int)$nowMs + ($ok ? 86400000 : 3600000),
		    's' => $ok ? 'ok' : 'error', 'cc' => isset($r['country']) ? $r['country'] : null,
		    'org' => isset($r['isp']) ? $r['isp'] : null, 'sc' => $score, 'tc' => $class,
		    'conf' => $ok ? 'low' : 'unknown', 'json' => json_encode($extra)));
		$st->execute();
	}

	/** Lookups made today against a rate-limited provider (local counter; UTC day). */
	public function usageToday($provider, $nowMs) {
		$row = $this->one("SELECT metrics_json FROM system_health WHERE component = :c", array('c' => 'usage_' . $provider));
		$m = $row ? json_decode($row['metrics_json'], true) : null;
		$day = gmdate('Y-m-d', intdiv((int)$nowMs, 1000));
		return (is_array($m) && isset($m['day'], $m['count']) && $m['day'] === $day) ? (int)$m['count'] : 0;
	}

	public function usageBump($provider, $nowMs) {
		$n = $this->usageToday($provider, $nowMs) + 1;
		$this->setHealth('usage_' . $provider, 'ok', 'daily lookup counter',
		    array('day' => gmdate('Y-m-d', intdiv((int)$nowMs, 1000)), 'count' => $n), $nowMs);
		return $n;
	}

	/**
	 * What would blocking these targets affect? Targets are addresses or networks (text).
	 * Returns target => array(hosts, flows, sent, recv, last_ms, addresses) over the last $sinceSec
	 * from the hourly aggregates. A network is evaluated over at most 50000 distinct destinations.
	 */
	public function impact(array $targets, $sinceSec) {
		$since = $sinceSec - ($sinceSec % 3600);
		$out = array();
		foreach ($targets as $t) {
			$cidr = FlowGuardNet::parseCidr($t);
			if ($cidr === null || strpos($t, '/') === false) {
				$r = $this->one("SELECT COUNT(DISTINCT source_ip) AS hosts, COALESCE(SUM(flow_count),0) AS flows,
					COALESCE(SUM(sum_bytes_sent),0) AS sent, COALESCE(SUM(sum_bytes_received),0) AS recv, MAX(last_seen_ms) AS last_ms
					FROM hourly_flow_aggregates WHERE destination_ip = :ip AND hour_ts >= :s", array('ip' => $t, 's' => $since));
				$out[$t] = array('hosts' => (int)$r['hosts'], 'flows' => (int)$r['flows'], 'sent' => (int)$r['sent'],
				    'recv' => (int)$r['recv'], 'last_ms' => $r['last_ms'] === null ? null : (int)$r['last_ms'],
				    'addresses' => (int)$r['flows'] > 0 ? 1 : 0);
				continue;
			}
			$agg = array('hosts' => 0, 'flows' => 0, 'sent' => 0, 'recv' => 0, 'last_ms' => null, 'addresses' => 0);
			$hosts = array();
			$seen = array();
			foreach ($this->all("SELECT destination_ip AS d, source_ip AS s, SUM(flow_count) AS f, SUM(sum_bytes_sent) AS bs,
				SUM(sum_bytes_received) AS br, MAX(last_seen_ms) AS l FROM hourly_flow_aggregates
				WHERE hour_ts >= :s GROUP BY destination_ip, source_ip LIMIT 50000", array('s' => $since)) as $r) {
				$pk = FlowGuardNet::parse($r['d']);
				if ($pk === null || !FlowGuardNet::inNet($pk, $cidr[0], $cidr[1])) {
					continue;
				}
				$hosts[$r['s']] = true;
				$seen[$r['d']] = true;
				$agg['flows'] += (int)$r['f'];
				$agg['sent'] += (int)$r['bs'];
				$agg['recv'] += (int)$r['br'];
				$agg['last_ms'] = max((int)$agg['last_ms'], (int)$r['l']);
			}
			$agg['hosts'] = count($hosts);
			$agg['addresses'] = count($seen);
			if ($agg['last_ms'] === 0) {
				$agg['last_ms'] = null;
			}
			$out[$t] = $agg;
		}
		return $out;
	}

	/** Unexpired cached intelligence for a set of addresses: ip => array('rdns'|'rdap'|'abuse' => row|null). */
	public function intelligenceMap(array $ips, $nowMs) {
		$out = array();
		foreach (array_chunk(array_values(array_unique($ips)), 200) as $chunk) {
			$ph = array();
			$params = array('now' => (int)$nowMs);
			foreach ($chunk as $i => $ip) {
				$ph[] = ':i' . $i;
				$params['i' . $i] = (string)$ip;
			}
			foreach ($this->all("SELECT ip, provider, status, reverse_dns, country, registry, network_range, organization,
				abuse_contact, payload_json, fetched_at_ms, reputation_score, threat_class, confidence FROM destination_intelligence
				WHERE ip IN (" . implode(',', $ph) . ") AND provider IN ('rdns','rdap','abuseipdb') AND expires_at_ms > :now", $params) as $r) {
				if (!isset($out[$r['ip']])) {
					$out[$r['ip']] = array('rdns' => null, 'rdap' => null, 'abuse' => null);
				}
				$out[$r['ip'] ][$r['provider'] === 'abuseipdb' ? 'abuse' : $r['provider']] = $r;
			}
		}
		return $out;
	}

	/* ------------------------------------------------------ blocked addresses */

	private function hasBlockExpiry() {
		foreach ($this->all("PRAGMA table_info(blocked_ips)") as $c) {
			if ($c['name'] === 'expires_at_ms') {
				return true;
			}
		}
		return false;
	}

	private function hasBlockTable() {
		return (bool)$this->db->querySingle("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'blocked_ips'");
	}

	/** ip => row for every active block (empty if the table does not exist yet). */
	public function activeBlocks() {
		if (!$this->hasBlockTable()) {
			return array();
		}
		$out = array();
		$exp = $this->hasBlockExpiry() ? 'expires_at_ms' : 'NULL AS expires_at_ms';
		foreach ($this->all("SELECT ip, reason, blocked_at_ms, blocked_by, blocked_from, states_killed, $exp FROM blocked_ips
			WHERE state = 'active' ORDER BY blocked_at_ms DESC, ip") as $r) {
			$out[$r['ip']] = $r;
		}
		return $out;
	}

	/** Active temporary blocks whose time is up: list of entries (ip or network text). */
	public function expiredBlocks($nowMs) {
		if (!$this->hasBlockTable() || !$this->hasBlockExpiry()) {
			return array();
		}
		return array_column($this->all("SELECT ip FROM blocked_ips WHERE state = 'active' AND expires_at_ms IS NOT NULL
			AND expires_at_ms <= :n ORDER BY expires_at_ms, ip LIMIT 500", array('n' => (int)$nowMs)), 'ip');
	}

	public function blockHistory($limit) {
		if (!$this->hasBlockTable()) {
			return array();
		}
		return $this->all("SELECT ip, reason, blocked_at_ms, blocked_by, removed_at_ms, removed_by, removal_reason
			FROM blocked_ips WHERE state = 'removed' ORDER BY removed_at_ms DESC, id DESC LIMIT :l",
			array('l' => max(1, min(500, (int)$limit))));
	}

	/** Record an active block. Returns false if the address is already actively blocked. */
	public function addBlock($ip, $reason, $by, $from, $nowMs, $statesKilled = 0, $expiresAtMs = null) {
		$st = $this->prep('block_add', "INSERT INTO blocked_ips (ip, state, reason, blocked_at_ms, blocked_by, blocked_from, states_killed, expires_at_ms)
			VALUES (:ip, 'active', :r, :t, :by, :from, :k, :x) ON CONFLICT DO NOTHING");
		self::bindAll($st, array('ip' => $ip, 'r' => substr((string)$reason, 0, 300), 't' => (int)$nowMs,
		    'by' => substr((string)$by, 0, 100), 'from' => substr((string)$from, 0, 64), 'k' => (int)$statesKilled,
		    'x' => $expiresAtMs === null ? null : (int)$expiresAtMs));
		$st->execute();
		return $this->db->changes() === 1;
	}

	public function removeBlock($ip, $by, $reason, $nowMs) {
		$st = $this->prep('block_rm', "UPDATE blocked_ips SET state = 'removed', removed_at_ms = :t, removed_by = :by,
			removal_reason = :r WHERE ip = :ip AND state = 'active'");
		self::bindAll($st, array('ip' => $ip, 't' => (int)$nowMs, 'by' => substr((string)$by, 0, 100),
		    'r' => substr((string)$reason, 0, 300)));
		$st->execute();
		return $this->db->changes();
	}

	/* ---------------------------------------------------- size and pruning */

	public function sizeBytes() {
		$n = 0;
		foreach (array($this->path, $this->path . '-wal') as $f) {
			if (is_file($f)) {
				$n += (int)filesize($f);
			}
		}
		return $n;
	}

	private function deleteBatches($sql, array $params, $maxBatches = 40) {
		$total = 0;
		for ($i = 0; $i < $maxBatches; $i++) {
			$st = $this->db->prepare($sql);
			self::bindAll($st, $params);
			$st->execute();
			$n = $this->db->changes();
			$st->close();
			$total += $n;
			if ($n < $params['lim']) {
				break;
			}
		}
		return $total;
	}

	private function execCount($sql) {
		$this->db->exec($sql);
		return $this->db->changes();
	}

	/** Delete the oldest raw rows. Returns rows deleted. */
	public function pruneRawBefore($cutoffMs) {
		return $this->deleteBatches("DELETE FROM network_flows WHERE id IN
			(SELECT id FROM network_flows WHERE flow_start_ms < :c ORDER BY flow_start_ms LIMIT :lim)",
		    array('c' => (int)$cutoffMs, 'lim' => 5000));
	}

	public function pruneOldestRaw($count) {
		$st = $this->db->prepare("DELETE FROM network_flows WHERE id IN
			(SELECT id FROM network_flows ORDER BY flow_start_ms LIMIT :lim)");
		$st->bindValue(':lim', (int)$count, SQLITE3_INTEGER);
		$st->execute();
		$n = $this->db->changes();
		$st->close();
		return $n;
	}

	public function rawRowCount() {
		return (int)$this->db->querySingle('SELECT COUNT(*) FROM network_flows');
	}

	/**
	 * Apply age-based retention and the size cap (ADR-022). Returns metrics.
	 * $cfg: raw_days, hourly_days, daily_days, max_db_mb
	 */
	public function maintain($nowMs, array $cfg) {
		$m = array('raw_pruned' => 0, 'hourly_pruned' => 0, 'daily_pruned' => 0, 'health_pruned' => 0,
		    'intel_pruned' => 0, 'size_pruned' => 0);
		$day = 86400000;
		$m['raw_pruned'] += $this->pruneRawBefore($nowMs - $cfg['raw_days'] * $day);
		/* aggregate tables are WITHOUT ROWID and small: delete by key range */
		$hourCut = intdiv($nowMs, 1000) - $cfg['hourly_days'] * 86400;
		$m['hourly_pruned'] += $this->execCount('DELETE FROM hourly_flow_aggregates WHERE hour_ts < ' . $hourCut);
		$this->db->exec('DELETE FROM interface_hourly_aggregates WHERE hour_ts < ' . $hourCut);
		$m['daily_pruned'] += $this->execCount('DELETE FROM daily_destination_aggregates WHERE day_ts < ' .
		    (intdiv($nowMs, 1000) - $cfg['daily_days'] * 86400));
		$this->db->exec('DELETE FROM system_health WHERE checked_at_ms < ' . ($nowMs - 30 * $day));
		$this->db->exec('DELETE FROM destination_intelligence WHERE expires_at_ms < ' . (int)$nowMs);
		if ($this->hasBlockTable()) {
			$this->db->exec("DELETE FROM blocked_ips WHERE state = 'removed' AND removed_at_ms < " . ((int)$nowMs - 365 * $day));
		}

		/* size cap: prune raw rows first, aggregates only in an emergency */
		$cap = (int)$cfg['max_db_mb'] * 1048576;
		$guard = 0;
		while ($cap > 0 && $this->sizeBytes() > (int)($cap * 0.90) && $guard++ < 200) {
			$this->db->exec('PRAGMA wal_checkpoint(TRUNCATE)');
			if ($this->sizeBytes() <= (int)($cap * 0.90)) {
				break;
			}
			$n = $this->pruneOldestRaw(5000);
			$m['size_pruned'] += $n;
			$this->db->exec('PRAGMA incremental_vacuum');
			$this->db->exec('PRAGMA wal_checkpoint(TRUNCATE)');
			if ($n === 0) {
				if ($this->sizeBytes() > (int)($cap * 0.98)) {
					/* emergency: network_flows is empty, trim the oldest hour rows */
					$k = $this->execCount('DELETE FROM hourly_flow_aggregates WHERE hour_ts =
						(SELECT MIN(hour_ts) FROM hourly_flow_aggregates)');
					$m['hourly_pruned'] += $k;
					$this->db->exec('PRAGMA incremental_vacuum');
					if ($k === 0) {
						break;
					}
				} else {
					break;
				}
			}
		}
		$this->db->exec('PRAGMA incremental_vacuum(2000)');
		$this->db->exec('PRAGMA wal_checkpoint(PASSIVE)');
		return $m;
	}

	/* ------------------------------------------------------- disk guard */

	/**
	 * Decide whether writing must pause (ADR-022): free space below 20% or the
	 * floor (512 MB, 128 MB on a RAM disk), or the database over its hard cap.
	 * $free/$total are bytes of the filesystem holding the database.
	 */
	public static function diskPolicy($free, $total, $sizeBytes, $maxDbMb, $ramDisk) {
		$floor = ($ramDisk ? 128 : 512) * 1048576;
		$reasons = array();
		if ($total > 0 && $free < $total * 0.20) {
			$reasons[] = 'free space below 20%';
		}
		if ($free < $floor) {
			$reasons[] = 'free space below ' . ($ramDisk ? 128 : 512) . ' MB';
		}
		if ($maxDbMb > 0 && $sizeBytes >= $maxDbMb * 1048576) {
			$reasons[] = 'database reached max_db_mb';
		}
		return array('pause' => (count($reasons) > 0), 'reasons' => $reasons);
	}

	/* --------------------------------------------------------- audit log */

	/** INSERT only. There is deliberately no update/delete helper for audit_log. */
	public function auditAppend(array $e) {
		$st = $this->prep('audit', "INSERT INTO audit_log (event_id, occurred_at_ms, actor, actor_ip, action, mode,
			source_ip, destination_ip, block_scope, reason, firewall_result, rollback_status, expires_at_ms)
			VALUES (:id, :t, :actor, :aip, :action, :mode, :sip, :dip, :scope, :reason, :fw, :rb, :x)");
		self::bindAll($st, array('id' => $e['event_id'], 't' => $e['occurred_at_ms'], 'actor' => $e['actor'],
		    'aip' => $e['actor_ip'], 'action' => $e['action'], 'mode' => $e['mode'],
		    'sip' => isset($e['source_ip']) ? $e['source_ip'] : null,
		    'dip' => isset($e['destination_ip']) ? $e['destination_ip'] : null,
		    'scope' => isset($e['block_scope']) ? $e['block_scope'] : null,
		    'reason' => isset($e['reason']) ? $e['reason'] : '',
		    'fw' => isset($e['firewall_result']) ? $e['firewall_result'] : 'not_applicable',
		    'rb' => isset($e['rollback_status']) ? $e['rollback_status'] : 'not_needed',
		    'x' => isset($e['expires_at_ms']) ? (int)$e['expires_at_ms'] : null));
		$st->execute();
	}

	/* ----------------------------------------------------------- queries */

	public function summary($sinceSec) {
		$since = $sinceSec - ($sinceSec % 3600);
		$t = $this->one("SELECT COALESCE(SUM(sum_bytes_sent),0) AS sent, COALESCE(SUM(sum_bytes_received),0) AS recv,
			COALESCE(SUM(flow_count),0) AS flows, COUNT(DISTINCT source_ip) AS hosts,
			COUNT(DISTINCT destination_ip) AS dests FROM hourly_flow_aggregates WHERE hour_ts >= :s",
		    array('s' => $since));
		$last = $this->one('SELECT MAX(flow_end_ms) AS last_ms, COUNT(*) AS rows_raw FROM network_flows');
		$t['last_flow_ms'] = $last['last_ms'];
		$t['raw_rows'] = $last['rows_raw'];
		return $t;
	}

	public function interfaceTotals($sinceSec) {
		$since = $sinceSec - ($sinceSec % 3600);
		return $this->all("SELECT observation_interface AS iface, observation_role AS role,
			SUM(flow_count) AS flows, SUM(sum_bytes_sent) AS sent, SUM(sum_bytes_received) AS recv
			FROM interface_hourly_aggregates WHERE hour_ts >= :s
			GROUP BY observation_interface, observation_role ORDER BY observation_interface",
		    array('s' => $since));
	}

	public function hourlySeries($sinceSec) {
		$since = $sinceSec - ($sinceSec % 3600);
		return $this->all("SELECT hour_ts, SUM(sum_bytes_sent) AS sent, SUM(sum_bytes_received) AS recv
			FROM hourly_flow_aggregates WHERE hour_ts >= :s GROUP BY hour_ts ORDER BY hour_ts",
		    array('s' => $since));
	}

	public function topHosts($sinceSec, $limit) {
		$since = $sinceSec - ($sinceSec % 3600);
		return $this->all("SELECT a.source_ip AS ip, SUM(a.sum_bytes_sent) AS sent, SUM(a.sum_bytes_received) AS recv,
			SUM(a.flow_count) AS flows, COUNT(DISTINCT a.destination_ip) AS dests,
			(SELECT MAX(h.hostname) FROM host_inventory h WHERE h.source_ip = a.source_ip) AS hostname,
			(SELECT MAX(h.mac_address) FROM host_inventory h WHERE h.source_ip = a.source_ip) AS mac
			FROM hourly_flow_aggregates a WHERE a.hour_ts >= :s GROUP BY a.source_ip
			ORDER BY SUM(a.sum_bytes_sent) + SUM(a.sum_bytes_received) DESC LIMIT :lim",
		    array('s' => $since, 'lim' => min(500, max(1, (int)$limit))));
	}

	public function topDestinations($sinceSec, $limit) {
		$since = $sinceSec - ($sinceSec % 3600);
		return $this->all("SELECT a.destination_ip AS ip, SUM(a.sum_bytes_sent) AS sent, SUM(a.sum_bytes_received) AS recv,
			SUM(a.flow_count) AS flows, COUNT(DISTINCT a.source_ip) AS hosts, MAX(a.last_seen_ms) AS last_ms,
			(SELECT reverse_dns FROM destination_intelligence i WHERE i.ip = a.destination_ip AND i.provider = 'rdns' AND i.status = 'ok') AS rdns
			FROM hourly_flow_aggregates a WHERE a.hour_ts >= :s GROUP BY a.destination_ip
			ORDER BY SUM(a.sum_bytes_sent) + SUM(a.sum_bytes_received) DESC LIMIT :lim",
		    array('s' => $since, 'lim' => min(500, max(1, (int)$limit))));
	}

	public function hostDestinations($ip, $sinceSec, $limit) {
		$since = $sinceSec - ($sinceSec % 3600);
		return $this->all("SELECT destination_ip AS ip, protocol, destination_port AS port,
			SUM(sum_bytes_sent) AS sent, SUM(sum_bytes_received) AS recv, SUM(flow_count) AS flows,
			MAX(last_seen_ms) AS last_ms FROM hourly_flow_aggregates
			WHERE source_ip = :ip AND hour_ts >= :s GROUP BY destination_ip, protocol, destination_port
			ORDER BY SUM(sum_bytes_sent) + SUM(sum_bytes_received) DESC LIMIT :lim",
		    array('ip' => $ip, 's' => $since, 'lim' => min(500, max(1, (int)$limit))));
	}

	public function destinationHosts($ip, $sinceSec, $limit) {
		$since = $sinceSec - ($sinceSec % 3600);
		return $this->all("SELECT source_ip AS ip, protocol, destination_port AS port,
			SUM(sum_bytes_sent) AS sent, SUM(sum_bytes_received) AS recv, SUM(flow_count) AS flows,
			MIN(first_seen_ms) AS first_ms, MAX(last_seen_ms) AS last_ms FROM hourly_flow_aggregates
			WHERE destination_ip = :ip AND hour_ts >= :s GROUP BY source_ip, protocol, destination_port
			ORDER BY SUM(sum_bytes_sent) + SUM(sum_bytes_received) DESC LIMIT :lim",
		    array('ip' => $ip, 's' => $since, 'lim' => min(500, max(1, (int)$limit))));
	}

	public function hostRow($ip) {
		return $this->one("SELECT * FROM host_inventory WHERE source_ip = :ip ORDER BY last_seen_ms DESC LIMIT 1",
		    array('ip' => $ip));
	}

	public function dailyTotals($sinceDaySec) {
		$since = $sinceDaySec - ($sinceDaySec % 86400);
		return $this->all("SELECT day_ts, SUM(sum_bytes_sent) AS sent, SUM(sum_bytes_received) AS recv,
			SUM(flow_count) AS flows FROM daily_destination_aggregates WHERE day_ts >= :s
			GROUP BY day_ts ORDER BY day_ts", array('s' => $since));
	}

	public function healthRows() {
		return $this->all('SELECT component, checked_at_ms, status, detail, metrics_json FROM system_health ORDER BY component');
	}

	private static $flowSorts = array(
		'time' => 'flow_start_ms', 'bytes' => '(bytes_sent + bytes_received)',
		'sent' => 'bytes_sent', 'recv' => 'bytes_received', 'src' => 'source_ip', 'dst' => 'destination_ip',
	);

	/**
	 * Raw flow search. Filters (all optional): since_ms, until_ms, src, dst, port, proto, iface,
	 * direction, pairing. Sort key is whitelisted. LIMIT is clamped to 500.
	 */
	public function flows(array $f, $sort, $desc, $limit, $offset) {
		$where = array('1=1');
		$p = array();
		if (isset($f['since_ms'])) {
			$where[] = 'flow_start_ms >= :since';
			$p['since'] = (int)$f['since_ms'];
		}
		if (isset($f['until_ms'])) {
			$where[] = 'flow_start_ms <= :until';
			$p['until'] = (int)$f['until_ms'];
		}
		foreach (array('src' => 'source_ip', 'dst' => 'destination_ip', 'iface' => 'observation_interface',
		    'direction' => 'direction', 'pairing' => 'pairing_status') as $k => $col) {
			if (isset($f[$k]) && $f[$k] !== '') {
				$where[] = "$col = :$k";
				$p[$k] = (string)$f[$k];
			}
		}
		foreach (array('port' => 'destination_port', 'proto' => 'protocol') as $k => $col) {
			if (isset($f[$k]) && $f[$k] !== '') {
				$where[] = "$col = :$k";
				$p[$k] = (int)$f[$k];
			}
		}
		$col = isset(self::$flowSorts[$sort]) ? self::$flowSorts[$sort] : 'flow_start_ms';
		$dir = $desc ? 'DESC' : 'ASC';
		$p['lim'] = min(500, max(1, (int)$limit));
		$p['off'] = max(0, (int)$offset);
		return $this->all("SELECT * FROM network_flows WHERE " . implode(' AND ', $where) .
		    " ORDER BY $col $dir, id $dir LIMIT :lim OFFSET :off", $p);
	}

	public function alerts($status, $limit) {
		$p = array('lim' => min(500, max(1, (int)$limit)));
		$w = '';
		if ($status !== null && $status !== '') {
			$w = 'WHERE status = :st';
			$p['st'] = $status;
		}
		return $this->all("SELECT * FROM security_alerts $w ORDER BY created_at_ms DESC LIMIT :lim", $p);
	}

	public function auditRows($limit) {
		return $this->all('SELECT * FROM audit_log ORDER BY occurred_at_ms DESC LIMIT :lim',
		    array('lim' => min(500, max(1, (int)$limit))));
	}

	public function raw() {
		return $this->db;
	}
}
